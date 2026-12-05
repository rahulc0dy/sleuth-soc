"""A deliberately small, dependency-light Sigma rule evaluator.

SleuthSOC uses Sigma rules for two jobs:

1. **Alert generation** for the attack lab: rules fire on telemetry and each hit
   becomes an alert the agent investigates.
2. **Rule-derived labels** for public datasets that ship without event-level
   ground truth (the approach used by the Cyber Defense Benchmark).

Supported subset (anything else raises ``UnsupportedSigmaRule`` instead of
silently mis-evaluating):

* ``detection`` selections as a map (AND of fields) or list of maps (OR)
* field values as scalars or lists (OR; AND with ``|all``)
* modifiers: ``contains``, ``startswith``, ``endswith``, ``all``, ``re``, ``cidr``
* plain values match case-insensitively with ``*`` and ``?`` wildcards
* ``condition``: ``and``, ``or``, ``not``, parentheses, ``1 of x*``,
  ``all of x*``, ``1 of them``, ``all of them``
* ``logsource``: process_creation, network_connection, dns_query, and Windows
  Security logon events (or ``category: authentication``)

Not supported: keyword (field-less) searches, aggregation (``| count()``),
``near``, and value modifiers beyond the list above.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr"}
_TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


class UnsupportedSigmaRule(ValueError):
    """The rule uses Sigma features outside the supported subset."""


class SigmaRule(BaseModel):
    """Parsed Sigma rule plus the canonical table it applies to."""

    id: str
    title: str
    level: str = "medium"
    status: str = "experimental"
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    logsource: dict[str, Any] = Field(default_factory=dict)
    detection: dict[str, Any]
    falsepositives: list[str] = Field(default_factory=list)
    source_path: str | None = None

    @property
    def condition(self) -> str:
        cond = self.detection.get("condition")
        if isinstance(cond, list):
            if len(cond) != 1:
                raise UnsupportedSigmaRule(f"{self.id}: multiple conditions are not supported")
            cond = cond[0]
        if not isinstance(cond, str) or not cond.strip():
            raise UnsupportedSigmaRule(f"{self.id}: missing condition")
        if "|" in cond:
            raise UnsupportedSigmaRule(f"{self.id}: aggregation conditions are not supported")
        return cond

    @property
    def selections(self) -> dict[str, Any]:
        return {k: v for k, v in self.detection.items() if k not in ("condition", "timeframe")}

    @property
    def techniques(self) -> list[str]:
        out: list[str] = []
        for tag in self.tags:
            m = _TECHNIQUE_TAG_RE.match(tag.strip())
            if m:
                out.append(m.group(1).upper())
        return out

    @property
    def target_table(self) -> str:
        return logsource_to_table(self.logsource, self.id)


def logsource_to_table(logsource: Mapping[str, Any], rule_id: str = "?") -> str:
    category = str(logsource.get("category") or "").lower()
    service = str(logsource.get("service") or "").lower()
    if category == "process_creation":
        return "process_events"
    if category == "network_connection":
        return "network_events"
    if category in ("dns_query", "dns"):
        return "dns_events"
    if category == "authentication" or service == "security":
        return "auth_events"
    raise UnsupportedSigmaRule(f"{rule_id}: logsource {dict(logsource)} has no canonical table")


# ---------------------------------------------------------------- value matching


def _wildcard_to_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(fnmatch.translate(pattern), re.IGNORECASE | re.DOTALL)


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _match_one(field_value: Any, expected: Any, modifiers: list[str]) -> bool:
    if expected is None:
        return field_value is None or field_value == ""
    if field_value is None:
        return False
    actual = _as_text(field_value)
    exp = _as_text(expected)

    if "re" in modifiers:
        return re.search(exp, actual) is not None
    if "cidr" in modifiers:
        try:
            return ipaddress.ip_address(actual) in ipaddress.ip_network(exp, strict=False)
        except ValueError:
            return False

    low_actual, low_exp = actual.lower(), exp.lower()
    if "contains" in modifiers:
        return low_exp in low_actual
    if "startswith" in modifiers:
        return low_actual.startswith(low_exp)
    if "endswith" in modifiers:
        if low_actual.endswith(low_exp):
            return True
        # Canonical rows sometimes hold only a file name ("cmd.exe") where Sigma
        # expects a path suffix ("\\cmd.exe"). Accept an exact file-name match.
        return low_exp.startswith("\\") and low_actual == low_exp[1:]
    if "*" in exp or "?" in exp:
        return _wildcard_to_regex(exp).fullmatch(actual) is not None
    return low_actual == low_exp


def _match_field(event: Mapping[str, Any], field_spec: str, expected: Any, rule_id: str) -> bool:
    name, *mods = field_spec.split("|")
    unknown = [m for m in mods if m not in _SUPPORTED_MODIFIERS]
    if unknown:
        raise UnsupportedSigmaRule(f"{rule_id}: unsupported modifiers {unknown}")
    values = expected if isinstance(expected, list) else [expected]
    actual = event.get(name)
    results = [_match_one(actual, v, mods) for v in values]
    return all(results) if "all" in mods else any(results)


def _match_selection(event: Mapping[str, Any], selection: Any, rule_id: str) -> bool:
    if isinstance(selection, dict):
        return all(_match_field(event, k, v, rule_id) for k, v in selection.items())
    if isinstance(selection, list):
        if all(isinstance(item, dict) for item in selection):
            return any(_match_selection(event, item, rule_id) for item in selection)
        raise UnsupportedSigmaRule(f"{rule_id}: keyword (field-less) selections are not supported")
    raise UnsupportedSigmaRule(f"{rule_id}: unsupported selection type {type(selection).__name__}")


# ---------------------------------------------------------------- condition parsing

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*.\-]+)")


def _tokenize(condition: str, rule_id: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(condition):
        if condition[pos:].strip() == "":
            break
        m = _TOKEN_RE.match(condition, pos)
        if not m:
            raise UnsupportedSigmaRule(f"{rule_id}: cannot parse condition near {condition[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


Predicate = Callable[[Mapping[str, Any]], bool]


def _either(a: Predicate, b: Predicate) -> Predicate:
    return lambda e: a(e) or b(e)


def _both(a: Predicate, b: Predicate) -> Predicate:
    return lambda e: a(e) and b(e)


class _ConditionParser:
    """Recursive-descent parser: or_expr := and_expr ('or' and_expr)*, etc."""

    def __init__(self, tokens: list[str], rule: SigmaRule) -> None:
        self.tokens = tokens
        self.pos = 0
        self.rule = rule
        self.names = list(rule.selections)

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise UnsupportedSigmaRule(f"{self.rule.id}: unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self) -> Predicate:
        pred = self._or()
        if self._peek() is not None:
            raise UnsupportedSigmaRule(f"{self.rule.id}: trailing tokens in condition")
        return pred

    def _or(self) -> Predicate:
        left = self._and()
        while (self._peek() or "").lower() == "or":
            self._take()
            right = self._and()
            left = _either(left, right)
        return left

    def _and(self) -> Predicate:
        left = self._not()
        while (self._peek() or "").lower() == "and":
            self._take()
            right = self._not()
            left = _both(left, right)
        return left

    def _not(self) -> Predicate:
        if (self._peek() or "").lower() == "not":
            self._take()
            inner = self._not()
            return lambda e: not inner(e)
        return self._atom()

    def _atom(self) -> Predicate:
        tok = self._take()
        if tok == "(":
            inner = self._or()
            if self._take() != ")":
                raise UnsupportedSigmaRule(f"{self.rule.id}: unbalanced parentheses")
            return inner
        if tok.lower() in ("1", "all") and (self._peek() or "").lower() == "of":
            self._take()
            target = self._take()
            names = (
                list(self.names)
                if target.lower() == "them"
                else [n for n in self.names if fnmatch.fnmatchcase(n, target)]
            )
            if not names:
                raise UnsupportedSigmaRule(f"{self.rule.id}: '{target}' matches no selection")
            preds = [self._selection_pred(n) for n in names]
            if tok == "1":
                return lambda e: any(p(e) for p in preds)
            return lambda e: all(p(e) for p in preds)
        if tok not in self.rule.selections:
            raise UnsupportedSigmaRule(f"{self.rule.id}: unknown selection '{tok}'")
        return self._selection_pred(tok)

    def _selection_pred(self, name: str) -> Predicate:
        selection = self.rule.selections[name]
        rule_id = self.rule.id
        return lambda e: _match_selection(e, selection, rule_id)


def compile_rule(rule: SigmaRule) -> Predicate:
    """Compile a rule's condition into a predicate over flat event dictionaries."""
    _ = rule.target_table  # validates logsource early
    return _ConditionParser(_tokenize(rule.condition, rule.id), rule).parse()


# ---------------------------------------------------------------- loading


def load_rule(source: str | Path | Mapping[str, Any]) -> SigmaRule:
    """Load one rule from a YAML file path, YAML text, or a parsed mapping."""
    path: str | None = None
    if isinstance(source, Mapping):
        data = dict(source)
    else:
        text = str(source)
        if "\n" not in text and Path(text).exists():
            path = text
            text = Path(text).read_text(encoding="utf-8")
        data = yaml.safe_load(text)
    if not isinstance(data, dict) or "detection" not in data:
        raise UnsupportedSigmaRule(f"Not a Sigma rule: {path or source!r}")
    data.setdefault("id", Path(path).stem if path else data.get("title", "rule"))
    rule = SigmaRule(**{k: v for k, v in data.items() if k in SigmaRule.model_fields}, source_path=path)
    compile_rule(rule)  # fail fast on unsupported features
    return rule


def load_rules(directory: str | Path) -> list[SigmaRule]:
    """Load every ``*.yml`` / ``*.yaml`` rule in a directory (sorted, reproducible)."""
    root = Path(directory)
    paths = sorted([*root.rglob("*.yml"), *root.rglob("*.yaml")])
    return [load_rule(str(p)) for p in paths]
