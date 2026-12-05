"""Redact credentials and tokens from tool rows before a model, report or case export sees them.

Command lines and log fields often carry secrets: ``net use /user:x p@ss``,
``-Password``, bearer tokens, cloud keys, private keys, connection strings.
SleuthSOC redacts them in the tool registry, so the model prompt, the
evidence ledger, reports and exported cases all hold the redacted text. The
original row stays in the read-only store for an analyst to open by citation.

Redaction is pattern-based and conservative: it will miss secrets in formats
it does not know, and it can occasionally redact a harmless value. It reduces
exposure; it does not make it safe to send real logs to an untrusted model.
"""
from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), REDACTED),
    # Authorization headers / bearer tokens
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]{12,}=*"), r"\1 " + REDACTED),
    # JSON web tokens
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), REDACTED),
    # AWS access key IDs, GitHub, Slack, OpenAI/OpenRouter-style keys
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), REDACTED),
    (re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), REDACTED),
    # key=value style secrets, including connection strings (Password=...;)
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|client[_-]?secret|token)"
            r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s;,&\"']+)"
        ),
        r"\1\2" + REDACTED,
    ),
    # PowerShell -Password / -AsPlainText values, ConvertTo-SecureString "x"
    (re.compile(r"(?i)(-password\s+)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1" + REDACTED),
    (re.compile(r"(?i)(convertto-securestring\s+(?:-string\s+)?)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1" + REDACTED),
    # net use \\host\share <password> /user:x   and   net user name <password> /add
    (re.compile(r"(?i)(\bnet(?:1)?(?:\.exe)?\s+use\s+\S+\s+)(?!/)(\S+)"), r"\1" + REDACTED),
    (re.compile(r"(?i)(\bnet(?:1)?(?:\.exe)?\s+user\s+\S+\s+)(?!/)(\S+)(?=.*\s/add\b)"), r"\1" + REDACTED),
    # /p:secret  -p secret (psexec, runas-style tools)
    (re.compile(r"(?i)(\s/p(?:assword)?:)(\S+)"), r"\1" + REDACTED),
    (re.compile(r"(?i)(\bpsexec(?:64)?(?:\.exe)?\b.*?\s-p\s+)(\S+)"), r"\1" + REDACTED),
]

# Fields that are identifiers, never free text: leave them alone so citations keep working.
_SKIP_FIELDS = {
    "event_id",
    "source_record_id",
    "source_table",
    "process_guid",
    "parent_process_guid",
    "timestamp_utc",
    "host_id",
    "user_id",
    "src_ip",
    "dst_ip",
    "resolved_ip",
}


def redact_text(text: str) -> str:
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, dict):
        return {k: (v if k in _SKIP_FIELDS else redact_value(v)) for k, v in value.items()}
    return value


def redact_row(row: dict[str, Any]) -> dict[str, Any]:
    """Copy of ``row`` with secrets in free-text fields replaced by ``[REDACTED]``."""
    return {k: (v if k in _SKIP_FIELDS else redact_value(v)) for k, v in row.items()}
