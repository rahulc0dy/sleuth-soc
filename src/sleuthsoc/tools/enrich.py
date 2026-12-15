"""Deterministic enrichment of tool rows with facts that code, not the model, derives.

A claim such as "the encoded command decodes to IEX" is true but cannot be verified
against the raw record, because the record only holds the base64 text. Decoding it in
code adds the derived value as a field of the same record, so the claim can cite it and
the verifier can check it like any other field.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Any

# Field added to process rows whose command line carries an encoded PowerShell command.
DECODED_COMMAND_FIELD = "decoded_command"

# PowerShell accepts any prefix of -EncodedCommand (-e, -en, -enc, ...) and the alias -ec,
# with "-" or "/" and optional quotes around the payload.
_FLAG_WITH_ARG_RE = re.compile(
    r"(?:^|\s)[-/](e[a-z]*)\s+[\"']?([A-Za-z0-9+/]{4,}={0,2})[\"']?", re.IGNORECASE
)
_POWERSHELL_RE = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b", re.IGNORECASE)
_MAX_ENCODED_CHARS = 32_768


def _ascii_text_ratio(text: str) -> float:
    """Share of printable ASCII characters. Script text is overwhelmingly ASCII; a wrong
    decoding (UTF-8 bytes read as UTF-16) yields CJK or control characters instead."""
    if not text:
        return 0.0
    ok = sum(1 for ch in text if (" " <= ch <= "~") or ch in "\r\n\t")
    return ok / len(text)


def decode_powershell_command(command_line: str) -> str | None:
    """Decode the ``-EncodedCommand`` payload of a PowerShell command line, if any.

    PowerShell encodes UTF-16LE; UTF-8 is accepted as a fallback because some tools
    (and some test data) encode that way. Returns None when the command line is not a
    PowerShell invocation or nothing decodes to mostly-ASCII text.
    """
    if not command_line or len(command_line) > _MAX_ENCODED_CHARS * 2:
        return None
    if not _POWERSHELL_RE.search(command_line):
        return None
    payload = next(
        (
            m.group(2)
            for m in _FLAG_WITH_ARG_RE.finditer(command_line)
            if m.group(1).lower() == "ec" or "encodedcommand".startswith(m.group(1).lower())
        ),
        None,
    )
    if payload is None:
        return None
    payload = payload[:_MAX_ENCODED_CHARS]
    try:
        raw = base64.b64decode(payload + "=" * (-len(payload) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    for encoding in ("utf-16-le", "utf-8"):
        if encoding == "utf-16-le" and len(raw) % 2:
            continue
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        text = text.strip("\x00").strip()
        if text and _ascii_text_ratio(text) >= 0.9:
            return text
    return None


def enrich_row(row: dict[str, Any]) -> dict[str, Any]:
    """Return ``row`` with derived fields added; the row is returned unchanged if none apply."""
    cmd = row.get("command_line")
    if isinstance(cmd, str) and DECODED_COMMAND_FIELD not in row:
        decoded = decode_powershell_command(cmd)
        if decoded is not None:
            return {**row, DECODED_COMMAND_FIELD: decoded}
    return row
