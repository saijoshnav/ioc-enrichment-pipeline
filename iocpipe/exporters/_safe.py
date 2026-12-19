"""Helpers that neutralize attacker-controlled text before it reaches analyst tools."""

from __future__ import annotations

import re

# Excel, LibreOffice and Google Sheets treat cells starting with these as formulas.
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\n")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def csv_cell(value) -> str:
    """Prefix formula-looking cells with a quote so spreadsheets show them as text (CWE-1236)."""
    s = "" if value is None else str(value)
    return "'" + s if s.startswith(_FORMULA_START) else s


def rule_text(value: str) -> str:
    """Make feed-supplied text safe inside a Suricata msg string."""
    return _CONTROL.sub(" ", value).replace("\\", "").replace('"', "").replace(";", "")
