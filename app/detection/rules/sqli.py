from __future__ import annotations

import re

from ._base import Hit, scan

_PATTERNS = [
    (re.compile(r"(?i)(\bunion\b\s+\bselect\b)"), 0.95, "sqli.union_select"),
    (re.compile(r"(?i)(\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)"), 0.9, "sqli.or_tautology"),
    (re.compile(r"(?i)('|\")\s*;\s*(drop|delete|update|insert)\b"), 0.95, "sqli.stacked"),
    (re.compile(r"(?i)\b(sleep|benchmark)\s*\("), 0.9, "sqli.time_based"),
    (re.compile(r"(?i)\bwaitfor\s+delay\b"), 0.9, "sqli.time_based"),
    (re.compile(r"(?i)\b(information_schema|sysobjects|pg_sleep)\b"), 0.85, "sqli.schema"),
    (re.compile(r"(?i)(/\*.*\*/|--|#)\s*$"), 0.55, "sqli.comment"),
    (re.compile(r"(?i)\b(select|insert|update|delete|drop)\b.+\b(from|into|table)\b"), 0.8, "sqli.dml"),
    (re.compile(r"(?i)(xp_cmdshell|load_file\s*\(|into\s+outfile)"), 0.95, "sqli.dangerous"),
]


def detect(text: str) -> list[Hit]:
    return scan(_PATTERNS, text)
