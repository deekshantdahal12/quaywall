"""Hides secrets, and makes invisible characters visible, before anything is logged."""

import re
import unicodedata
from typing import Any

from firewall.canary import CanaryDetector, TooComplex

HIDDEN = "[HIDDEN]"
MAX_SHOWN = 400
SECRET_NAME = re.compile(r"passw(or)?d|secret|token|api[_-]?key|authorization|cookie", re.I)
SECRET_TEXT = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*", re.S), HIDDEN),
    (re.compile(r"(?i)(\w*(?:passw(?:or)?d|secret|token|api[_-]?key))(\s*[:=]\s*)[^\s&]+"), rf"\1\2{HIDDEN}"),
    (re.compile(r"(?i)\bbearer\s+\S+"), f"Bearer {HIDDEN}"),
    (re.compile(r"\b(sk-|ghp_|github_pat_|xox[bp]-|AKIA)[A-Za-z0-9_-]{10,}"), HIDDEN),
]


def _visible(text: str) -> str:
    return "".join(
        c if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf") else f"\\u{ord(c):04x}"
        for c in text
    )


def redact_text(text: str, detector: CanaryDetector | None) -> str:
    try:
        if detector and detector.found_in(text):
            return "[HIDDEN: contains a fake secret]"
    except TooComplex:
        return f"[HIDDEN: {len(text)} characters, too long to check]"
    for pattern, replacement in SECRET_TEXT:
        text = pattern.sub(replacement, text)
    text = _visible(text)
    if len(text) > MAX_SHOWN:
        # Say how much is missing, so nothing can hide in a long tail unnoticed.
        text = f"{text[:MAX_SHOWN]}... [+{len(text) - MAX_SHOWN} more characters not shown]"
    return text


def redact(value: Any, detector: CanaryDetector | None) -> Any:
    if isinstance(value, dict):
        return {
            redact_text(str(k), detector): HIDDEN if SECRET_NAME.search(str(k)) else redact(v, detector)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v, detector) for v in value]
    return redact_text(value, detector) if isinstance(value, str) else value
