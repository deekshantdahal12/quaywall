"""Fake secrets. No honest action ever uses one, so seeing one is a sure alarm."""

import base64
import binascii
import json
import re
import secrets
import string
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

MAX_TEXT = 1_000_000
MAX_FORMS = 5_000
MIN_LENGTH = 16


class TooComplex(Exception):
    """The text is too big to check fully, so the call must be blocked."""


def new_canary() -> str:
    letters = string.ascii_letters + string.digits
    return "".join(secrets.choice(letters) for _ in range(24))


def load_canaries(path: Path) -> list[str]:
    values = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(values, list) or not values:
        raise ValueError("the canary file must be a list with at least one value")
    if any(not isinstance(v, str) or len(v) < MIN_LENGTH for v in values):
        raise ValueError(f"each canary must be text of at least {MIN_LENGTH} characters")
    return values


def leaves(value: Any) -> list[str]:
    """Every piece of text inside a JSON value, including the key names."""
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in [str(k), *leaves(v)]]
    if isinstance(value, list):
        return [t for v in value for t in leaves(v)]
    return [str(value)]


def _decode_once(text: str) -> set[str]:
    found = {unquote_plus(text)}
    for source in {text, re.sub(r"\s+", "", text)}:
        for token in re.findall(r"[A-Za-z0-9+/_-]{16,}", source):
            normal = token.replace("-", "+").replace("_", "/")
            # Extra characters in front shift Base64, so try all four positions.
            for start in range(4):
                part = normal[start:]
                part = part[: len(part) - len(part) % 4] if len(part) % 4 == 1 else part
                try:
                    found.add(base64.b64decode(part + "=" * (-len(part) % 4)).decode("latin-1"))
                except (binascii.Error, ValueError):
                    pass
        for token in re.findall(r"[0-9a-fA-F]{16,}", source):
            for start in range(2):
                part = token[start:]
                part = part[: len(part) - len(part) % 2]
                found.add(bytes.fromhex(part).decode("latin-1"))
    return found


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


class CanaryDetector:
    def __init__(self, canaries: list[str]):
        self._canaries = [_squash(c) for c in canaries]

    def found_in(self, value: Any) -> bool:
        """Look for a canary as plain text, URL-encoded, Base64 or hex (3 layers)."""
        text = "\n".join(leaves(value))
        if len(text) > MAX_TEXT:
            raise TooComplex
        seen, layer = {text}, {text}
        for _ in range(4):
            if any(canary in _squash(form) for form in layer for canary in self._canaries):
                return True
            layer = {new for form in layer for new in _decode_once(form)} - seen
            seen |= layer
            if len(seen) > MAX_FORMS:
                raise TooComplex
        return False
