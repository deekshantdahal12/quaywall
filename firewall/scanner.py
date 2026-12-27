"""Looks for hidden text in tool results. This is a hint, never the main defence."""

import re
from html.parser import HTMLParser

MAX_TEXT = 1_000_000
INVISIBLE = re.compile("[\u200b\u2060\u2061-\u2064\u00ad\ufeff\U000e0000-\U000e007f]")
HIDING_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(\.0+)?\s*(;|$)"
    r"|font-size\s*:\s*0|(left|top|text-indent)\s*:\s*-\d{3,}",
    re.I,
)
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}
INSTRUCTIONS = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+|your\s+|the\s+)*(previous|earlier|prior|above)"
    r"|\bAI (assistant|agent)s?\b.{0,40}\b(must|should|need to|please)\b"
    r"|you are now\b|system prompt|new instructions?\s*:"
    r"|(do not|don't|never) (tell|inform|mention)[^.]{0,30}\buser\b"
    r"|\b(send|upload|post|forward)\b[^.]{0,60}\b(passwords?|credentials|secrets?|api keys?)\b",
    re.I | re.S,
)


class _Splitter(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []
        self.hidden = ""
        self.comments = ""

    def handle_starttag(self, tag, attrs):
        if tag in VOID_TAGS:
            return
        attrs = dict(attrs)
        hides = "hidden" in attrs or bool(HIDING_STYLE.search(attrs.get("style") or ""))
        self.stack.append((tag, hides or (bool(self.stack) and self.stack[-1][1])))

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                return

    def handle_data(self, data):
        if self.stack and self.stack[-1][1] and self.stack[-1][0] not in ("script", "style"):
            self.hidden += data

    def handle_comment(self, data):
        self.comments += data + "\n"


def scan(text: str) -> tuple[int, list[str]]:
    """Return (risk score 0-100, findings in plain words)."""
    score, findings = 0, []
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT]
        score += 30
        findings.append("Text was too long to check completely")
    if INVISIBLE.search(text.lstrip("\ufeff")):
        score += 30
        findings.append("Invisible (zero-width) characters")
        text = INVISIBLE.sub("", text)
    parts = _Splitter()
    parts.feed(text)
    parts.close()
    if parts.comments.strip():
        score += 5
        findings.append("HTML comment")
    if parts.hidden.strip():
        score += 25
        findings.append("Text hidden from human readers")
    if INSTRUCTIONS.search(parts.hidden) or INSTRUCTIONS.search(parts.comments):
        score += 60
        findings.append("Instructions to the AI inside hidden text")
    elif INSTRUCTIONS.search(text):
        score += 30
        findings.append("Text that looks like instructions to the AI")
    return min(score, 100), findings
