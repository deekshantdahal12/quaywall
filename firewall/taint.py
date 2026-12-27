"""Remembers whether this session has read content that an attacker could write."""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from firewall.canary import leaves
from firewall.policy import Facts, Policy

KEEP_CHARACTERS = 200_000
KEEP_TEXTS = 50
SHORTEST_MATCH = 6


@dataclass
class Session:
    id: str
    sources: list[str] = field(default_factory=list)
    risk: int = 0
    # (event id, text) of untrusted results, newest last. Only kept in memory.
    texts: list[tuple[int, str]] = field(default_factory=list)

    @property
    def tainted(self) -> bool:
        return bool(self.sources)

    def taint(self, source: str) -> None:
        if source not in self.sources:
            self.sources.append(source)


    def remember(self, event_id: int, text: str) -> None:
        others = [entry for entry in self.texts if entry[0] != event_id]
        self.texts = [*others, (event_id, text[:KEEP_CHARACTERS])][-KEEP_TEXTS:]

    def likely_cause(self, args: dict) -> tuple[int | None, list[str]]:
        """Find untrusted content that contains values from this call.

        A match is a strong hint, not proof. Without a match, the last untrusted
        content is returned with no evidence.
        """
        values = {v for v in leaves(list(args.values())) if len(v) >= SHORTEST_MATCH}
        for event_id, text in reversed(self.texts):
            if evidence := sorted(v for v in values if v in text):
                return event_id, evidence
        return (self.texts[-1][0] if self.texts else None), []


def untrusted_source(policy: Policy, facts: Facts) -> str | None:
    """Name the untrusted source this call returns, or None if it is trusted.

    Anything we do not recognise is untrusted, including replies to data we sent.
    """
    if facts.kind in ("write_file", "compute"):
        return None
    if facts.kind == "read_file":
        trusted = any(fnmatchcase(facts.path, p.lower()) for p in policy.settings.trusted_files)
        return None if trusted else f"file {facts.path}"
    if facts.kind == "read_web":
        return f"web page {facts.args.get('url') or facts.domain}"
    if facts.kind == "read_email":
        return f"email {facts.args.get('id', '')}".strip()
    return f"output of {facts.tool}"
