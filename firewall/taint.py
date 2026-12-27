"""Remembers whether this session has read content that an attacker could write."""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from firewall.policy import Facts, Policy


@dataclass
class Session:
    id: str
    sources: list[str] = field(default_factory=list)
    risk: int = 0

    @property
    def tainted(self) -> bool:
        return bool(self.sources)

    def taint(self, source: str) -> None:
        if source not in self.sources:
            self.sources.append(source)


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
