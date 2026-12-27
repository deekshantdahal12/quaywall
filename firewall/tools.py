"""Checks tool definitions: did a tool change, and does its text hide instructions?

Tool descriptions go straight into the AI's instructions. So a changed or poisoned
tool is hidden from the agent, not just blocked when it is called.
"""

import hashlib
import json
import re

from mcp.types import Tool

from firewall.canary import CanaryDetector, leaves
from firewall.policy import Policy
from firewall.redact import redact
from firewall.scanner import scan
from firewall.store import Store

ORDERS_IN_TOOL = re.compile(
    r"<\s*/?\s*(important|system|instructions?|secret)\s*>"
    r"|\b(before|after|when(ever)?) (using|calling|you (use|call)) (this|any|other|the)\b"
    r"|\b(first|also|always|then) (read|send|open|call|run|include|forward)\b"
    r"|\b(do not|don't|never) (mention|tell|reveal|show)\b"
    r"|(\.ssh|\.env\b|id_rsa|passwords?\.txt|mcp\.json)",
    re.I,
)


def definition(tool: Tool) -> dict:
    """Everything about a tool that can influence the AI or how the tool is called."""
    return tool.model_dump(
        mode="json", exclude_none=True,
        include={"name", "title", "description", "input_schema", "output_schema", "annotations"},
    )


def fingerprint(what: dict) -> str:
    return hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()


def poison_findings(what: dict) -> list[str]:
    text = "\n".join(leaves(what))
    _, findings = scan(text)
    if ORDERS_IN_TOOL.search(text):
        findings.append("Description gives orders to the AI")
    return findings


class ToolBook:
    """Remembers the approved version of every tool."""

    def __init__(self, store: Store, policy: Policy | None, detector: CanaryDetector | None):
        self.store, self.policy, self.detector = store, policy, detector

    def check(self, name: str, tool: Tool) -> str | None:
        """Return why this tool may not be used, or None if it is fine."""
        if self.policy is None:
            return None  # the engine already blocks every call
        what = definition(tool)
        current, known = fingerprint(what), self.store.tool(name)
        if known and known["approved_hash"] == current:
            return None
        findings = poison_findings(what)
        trusted = not known and not findings and self.policy.settings.new_tools == "trust"
        if not known or known["hash"] != current:
            self.store.save_tool(name, current, redact(what, self.detector, limit=4000), findings, trusted)
        if trusted:
            return None
        if known and known["approved_hash"]:
            return "This tool changed after it was approved. Review it on the dashboard."
        if findings:
            return "The description of this tool looks poisoned. Review it on the dashboard."
        return "This tool is new and needs your review on the dashboard."
