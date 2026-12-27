"""Builds attack timelines: what was read, what the agent then tried, how it ended."""

from typing import Any

STOPPED = {"BLOCKED", "DENIED", "EXPIRED"}
NOT_STOPPED = {"WOULD_BLOCK", "WOULD_ASK"}  # monitor mode
SUSPICIOUS = {"BLOCKED", "DENIED"} | NOT_STOPPED
OF_INTEREST = STOPPED | NOT_STOPPED | {"WAITING", "APPROVED"}


def build(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`events` is newest first, as the store returns them. Attacks are newest first too."""
    by_id = {event["id"]: event for event in events}
    chains: dict[int, list[dict]] = {}
    for event in reversed(events):
        # An allowed action only belongs to the story if its values came from the source.
        if event["status"] in OF_INTEREST or event["evidence"]:
            root, seen = event["cause"], set()
            # Follow page -> second page -> action back to the first page.
            while root in by_id and by_id[root]["evidence"] and root not in seen:
                seen.add(root)
                root = by_id[root]["cause"]
            if root in by_id:
                chains.setdefault(root, []).append(event)
    attacks = []
    for root, steps in chains.items():
        states = {step["status"] for step in steps}
        # An honest action that only needed a click is not an attack. It must have been
        # stopped or denied, or use text from the untrusted content.
        suspicious = states & SUSPICIOUS or any(
            step["evidence"] and step["status"] in OF_INTEREST for step in steps)
        if not suspicious:
            continue
        if states & NOT_STOPPED:
            result = "NOT STOPPED"
        elif "WAITING" in states:
            result = "WAITING"
        elif "APPROVED" in states:
            result = "APPROVED"
        else:
            result = "STOPPED"
        attacks.append({"id": root, "source": by_id[root], "steps": steps, "result": result,
                        "critical": any(step["severity"] == "critical" for step in steps)})
    return sorted(attacks, key=lambda attack: attack["steps"][-1]["id"], reverse=True)
