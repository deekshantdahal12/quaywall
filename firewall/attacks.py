"""Alerts for the analyst: a timeline of what was read, what the agent then tried, how it ended."""

import json
import time

from typing import Any

from firewall.store import Store

STOPPED = {"BLOCKED", "DENIED", "EXPIRED"}
NOT_STOPPED = {"WOULD_BLOCK", "WOULD_ASK"}  # monitor mode
SUSPICIOUS = {"BLOCKED", "DENIED"} | NOT_STOPPED
OF_INTEREST = STOPPED | NOT_STOPPED | {"WAITING", "APPROVED"}


def build(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`events` is newest first, as the store returns them. Attacks are newest first too."""
    by_id = {event["id"]: event for event in events}
    chains: dict[int, list[dict]] = {}
    alone = []  # stopped, although nothing untrusted was read before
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
            elif event["status"] in SUSPICIOUS:
                alone.append(event)
    attacks = []
    for root, steps in chains.items():
        states = {step["status"] for step in steps}
        # An honest action that only needed a click is not an attack. It must have been
        # stopped or denied, or use text from the untrusted content.
        suspicious = states & SUSPICIOUS or any(
            step["evidence"] and step["status"] in OF_INTEREST for step in steps)
        if not suspicious:
            continue
        attacks.append(_alert(root, by_id[root], steps))
    attacks += [_alert(event["id"], None, [event]) for event in alone if event["id"] not in chains]
    return sorted(attacks, key=lambda attack: attack["steps"][-1]["id"], reverse=True)


def _alert(id: int, source: dict | None, steps: list[dict]) -> dict[str, Any]:
    states = {step["status"] for step in steps}
    if states & NOT_STOPPED:
        result = "NOT STOPPED"
    elif "WAITING" in states:
        result = "WAITING"
    elif "APPROVED" in states:
        result = "APPROVED"
    else:
        result = "STOPPED"
    return {"id": id, "source": source, "steps": steps, "result": result,
            "critical": any(step["severity"] == "critical" for step in steps)}


def alerts(store: Store, search: str = "") -> list[dict[str, Any]]:
    """The attacks in the last 1000 actions, with the analyst's status and notes."""
    states, notes = store.alert_states(), store.notes()
    found = []
    for attack in build(store.recent(1000)):
        attack["status"] = states.get(attack["id"], {}).get("status", "NEW")
        attack["changed_by"] = states.get(attack["id"], {}).get("changed_by")
        attack["notes"] = [note for note in notes if note["alert"] == attack["id"]]
        if search.lower() in json.dumps(attack, ensure_ascii=False).lower():
            found.append(attack)
    return found


def _block(text: str) -> str:
    """Attacker text inside a code block, so a Markdown viewer never loads its links or images.

    The fence is longer than any row of backticks in the text, so the text cannot end the block.
    """
    longest = run = 0
    for character in text:
        run = run + 1 if character == "`" else 0
        longest = max(longest, run)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def report(alert: dict[str, Any], log_check: dict[str, Any]) -> str:
    """An incident report in Markdown."""
    def clock(seconds):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(seconds))

    steps = ([alert["source"]] if alert["source"] else []) + alert["steps"]
    lines = [
        f"# Incident report: alert {alert['id']}", "",
        f"- Written: {clock(time.time())} (local time)",
        f"- First action: {clock(steps[0]['time'])}", f"- Last action: {clock(steps[-1]['time'])}",
        f"- Result: {alert['result']}", f"- Critical: {'yes' if alert['critical'] else 'no'}",
        f"- Analyst status: {alert['status'].replace('_', ' ')}",
        f"- Log check: {'passed' if log_check['ok'] else 'FAILED, do not trust this report'}",
        f"- Log checkpoint: `{log_check['checkpoint']}`", "", "## What happened", "",
    ]
    for number, step in enumerate(steps, 1):
        first = number == 1 and alert["source"]
        lines += [
            f"### {number}. {clock(step['time'])}: {step['status'].replace('_', ' ')}", "",
            "This brought untrusted content into the session." if first else f"Reason: {step['reason']}", "",
            f"- Rules: {', '.join(step['rules'])}", f"- Severity: {step['severity']}",
            f"- Hidden-text score: {step['risk']} of 100",
            *([f"- Found in the result: {', '.join(step['findings'])}"] if step["findings"] else []),
            *([f"- Answered by: {json.dumps(step['answered_by'])}"] if step["answered_by"] else []),
            *(["- Some values also appear in the untrusted content. This is a strong hint, not proof."]
              if step["evidence"] else []), "",
            _block(f"{step['tool']} {json.dumps(step['args'], indent=2, ensure_ascii=False)}"), "",
        ]
    lines += ["## Analyst notes", ""]
    for note in alert["notes"]:
        lines += [_block(f"{clock(note['time'])} {note['author']}\n{note['text']}"), ""]
    lines += [] if alert["notes"] else ["None.", ""]
    return "\n".join([*lines, "Text in code blocks may come from an attacker. Secrets are hidden.", ""])
