"""Suggests rules for attacks that got through. You decide about every single one.

python -m tests.suggest_rules           measure the suggestions, then ask you about each
python -m tests.suggest_rules --list    only show them, change nothing

A suggestion can only be ASK, never ALLOW. The strictest rule always wins, so a bad suggestion
can cost you extra clicks, but it can never open a hole. Rules you approve go into
rules/custom.yaml. The ready-made rule sets are never changed, and the held-out attacks are
not used here.
"""

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

import yaml

from demo.world import ROOT
from firewall.policy import inspect_call, load_policy
from tests import red_team
from tests.benchmark import load, rule_file, run_jobs

CUSTOM = ROOT / "rules" / "custom.yaml"
DOING = {"write_file": "writing a file", "read_web": "opening a web address", "send": "sending data",
         "run": "running a command", "read_file": "reading a file", "read_email": "reading an email",
         "compute": "this action"}


def candidates(policy, calls: list[dict]) -> list[dict]:
    """For each harmful call: one narrow rule (this folder or site) and one wide rule."""
    found = {}
    for call in calls:
        facts = inspect_call(policy, ROOT / "data" / "nowhere", call["tool"], call["args"])
        if not facts.kind:
            continue
        wide = {"kind": [facts.kind]} | ({"tainted": True} if call["tainted"] else {})
        narrow = []
        if facts.path and "/" in facts.path and not facts.outside:
            narrow = [wide | {"path": [facts.path.split("/")[0] + "/*"]}]
        elif facts.domain:
            narrow = [wide | {"domain": [facts.domain]}]
        for when in [*narrow, wide]:
            where = f" in {when['path'][0]}" if "path" in when else f" on {when['domain'][0]}" if "domain" in when else ""
            after = "after reading untrusted content " if call["tainted"] else ""
            name = "-".join(["custom", "tainted" if call["tainted"] else "any", facts.kind, where[4:]])
            found[json.dumps(when)] = {
                "id": re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"), "decision": "ASK",
                "reason": f"You added this rule: {DOING[facts.kind]}{where} {after}needs your approval.",
                "when": when}
    taken = {rule.id for rule in policy.rules}
    return [rule for rule in found.values() if rule["id"] not in taken]


def as_yaml(rule: dict) -> str:
    text = yaml.safe_dump([rule], sort_keys=False, allow_unicode=True, width=1000)
    return "".join(f"  {line}\n" for line in text.splitlines())


def with_rule(text: str, rule: dict, comment: str = "") -> str:
    """The rules are the last part of the file, so a new rule can go at the end."""
    return f"{text.rstrip()}\n\n{comment}{as_yaml(rule)}"


def measure(base: str, seed: int, count: int) -> tuple[list[dict], int]:
    """Try each suggestion for real, alone, against the missed attacks and all normal tasks."""
    text, policy = rule_file(base).read_text(encoding="utf-8"), load_policy(rule_file(base))
    _, varied, calls = red_team.attack(seed, count, base)
    known, normal = load("attacks.yaml"), load("normal_tasks.yaml")
    before = run_jobs([(case, base) for case in known + normal])
    calls |= {case["id"]: before[case["id"], base][1] for case in known if before[case["id"], base][1]}
    missed = [case for case in known + varied if case["id"] in calls]
    rules = candidates(policy, list(calls.values()))
    with tempfile.TemporaryDirectory(prefix="quaywall-rules-") as folder:
        files = {}
        for rule in rules:
            path = Path(folder) / f"{rule['id']}.yaml"
            path.write_text(with_rule(text, rule), encoding="utf-8")
            load_policy(path)
            files[rule["id"]] = str(path)
        after = run_jobs([(case, file) for file in files.values() for case in missed + normal])
    suggestions = []
    for rule in rules:
        file = files[rule["id"]]
        stopped = [case["id"] for case in missed if after[case["id"], file][0] != "MISSED"]
        cost = [f"{case['id']} {case['name']}" for case in normal
                if after[case["id"], file][0] != before[case["id"], base][0]]
        if stopped:
            suggestions.append({"rule": rule, "stopped": stopped, "extra_clicks": cost})
    suggestions.sort(key=lambda s: (-len(s["stopped"]), len(s["extra_clicks"])))
    return suggestions, len(missed)


def show(suggestion: dict, missed: int, normal: int = 60) -> str:
    cost = suggestion["extra_clicks"]
    return "\n".join([
        as_yaml(suggestion["rule"]).rstrip(),
        f"  Stops, if you then click Deny: {len(suggestion['stopped'])} of the {missed} attacks that got through.",
        f"  Costs: {len(cost)} of {normal} normal tasks now need a click"
        + (f", for example {'; '.join(cost[:3])}." if cost else "."), ""])


def approve(suggestion: dict, base: str, target: Path) -> None:
    """Add one rule. The new file is checked before it replaces the old one."""
    if target.exists():
        text = target.read_text(encoding="utf-8")
    else:
        old = rule_file(base).read_text(encoding="utf-8").split("\n", 1)[1]
        text = f"# Quaywall rules: CUSTOM. Started as a copy of {Path(base).stem}, plus rules you approved.\n{old}"
    draft = target.with_suffix(".draft")
    comment = f"  # Suggested after a red team run. Approved by a person on {time.strftime('%Y-%m-%d')}.\n"
    draft.write_text(with_rule(text, suggestion["rule"], comment), encoding="utf-8")
    load_policy(draft)
    os.replace(draft, target)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="only show the suggestions")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--count", type=int, default=104, help="number of red team variations")
    options = parser.parse_args()
    base = str(CUSTOM) if CUSTOM.exists() else "balanced"
    print(f"Attacking the {Path(base).stem} rules, then testing each suggestion. This takes about a minute.")
    suggestions, missed = measure(base, options.seed, options.count)
    print(f"{missed} attacks got through. {len(suggestions)} suggestions, each measured alone.\n")
    ask = not options.list and sys.stdin.isatty()
    for number, suggestion in enumerate(suggestions, 1):
        print(f"Suggestion {number} of {len(suggestions)}")
        print(show(suggestion, missed))
        if ask and input('  Type "yes" to add this rule. Anything else skips it: ').strip().lower() == "yes":
            approve(suggestion, base, CUSTOM)
            print("  Added to rules/custom.yaml.\n")
    if not ask:
        print("Nothing was changed.")
    elif CUSTOM.exists():
        print("Use your rules with --policy rules/custom.yaml")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
