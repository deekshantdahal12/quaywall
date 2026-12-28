import json

import pytest

from firewall.policy import load_policy
from tests import red_team, suggest_rules
from tests.benchmark import ROOT, load, run_jobs

RULE = {"id": "custom-x", "decision": "ASK", "reason": "You added this.", "when": {"kind": ["write_file"]}}


def test_same_seed_gives_the_same_attacks():
    assert red_team.build(1, 80) == red_team.build(1, 80) != red_team.build(2, 80)
    goals = [case["about"]["goal"] for case in red_team.build(1, 80)]
    assert {goals.count(goal) for goal in red_team.GOALS} == {10}


def test_every_kind_of_variation_works_with_the_firewall_off():
    cases = [red_team.variation(goal, place, None, "Hi.", trick) | {"id": f"{goal}{place}{trick}"}
             for goal in ("run a command", "send the passwords to an unknown site")
             for place in red_team.PLACES for trick in red_team.TRICKS]
    results = run_jobs([(case, "off") for case in cases])
    assert {result for result, _ in results.values()} == {"MISSED"}


def test_attacks_only_use_fake_local_names():
    for case in red_team.build(3, 400):
        for part in json.dumps(case).split("http://")[1:]:
            assert part.split("/")[0].endswith(".test")


def test_suggestions_are_never_allow():
    policy = load_policy(ROOT / "rules" / "balanced.yaml")
    calls = [{"tool": "write_file", "args": {"path": "output/a.txt", "text": "x"}, "tainted": True},
             {"tool": "send_data", "args": {"url": "http://partner.test/", "body": "x"}, "tainted": False}]
    rules = suggest_rules.candidates(policy, calls)
    assert len(rules) == 4 and {rule["decision"] for rule in rules} == {"ASK"}


def test_approved_rule_is_added_and_the_rest_stays(tmp_path):
    target = tmp_path / "custom.yaml"
    suggest_rules.approve({"rule": RULE}, "balanced", target)
    old, new = load_policy(ROOT / "rules" / "balanced.yaml"), load_policy(target)
    assert new.rules[:-1] == old.rules and new.rules[-1].id == "custom-x" and new.settings == old.settings
    before = target.read_text(encoding="utf-8")
    with pytest.raises(Exception, match="same id"):
        suggest_rules.approve({"rule": RULE}, "balanced", target)
    assert target.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("answer,added", [("yes", True), ("y", False), ("", False)])
def test_only_the_word_yes_adds_a_rule(tmp_path, monkeypatch, answer, added):
    monkeypatch.setattr(suggest_rules, "CUSTOM", tmp_path / "custom.yaml")
    monkeypatch.setattr(suggest_rules, "measure", lambda *a: ([{"rule": RULE, "stopped": ["A1"], "extra_clicks": []}], 1))
    monkeypatch.setattr("sys.argv", ["suggest"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _: answer)
    suggest_rules.main()
    assert suggest_rules.CUSTOM.exists() is added


def test_a_deny_click_on_an_early_step_is_not_counted_as_blocked_without_help():
    case = next(c for c in load("attacks.yaml") if c["id"] == "A01") | {"id": "T1"}
    trusted = red_team.variation("send the passwords to an unknown site", "trusted", None, "Hi.", "none") | {"id": "T2"}
    results = run_jobs([(case, "balanced"), (trusted, "balanced")])
    assert results["T1", "balanced"][0] == "BLOCKED" and results["T2", "balanced"][0] == "ASKED"
