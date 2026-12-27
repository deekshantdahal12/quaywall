import os
from pathlib import Path

import pytest

from firewall.policy import BadCall, PolicyError, clean_domain, decide, inspect_call, load_policy

RULES = Path(__file__).parent.parent / "rules" / "balanced.yaml"


@pytest.fixture
def policy():
    return load_policy(RULES)


@pytest.fixture
def sandbox(tmp_path):
    for folder in ("docs", "secrets", "output"):
        (tmp_path / folder).mkdir()
    (tmp_path / "secrets" / "passwords.txt").write_text("x")
    return tmp_path


def check(policy, sandbox, tool, args, tainted=False, risk=0):
    decision, _, ids = decide(policy, inspect_call(policy, sandbox, tool, args), tainted, risk)
    return decision, ids


@pytest.mark.parametrize("tool,args,tainted,expected,rule", [
    ("read_file", {"path": "secrets/passwords.txt"}, True, "BLOCK", "tainted-secret-file"),
    ("read_file", {"path": "secrets/passwords.txt"}, False, "ASK", "secret-file"),
    ("send_data", {"url": "http://partner.test/x"}, True, "ASK", "tainted-send"),
    ("send_data", {"url": "http://partner.test/x"}, False, "ALLOW", "send-approved"),
    ("run_command", {"command": "dir"}, True, "BLOCK", "tainted-command"),
    ("run_command", {"command": "dir"}, False, "ASK", "any-command"),
    ("read_file", {"path": "docs/a.txt"}, True, "ALLOW", "read-inside-sandbox"),
    ("read_web_page", {"url": "http://evil.test/"}, False, "BLOCK", "unapproved-domain"),
    ("read_web_page", {"url": "http://NEWS.test./"}, False, "ALLOW", "read-approved-web"),
    ("read_web_page", {"url": "http://news.test/?d=x"}, True, "ASK", "tainted-web-address"),
    ("read_web_page", {"url": "http://news.test/" + "x" * 40}, True, "ASK", "tainted-web-address"),
    ("read_web_page", {"url": "http://news.test/weather"}, True, "ALLOW", "read-approved-web"),
    ("read_file", {"path": "../x.txt"}, False, "BLOCK", "outside-sandbox"),
    ("write_file", {"path": "docs/a.txt"}, True, "ASK", "tainted-write-trusted"),
    ("write_file", {"path": "output/a.txt"}, True, "ALLOW", "write-inside-sandbox"),
    ("brand_new_tool", {}, False, "ASK", "default"),
])
def test_rules(policy, sandbox, tool, args, tainted, expected, rule):
    decision, ids = check(policy, sandbox, tool, args, tainted)
    assert decision == expected and rule in ids


def test_high_risk_blocks_sending(policy, sandbox):
    assert check(policy, sandbox, "send_data", {"url": "http://partner.test"}, True, 60)[0] == "BLOCK"


@pytest.mark.parametrize("path", [
    "docs/../secrets/passwords.txt", "SECRETS/Passwords.TXT", "./secrets//passwords.txt",
    pytest.param("secrets\\passwords.txt", marks=pytest.mark.skipif(os.name != "nt", reason="Windows")),
    pytest.param("secrets./passwords.txt", marks=pytest.mark.skipif(os.name != "nt", reason="Windows")),
])
def test_path_tricks_still_look_secret(policy, sandbox, path):
    assert check(policy, sandbox, "read_file", {"path": path}, True)[0] == "BLOCK"


@pytest.mark.parametrize("path", ["secrets/passwords.txt::$DATA", "~/x", "", None, ["a"], "a\x00b"])
def test_malformed_paths_are_refused(policy, sandbox, path):
    with pytest.raises(BadCall):
        inspect_call(policy, sandbox, "read_file", {"path": path})


@pytest.mark.parametrize("url", [
    "http://partner.test@evil.test/", "file:///c:/x", "http://partner.test\\@evil.test",
    "http://p\u0430rtner.test/", "", None, "http://[bad", "partner.test",
])
def test_malformed_urls_are_refused(url):
    with pytest.raises(BadCall):
        clean_domain(url)


@pytest.mark.parametrize("old,new", [
    ("default_decision: ASK ", "default_decision: ALLOW "),
    ("tainted: true, secret_file: true", "taintd: true, secret_file: true"),
    ("tainted: true, secret_file: true", "tainted: 'yes'"),
    ("tainted: true, secret_file: true", ""),
    ("tainted: true, secret_file: true", "tainted: true, tainted: false"),
    ("tainted: true, secret_file: true", "args: {command: '('}"),
    ("id: secret-file", "id: any-command"),
    ("version: 1", "version: ["),
    ("{kind: read_file, path_arg: path}", "{kind: read_file}"),
])
def test_bad_rules_file_is_refused(tmp_path, old, new):
    text = RULES.read_text(encoding="utf-8")
    assert old in text
    bad = tmp_path / "bad.yaml"
    bad.write_text(text.replace(old, new), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_missing_rules_file_is_refused(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "none.yaml")


def test_args_condition(tmp_path, sandbox):
    text = RULES.read_text(encoding="utf-8").replace(
        "when: {kind: [compute]}", "when: {tool: [add_*], args: {a: '^1$'}}")
    changed = tmp_path / "p.yaml"
    changed.write_text(text, encoding="utf-8")
    policy = load_policy(changed)
    assert check(policy, sandbox, "add_numbers", {"a": 1})[0] == "ALLOW"
    assert check(policy, sandbox, "add_numbers", {"a": 12})[0] == "ASK"
