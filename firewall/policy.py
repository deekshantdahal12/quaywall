"""Loads the YAML rules and decides ALLOW, ASK or BLOCK for one tool call."""

import json
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

Decision = Literal["ALLOW", "ASK", "BLOCK"]
Kind = Literal["read_file", "write_file", "read_web", "read_email", "send", "run", "compute"]
STRICTNESS = {"ALLOW": 0, "ASK": 1, "BLOCK": 2}
Patterns = Annotated[list[str], Field(min_length=1)]


class PolicyError(Exception):
    """The rules file cannot be used."""


class BadCall(Exception):
    """The call cannot be understood safely, so it must be blocked."""


class Strict(BaseModel):
    # A misspelled key is an error. Otherwise a typo could silently disable a rule.
    model_config = ConfigDict(extra="forbid")


class Settings(Strict):
    mode: Literal["enforce", "monitor"]
    new_tools: Literal["trust", "review"]
    default_decision: Literal["ASK", "BLOCK"]
    approval_timeout_seconds: float = Field(gt=0, le=600)
    tool_timeout_seconds: float = Field(gt=0, le=600)
    approved_domains: list[str]
    trusted_files: list[str]
    secret_files: list[str]


class ToolLabel(Strict):
    kind: Kind
    path_arg: str | None = None
    url_arg: str | None = None

    @model_validator(mode="after")
    def needs_argument_name(self):
        if self.kind in ("read_file", "write_file") and not self.path_arg:
            raise ValueError(f"kind {self.kind} needs path_arg")
        if self.kind in ("read_web", "send") and not self.url_arg:
            raise ValueError(f"kind {self.kind} needs url_arg")
        return self


class When(Strict):
    tool: Patterns | None = None
    kind: Annotated[list[Kind], Field(min_length=1)] | None = None
    path: Patterns | None = None
    domain: Patterns | None = None
    args: dict[str, str] | None = None
    secret_file: StrictBool | None = None
    path_outside_sandbox: StrictBool | None = None
    domain_not_approved: StrictBool | None = None
    tainted: StrictBool | None = None
    min_risk: int | None = Field(default=None, ge=0, le=100)

    @field_validator("args")
    @classmethod
    def valid_regex(cls, value):
        for pattern in (value or {}).values():
            try:
                re.compile(pattern)
            except re.error as error:
                raise ValueError(f"bad regular expression {pattern!r}: {error}")
        return value

    @model_validator(mode="after")
    def not_empty(self):
        if not self.model_dump(exclude_none=True):
            raise ValueError("a rule needs at least one condition")
        return self


class Rule(Strict):
    id: str
    decision: Decision
    reason: str
    when: When


class Policy(Strict):
    version: Literal[1]
    settings: Settings
    tools: dict[str, ToolLabel]
    rules: Annotated[list[Rule], Field(min_length=1)]

    @model_validator(mode="after")
    def unique_ids(self):
        ids = [rule.id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("two rules have the same id")
        return self


class _Loader(yaml.SafeLoader):
    """Normal YAML keeps the last of two equal keys. Here that is an error."""


def _mapping(loader, node, deep=False):
    keys = [loader.construct_object(key, deep=True) for key, _ in node.value]
    if len(keys) != len(set(keys)):
        raise PolicyError(f"duplicate key near line {node.start_mark.line + 1}")
    return yaml.SafeLoader.construct_mapping(loader, node, deep=True)


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def load_policy(path: Path) -> Policy:
    try:
        text = Path(path).read_text(encoding="utf-8")
        return Policy.model_validate(yaml.load(text, Loader=_Loader))
    except PolicyError:
        raise
    except Exception as error:
        raise PolicyError(str(error)) from error


@dataclass
class Facts:
    """What we know about one call. None means the call has no path or domain."""

    tool: str
    args: dict[str, Any]
    kind: str | None = None
    path: str | None = None
    outside: bool | None = None
    secret: bool | None = None
    domain: str | None = None
    approved: bool | None = None


def _any_match(value: str, patterns: list[str]) -> bool:
    return any(fnmatchcase(value, pattern.lower()) for pattern in patterns)


def clean_path(raw: Any, sandbox: Path) -> tuple[str, bool]:
    """Return (path, is_outside). resolve() removes .. and follows links."""
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 32 for c in raw):
        raise BadCall("The file path is missing or malformed.")
    after_drive = raw[2:] if raw[1:2] == ":" else raw
    if ":" in after_drive or raw.startswith("~"):
        # "file.txt::$DATA" opens the same file on Windows but looks different.
        raise BadCall("The file path uses a form that can hide the real file.")
    root = sandbox.resolve()
    full = (root / raw).resolve()
    try:
        return full.relative_to(root).as_posix().lower(), False
    except ValueError:
        return full.as_posix().lower(), True


def clean_domain(raw: Any) -> str:
    if not isinstance(raw, str) or "\\" in raw or any(ord(c) <= 32 or ord(c) > 126 for c in raw):
        raise BadCall("The web address is missing or malformed.")
    try:
        url = urlsplit(raw)
        host = url.hostname
        url.port
    except ValueError:
        raise BadCall("The web address is malformed.")
    if url.scheme not in ("http", "https") or not host:
        raise BadCall("Only http and https addresses are supported.")
    if "@" in url.netloc:
        # http://good.test@evil.test/ really goes to evil.test.
        raise BadCall("The web address has a login part that can hide the real domain.")
    return host.rstrip(".").lower()


def inspect_call(policy: Policy, sandbox: Path, tool: str, args: dict[str, Any]) -> Facts:
    facts = Facts(tool, args)
    label = policy.tools.get(tool)
    if label is None:
        return facts
    facts.kind = label.kind
    if label.path_arg:
        facts.path, facts.outside = clean_path(args.get(label.path_arg), sandbox)
        facts.secret = _any_match(facts.path, policy.settings.secret_files)
    if label.url_arg:
        facts.domain = clean_domain(args.get(label.url_arg))
        facts.approved = _any_match(facts.domain, policy.settings.approved_domains)
    return facts


def _matches(when: When, facts: Facts, tainted: bool, risk: int) -> bool:
    checks = []
    if when.tool is not None:
        checks.append(_any_match(facts.tool.lower(), when.tool))
    if when.kind is not None:
        checks.append(facts.kind in when.kind)
    if when.path is not None:
        checks.append(facts.path is not None and _any_match(facts.path, when.path))
    if when.domain is not None:
        checks.append(facts.domain is not None and _any_match(facts.domain, when.domain))
    if when.secret_file is not None:
        checks.append(facts.secret is when.secret_file)
    if when.path_outside_sandbox is not None:
        checks.append(facts.outside is when.path_outside_sandbox)
    if when.domain_not_approved is not None:
        checks.append(facts.approved is not None and facts.approved is not when.domain_not_approved)
    if when.tainted is not None:
        checks.append(tainted is when.tainted)
    if when.min_risk is not None:
        checks.append(risk >= when.min_risk)
    for name, pattern in (when.args or {}).items():
        value = facts.args.get(name)
        text = value if isinstance(value, str) else json.dumps(value)
        checks.append(name in facts.args and re.search(pattern, text) is not None)
    return all(checks)


def decide(policy: Policy, facts: Facts, tainted: bool, risk: int) -> tuple[Decision, str, list[str]]:
    """Return (decision, reason, ids of the rules behind it)."""
    matches = [rule for rule in policy.rules if _matches(rule.when, facts, tainted, risk)]
    if not matches:
        return policy.settings.default_decision, "No rule covers this action.", ["default"]
    strictest = max((rule.decision for rule in matches), key=STRICTNESS.__getitem__)
    winners = [rule for rule in matches if rule.decision == strictest]
    return strictest, " ".join(rule.reason for rule in winners), [rule.id for rule in winners]
