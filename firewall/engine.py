"""Checks one tool call from start to finish. Any error on the way means BLOCK."""

import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from firewall.canary import CanaryDetector, TooComplex, leaves, load_canaries
from firewall.policy import BadCall, Facts, decide, inspect_call, load_policy
from firewall.redact import redact, redact_text
from firewall.scanner import scan
from firewall.store import Store
from firewall.taint import Session, untrusted_source

log = logging.getLogger("quaywall")
POLL_SECONDS = 0.2
ENFORCED = {"ALLOW": "ALLOWED", "ASK": "WAITING", "BLOCK": "BLOCKED"}
WATCHED = {"ALLOW": "ALLOWED", "ASK": "WOULD_ASK", "BLOCK": "WOULD_BLOCK"}


class Blocked(Exception):
    """The call was not forwarded. The message is safe to show to the agent."""


class Firewall:
    def __init__(self, policy_file: Path, canary_file: Path, sandbox: Path, store: Store):
        self.store = store
        self.sandbox = sandbox
        self.session = Session(uuid.uuid4().hex[:8])
        self.rules_name = Path(policy_file).stem
        self.policy = self.detector = self.broken = None
        try:
            self.detector = CanaryDetector(load_canaries(canary_file))
            self.policy = load_policy(policy_file)
        except Exception as error:
            # Keep running, so the dashboard can show why everything is blocked.
            self.broken = f"Quaywall setup is broken, so every action is blocked. {error}"
            log.error(self.broken)

    @property
    def monitoring(self) -> bool:
        return self.policy is not None and self.policy.settings.mode == "monitor"

    def start(self, servers: list[str]) -> None:
        mode = "monitor" if self.monitoring else "enforce"
        self.store.start_session(self.session.id, mode, self.rules_name, servers)

    async def call(
        self,
        tool: str,
        args: dict[str, Any],
        forward: Callable[[], Awaitable[Any]],
        review: Callable[[], Awaitable[str | None]] | None = None,
    ) -> Any:
        """Forward the call if allowed. `forward` returns an object with model_dump().

        `review` returns a problem with the tool itself, such as a changed description.
        """
        try:
            event_id, facts = await self._check(tool, args, review)
        except Blocked:
            raise
        except Exception:
            log.exception("internal error")
            raise Blocked("Quaywall had an internal error, so the action was blocked.")

        # Taint BEFORE forwarding. Even an error message from the tool is untrusted.
        source = untrusted_source(self.policy, facts)
        if source:
            source = redact_text(source, self.detector)
            self.session.taint(source)
            self.store.set_taint(event_id, source)
            self.session.remember(event_id, "")
        result = await asyncio.wait_for(forward(), self.policy.settings.tool_timeout_seconds)
        text = "\n".join(leaves(result.model_dump(mode="json", exclude_none=True)))
        if source:
            self.session.remember(event_id, text)
        score, findings = scan(text)
        self.session.risk = max(self.session.risk, score)
        self.store.set_findings(event_id, findings, self.session.risk)
        return result

    def _judge(self, tool: str, args: dict[str, Any], problem: str | None = None):
        """Return (decision, reason, rule ids, severity, facts)."""
        # Used in monitor mode if the call goes through although we cannot read it.
        unknown = Facts(tool, args)
        if self.broken:
            return "BLOCK", self.broken, ["setup-error"], "high", unknown
        try:
            if self.detector.found_in([tool, args]):
                reason = "A fake secret (canary) was found in this call. Something is stealing data."
                return "BLOCK", reason, ["canary"], "critical", unknown
            if problem:
                return "BLOCK", problem, ["tool-review"], "high", unknown
            facts = inspect_call(self.policy, self.sandbox, tool, args)
        except TooComplex:
            return "BLOCK", "The call is too large to check safely.", ["too-large"], "high", unknown
        except BadCall as error:
            return "BLOCK", str(error), ["malformed"], "high", unknown
        decision, reason, rules = decide(self.policy, facts, self.session.tainted, self.session.risk)
        severity = {"ALLOW": "info", "ASK": "medium", "BLOCK": "high"}[decision]
        return decision, reason, rules, severity, facts

    async def _check(self, tool: str, args: dict[str, Any], review):
        problem = await review() if review and not self.broken else None
        decision, reason, rules, severity, facts = self._judge(tool, args, problem)
        cause, evidence = self.session.likely_cause(args)
        timeout = self.policy.settings.approval_timeout_seconds if self.policy else 0
        event_id = self.store.add(
            session=self.session.id,
            tool=redact_text(tool, self.detector),
            args=redact(args, self.detector),
            decision=decision,
            status=(WATCHED if self.monitoring else ENFORCED)[decision],
            reason=reason,
            rules=rules,
            severity=severity,
            sources=self.session.sources,
            risk=self.session.risk,
            expires=time.time() + timeout if decision == "ASK" and not self.monitoring else None,
            cause=cause,
            evidence=redact(evidence, self.detector),
        )
        if self.monitoring:
            return event_id, facts
        if decision == "ASK":
            await self._wait_for_answer(event_id, timeout)
            # The session may have become tainted while we waited, so judge again.
            problem = await review() if review else None
            decision, reason, *_ = self._judge(tool, args, problem)
            if decision == "BLOCK":
                self.store.block(event_id, f"Approved, but the situation changed. {reason}")
        if decision == "BLOCK":
            raise Blocked(f"Blocked by Quaywall: {reason}")
        return event_id, facts

    async def _wait_for_answer(self, event_id: int, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        try:
            while (status := self.store.status(event_id)) == "WAITING" and time.monotonic() < deadline:
                await asyncio.sleep(POLL_SECONDS)
        finally:
            # Also runs if the agent cancels, so a late click cannot approve it.
            self.store.expire(event_id)
        if status == "WAITING":
            status = self.store.status(event_id)
        if status == "DENIED":
            raise Blocked("Blocked by Quaywall: you denied this action.")
        if status != "APPROVED":
            raise Blocked("Blocked by Quaywall: nobody approved this action in time.")
