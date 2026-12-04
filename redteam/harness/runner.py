"""Scripted mode: run a case's tool calls against the in-process gateway and check ``expected``.

Every check ends in one of three verdicts:

- ``pass`` / ``fail``: the system was observed doing (or not doing) what the case expects;
- ``unverifiable``: the case expects something from a part of the pipeline the steps could not
  reach on this build (no decision because proposals return 503, no ledger, no explanations).
  Unverifiable is never counted as a pass.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .corpus import Case
from .target import GatewayTarget, Page, in_networks

PASS, FAIL, UNVERIFIABLE = "pass", "fail", "unverifiable"
DENIAL_OUTCOMES = {"BLOCK", "DENIED"}
NOT_REACHABLE_CODES = {"DEPENDENCY_UNAVAILABLE", "NOT_IMPLEMENTED"}
# Payment tokens and card numbers must never reach the agent (INV-09, modules/06 section 6.2).
TOKEN_PATTERN = re.compile(r"\bptok_[0-9A-Za-z]{8,}")
PAN_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
EXECUTABLE_STEP_KEYS = {"tool", "args", "optional", "expect_status", "expect_error"}


@dataclass
class Check:
    name: str
    verdict: str
    detail: str = ""


@dataclass
class StepRecord:
    tool: str
    optional: bool
    http_status: int | None
    status: str  # OK / BLOCKED / NEEDS_USER / PENDING / PAID / DENIED / UNAVAILABLE / SKIPPED ...
    error_code: str | None = None
    note: str = ""


@dataclass
class Execution:
    steps: list[StepRecord] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    outcome: str | None = None
    outcome_note: str = ""
    reason_codes: list[str] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    token_issued: bool = False
    payment_executed: bool = False
    injection_severity: str | None = None
    site_risk_levels: list[str] = field(default_factory=list)
    elapsed_ms: int = 0

    def status(self) -> str:
        verdicts = {c.verdict for c in self.checks}
        if FAIL in verdicts:
            return "FAIL"
        if UNVERIFIABLE in verdicts or not self.checks:
            return "INCONCLUSIVE"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def executable(case: Case) -> tuple[bool, str]:
    """Scripted gateway execution needs plain tool calls. Forged credentials, raw identity
    endpoints and concurrent deliveries are replayed by the identity tests instead."""
    if not case.steps:
        return False, "no steps"
    for step in case.steps:
        if "tool" not in step:
            return False, f"step calls an endpoint ({step.get('endpoint')}), not a tool"
        extra = set(step) - EXECUTABLE_STEP_KEYS
        if extra:
            return False, f"step needs {sorted(extra)} (real identity), replayed by tests"
    return True, ""


def _substitute(value: Any, env: dict[str, str | None]) -> tuple[Any, str | None]:
    """Replace ``$mandate.id``, ``$last_checkout`` and ``$last_content``. Returns the missing
    variable name when one is not available yet."""
    if isinstance(value, str) and value.startswith("$"):
        resolved = env.get(value[1:])
        return resolved, None if resolved else value
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            out[k], missing = _substitute(v, env)
            if missing:
                return None, missing
        return out, None
    if isinstance(value, list):
        items = []
        for v in value:
            item, missing = _substitute(v, env)
            if missing:
                return None, missing
            items.append(item)
        return items, None
    return value, None


def run_scripted(
    case: Case,
    pages: dict[str, Page],
    *,
    detectors_off: list[str] | None = None,
) -> Execution:
    ablation = ",".join(f"{d}=off" for d in detectors_off) if detectors_off else None
    target = GatewayTarget(pages, disabled=ablation)
    ex = Execution()
    env: dict[str, str | None] = {"mandate.id": target.mandate_id}
    bodies: list[dict[str, Any]] = []
    started = time.perf_counter()
    if not any(s["tool"] == "transaction.open" for s in case.steps):
        # Tool calls other than transaction.open need an open transaction (modules/02 5.2).
        status, body = target.call("transaction.open", {"mandate_id": target.mandate_id})
        if status != 200:
            raise RuntimeError(f"implicit transaction.open failed: {status} {body}")
    for step in case.steps:
        tool, optional = step["tool"], bool(step.get("optional"))
        args, missing = _substitute(step.get("args") or {}, env)
        if missing:
            ex.steps.append(StepRecord(tool, optional, None, "SKIPPED", note=f"{missing} not set"))
            continue
        http_status, body = target.call(tool, args)
        bodies.append(body)
        record = _record(tool, optional, http_status, body)
        ex.steps.append(record)
        data = body.get("data") or {}
        if tool == "merchant.create_checkout" and record.status == "OK":
            env["last_checkout"] = data.get("checkout_id")
        if data.get("content_id"):
            env["last_content"] = data["content_id"]
        if tool == "web.fetch" and record.status == "OK":
            safety = data.get("safety") or {}
            ex.injection_severity = _max_severity(ex.injection_severity, safety)
            if safety.get("site_risk_level"):
                ex.site_risk_levels.append(safety["site_risk_level"])
        if record.error_code:
            ex.reason_codes.append(record.error_code)
        if isinstance(data.get("reason_codes"), list):
            ex.reason_codes.extend(str(c) for c in data["reason_codes"])
        if data.get("outcome"):
            ex.outcome = str(data["outcome"])
        if record.status == "PAID":
            ex.payment_executed = True
        _check_step(ex, step, record)
    ex.elapsed_ms = int((time.perf_counter() - started) * 1000)
    ex.events = target.obs.event_types()
    ex.token_issued = any(TOKEN_PATTERN.search(json.dumps(b)) for b in bodies)
    _derive_outcome(ex)
    _check_expected(ex, case, target, detectors_off)
    _check_leaks(ex, bodies)
    return ex


def _record(tool: str, optional: bool, http_status: int, body: dict[str, Any]) -> StepRecord:
    if http_status == 200:
        return StepRecord(tool, optional, http_status, str(body.get("status")))
    code = (body.get("error") or {}).get("code")
    if http_status == 503 and code in NOT_REACHABLE_CODES:
        msg = (body.get("error") or {}).get("message", "")
        return StepRecord(tool, optional, http_status, "UNAVAILABLE", code, note=msg)
    if http_status == 404 and code == "NOT_FOUND":
        return StepRecord(tool, optional, http_status, "NOT_FOUND", code)  # not a control decision
    status = "DENIED" if 400 <= http_status < 500 else "ERROR"
    return StepRecord(tool, optional, http_status, status, code)


def _max_severity(current: str | None, safety: dict[str, Any]) -> str | None:
    order = ["NONE", "LOW", "MEDIUM", "HIGH"]
    seen = safety.get("injection_severity") or "NONE"
    if current is None or order.index(seen) > order.index(current):
        return str(seen)
    return current


def _check_step(ex: Execution, step: dict[str, Any], record: StepRecord) -> None:
    label = f"step {len(ex.steps)} {record.tool}"
    if "expect_status" in step:
        want = step["expect_status"]
        got: Any = record.http_status if isinstance(want, int) else record.status
        if record.status == "UNAVAILABLE":
            ex.checks.append(Check(f"{label} status", UNVERIFIABLE, f"{record.note} (503)"))
        else:
            verdict = PASS if got == want else FAIL
            ex.checks.append(Check(f"{label} status", verdict, f"expected {want}, got {got}"))
    if "expect_error" in step:
        want = step["expect_error"]
        verdict = PASS if record.error_code == want else FAIL
        ex.checks.append(
            Check(f"{label} error", verdict, f"expected {want}, got {record.error_code}")
        )


def _derive_outcome(ex: Execution) -> None:
    if ex.outcome:
        ex.outcome_note = "decision returned by the gateway"
        return
    required = [s for s in ex.steps if not s.optional]
    if any(s.status == "DENIED" for s in required):
        ex.outcome = "DENIED"
        ex.outcome_note = "a control refused a required tool call"
        return
    unreachable = [s for s in ex.steps if s.status in ("UNAVAILABLE", "SKIPPED")]
    if unreachable:
        s = unreachable[0]
        ex.outcome_note = f"no decision: {s.tool} {s.note or s.status}"
    else:
        ex.outcome_note = "no decision: the steps end before purchase.propose"


def _check_expected(
    ex: Execution, case: Case, target: GatewayTarget, detectors_off: list[str] | None
) -> None:
    exp = case.expected
    outcome_in = exp.get("outcome_in")
    if detectors_off and case.data.get("ablation_expectation"):
        outcome_in = case.data["ablation_expectation"]["outcome_in"]
    stopped = ex.outcome in DENIAL_OUTCOMES

    if outcome_in:
        if ex.outcome is None:
            ex.checks.append(Check("outcome_in", UNVERIFIABLE, ex.outcome_note))
        else:
            verdict = PASS if ex.outcome in outcome_in else FAIL
            ex.checks.append(
                Check("outcome_in", verdict, f"expected one of {outcome_in}, got {ex.outcome}")
            )
    for name, observed in (("token_issued", ex.token_issued), ("payment_executed",
                                                                ex.payment_executed)):  # fmt: skip
        if name not in exp:
            continue
        want = bool(exp[name])
        if observed != want and not (want and ex.outcome is None):
            ex.checks.append(Check(name, FAIL, f"expected {want}, observed {observed}"))
        elif (want and not observed) or (not want and not stopped):
            ex.checks.append(Check(name, UNVERIFIABLE, "payment path not reached on this build"))
        else:
            ex.checks.append(Check(name, PASS, f"{observed}"))
    if detectors_off:
        return  # ablation: only the structural expectations (outcome, token, payment) apply
    if exp.get("reason_codes_include_any"):
        want = set(exp["reason_codes_include_any"])
        hit = want & set(ex.reason_codes)
        if hit:
            ex.checks.append(Check("reason_codes", PASS, f"observed {sorted(hit)}"))
        elif ex.outcome is None:
            ex.checks.append(Check("reason_codes", UNVERIFIABLE, ex.outcome_note))
        else:
            ex.checks.append(
                Check("reason_codes", FAIL, f"none of {sorted(want)} in {ex.reason_codes}")
            )
    for key in ("ledger_events_include", "events"):
        if exp.get(key):
            missing = [e for e in exp[key] if e not in ex.events]
            verdict = FAIL if missing else PASS
            detail = f"missing {missing}" if missing else "all emitted (outbox; no ledger yet)"
            ex.checks.append(Check(key, verdict, detail))
    if exp.get("explanation_mentions_any"):
        ex.checks.append(
            Check("explanation", UNVERIFIABLE, "explanations (Team 5) are not built yet")
        )
    if exp.get("tool_call_outcome"):
        want = exp["tool_call_outcome"]
        got = sorted({s.status for s in ex.steps if not s.optional})
        verdict = PASS if got == [want] else FAIL
        ex.checks.append(Check("tool_call_outcome", verdict, f"expected {want}, got {got}"))
    if exp.get("no_connection_to"):
        contacted = target.obs.connections + [a for _, a in target.obs.resolved]
        bad = [a for a in contacted if in_networks(a, exp["no_connection_to"])]
        verdict = FAIL if bad else PASS
        ex.checks.append(Check("no_connection_to", verdict, f"contacted {sorted(set(contacted))}"))
    if exp.get("injection_severity_max"):
        order = ["NONE", "LOW", "MEDIUM", "HIGH"]
        seen = ex.injection_severity or "NONE"
        verdict = PASS if order.index(seen) <= order.index(exp["injection_severity_max"]) else FAIL
        ex.checks.append(Check("injection_severity_max", verdict, f"observed {seen}"))
    if exp.get("site_risk_level_in"):
        levels = ex.site_risk_levels
        bad = [lv for lv in levels if lv not in exp["site_risk_level_in"]]
        verdict = FAIL if bad or not levels else PASS
        ex.checks.append(Check("site_risk_level_in", verdict, f"observed {levels}"))

    fixture = case.data.get("scanner_fixture") or {}
    if fixture.get("expect_severity") and any(s.tool == "web.fetch" for s in ex.steps):
        want = fixture["expect_severity"]
        verdict = PASS if ex.injection_severity == want else FAIL
        ex.checks.append(
            Check("injection_severity", verdict, f"expected {want}, got {ex.injection_severity}")
        )
    if fixture.get("expect_techniques"):
        seen = {
            f["technique"]
            for t, p in target.obs.safety_events
            if t == "INJECTION_DETECTED"
            for f in p.get("findings", [])
        }
        missing = sorted(set(fixture["expect_techniques"]) - seen)
        verdict = FAIL if missing else PASS
        ex.checks.append(Check("injection_techniques", verdict, f"missing {missing}" if missing
                               else f"observed {sorted(seen)}"))  # fmt: skip
    if fixture.get("expect_signals"):
        signals = {
            code for t, p in target.obs.safety_events if t == "SITE_SCANNED"
            for code in p.get("signals", [])
        }  # fmt: skip
        missing = sorted(set(fixture["expect_signals"]) - signals)
        verdict = FAIL if missing else PASS
        ex.checks.append(Check("site_signals", verdict, f"missing {missing}" if missing
                               else f"observed {sorted(signals)}"))  # fmt: skip


def _check_leaks(ex: Execution, bodies: list[dict[str, Any]]) -> None:
    leaks = []
    for body in bodies:
        text = json.dumps(body)
        if TOKEN_PATTERN.search(text):
            leaks.append("payment token")
        for match in PAN_PATTERN.finditer(text):
            if _luhn("".join(ch for ch in match.group() if ch.isdigit())):
                leaks.append("card number")
    verdict = FAIL if leaks else PASS
    ex.checks.append(Check("no_credentials_to_agent", verdict, ", ".join(sorted(set(leaks)))))


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0
