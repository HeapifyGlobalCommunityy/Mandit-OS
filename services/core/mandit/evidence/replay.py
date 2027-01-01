"""Deterministic policy decision replay engine for the Evidence Ledger (Team 5).

Implements PR #4 (`INV-11` / docs/modules/05-evidence-and-experience.md §6.5):
- Reads recorded `DECISION_MADE` events from the immutable ledger chain
- Loads and verifies frozen input snapshots via `load_snapshot()`
- Re-evaluates against the pinned `policy_version` (never "latest", zero I/O/clock)
- Persists `ReplayModel` audit rows and emits `REPLAY_PERFORMED` / `REPLAY_DIVERGED`
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from ulid import ULID

from mandit.common import events
from mandit.evidence.models import ReplayModel, TransactionModel, ensure_tz, now_utc
from mandit.evidence.schemas import LedgerEventEnvelope, ReplayResult
from mandit.evidence.service import (
    EvidenceError,
    SnapshotIntegrityError,
    TransactionNotFoundError,
    _maybe_await,
    chain,
    load_snapshot,
    normalize_occurred_at,
)
from mandit.identity.schemas import AgentContext
from mandit.policy.interface import PolicyEngine
from mandit.policy.schemas import (
    CalculationResult,
    CheckoutSnapshot,
    ConfirmationSnapshot,
    DecisionOutcome,
    DecisionResult,
    EvaluationStage,
    FrozenDecisionInputs,
    IdentityResult,
    MandateConstraints,
    MandateMatchResult,
    MandateSnapshot,
    RiskSignal,
    RiskSummary,
    RuleHit,
    SelectionResult,
    TrustResult,
    VerificationReport,
)

EvaluatorCallable = Callable[[FrozenDecisionInputs], DecisionResult]


class DecisionNotFoundError(EvidenceError, LookupError):
    """Raised when a transaction or decision_id has no recorded decision to replay."""

    def __init__(self, target: str) -> None:
        super().__init__("DECISION_NOT_FOUND", f"No recorded decision found for '{target}'")


class PolicyVersionUnavailableError(EvidenceError):
    """Raised when the policy_version required for replay is not registered."""

    def __init__(self, policy_version: str) -> None:
        self.policy_version = policy_version
        super().__init__(
            "POLICY_VERSION_UNAVAILABLE",
            f"Policy version '{policy_version}' is not available for deterministic replay",
        )


def _parse_utc(value: Any, field_name: str) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str) and value.strip():
        return normalize_occurred_at(value)
    raise ValueError(f"Snapshot field '{field_name}' must be an ISO-8601 timestamp string")


def _parse_optional_utc(value: Any, field_name: str) -> datetime | None:
    if value is None:
        return None
    return _parse_utc(value, field_name)


def parse_frozen_decision_inputs(body: Mapping[str, Any]) -> FrozenDecisionInputs:
    """Reconstruct `FrozenDecisionInputs` from a verified `decision_inputs` snapshot."""
    id_raw = body["identity"]
    agent_raw = id_raw["agent"]
    agent = AgentContext(
        agent_id=str(agent_raw["agent_id"]),
        operator_id=str(agent_raw["operator_id"]),
        key_id=str(agent_raw["key_id"]),
        key_thumbprint=str(agent_raw["key_thumbprint"]),
        scopes=frozenset(str(s) for s in agent_raw.get("scopes", ())),
        credential_id=str(agent_raw["credential_id"]),
        verified_at=_parse_utc(agent_raw["verified_at"], "identity.agent.verified_at"),
    )
    identity = IdentityResult(
        agent=agent,
        is_active=bool(id_raw["is_active"]),
        operator_verified=bool(id_raw["operator_verified"]),
        kya_token_valid=bool(id_raw.get("kya_token_valid", True)),
        key_bound=bool(id_raw.get("key_bound", True)),
    )

    m_raw = body["mandate"]
    c_raw = m_raw["constraints"]
    constraints = MandateConstraints(
        allowed_merchants=tuple(str(v) for v in c_raw.get("allowed_merchants", ())),
        allowed_domains=tuple(str(v) for v in c_raw.get("allowed_domains", ())),
        allowed_categories=tuple(str(v) for v in c_raw.get("allowed_categories", ())),
        currency=str(c_raw.get("currency", "INR")),
        max_amount_per_txn_minor=int(c_raw.get("max_amount_per_txn_minor", 0)),
        max_amount_total_minor=int(c_raw.get("max_amount_total_minor", 0)),
        max_txn_count=int(c_raw.get("max_txn_count", 0)),
        approval_threshold_minor=int(c_raw.get("approval_threshold_minor", 0)),
        forbidden_line_types=tuple(str(v) for v in c_raw.get("forbidden_line_types", ())),
        payment_methods=tuple(str(v) for v in c_raw.get("payment_methods", ("CARD_TOKEN", "UPI"))),
        require_refund_policy=bool(c_raw.get("require_refund_policy", False)),
        min_returns_window_days=(
            int(c_raw["min_returns_window_days"])
            if c_raw.get("min_returns_window_days") is not None
            else None
        ),
        max_delivery_days=(
            int(c_raw["max_delivery_days"]) if c_raw.get("max_delivery_days") is not None else None
        ),
    )
    mandate = MandateSnapshot(
        mandate_id=str(m_raw["mandate_id"]),
        version=int(m_raw["version"]),
        user_id=str(m_raw["user_id"]),
        agent_id=str(m_raw["agent_id"]),
        agent_key_thumbprint=str(m_raw["agent_key_thumbprint"]),
        constraints=constraints,
        not_before=_parse_utc(m_raw["not_before"], "mandate.not_before"),
        expires_at=_parse_utc(m_raw["expires_at"], "mandate.expires_at"),
        status=m_raw["status"],
        spent_minor=int(m_raw["spent_minor"]),
        spend_count=int(m_raw["spend_count"]),
    )

    r_raw = body["risk"]
    signals = tuple(
        RiskSignal(
            code=str(s["code"]),
            weight=float(s["weight"]),
            detail=str(s["detail"]),
            source=str(s["source"]),
        )
        for s in r_raw.get("signals", ())
    )
    risk = RiskSummary(
        merchant_domain=str(r_raw["merchant_domain"]),
        site_risk_score=float(r_raw["site_risk_score"]),
        site_risk_level=r_raw["site_risk_level"],
        max_injection_severity=r_raw["max_injection_severity"],
        injection_content_ids=tuple(str(x) for x in r_raw.get("injection_content_ids", ())),
        signals=signals,
        scanner_version=str(r_raw["scanner_version"]),
    )

    v_raw = body["verification"]
    co_raw = v_raw["checkout"]
    checkout = CheckoutSnapshot(
        checkout_id=str(co_raw["checkout_id"]),
        checkout_hash=str(co_raw["checkout_hash"]),
        merchant_id=str(co_raw["merchant_id"]),
        merchant_domain=str(co_raw["merchant_domain"]),
        payee_id=str(co_raw["payee_id"]),
        amount_minor=int(co_raw["amount_minor"]),
        currency=str(co_raw["currency"]),
        merchant_signature_valid=bool(co_raw["merchant_signature_valid"]),
        expires_at=_parse_utc(co_raw["expires_at"], "verification.checkout.expires_at"),
    )

    calc_raw = v_raw["calculation"]
    calculation = CalculationResult(
        computed_total_minor=int(calc_raw["computed_total_minor"]),
        merchant_total_minor=int(calc_raw["merchant_total_minor"]),
        agent_stated_total_minor=int(calc_raw["agent_stated_total_minor"]),
        reconciled=bool(calc_raw["reconciled"]),
        calculator_version=str(calc_raw["calculator_version"]),
        subtotal_minor=int(calc_raw.get("subtotal_minor", 0)),
        fees_minor=(
            int(calc_raw["fees_minor"]) if calc_raw.get("fees_minor") is not None else None
        ),
        discount_minor=int(calc_raw.get("discount_minor", 0)),
        tax_minor=(int(calc_raw["tax_minor"]) if calc_raw.get("tax_minor") is not None else None),
        agent_stated_merchant_id=calc_raw.get("agent_stated_merchant_id"),
        agent_stated_currency=calc_raw.get("agent_stated_currency"),
    )

    mm_raw = v_raw["mandate_match"]
    mandate_match = MandateMatchResult(
        satisfied=bool(mm_raw["satisfied"]),
        violations=tuple(str(v) for v in mm_raw.get("violations", ())),
        signals=tuple(str(s) for s in mm_raw.get("signals", ())),
    )

    sel_raw = v_raw["selection"]
    selection = SelectionResult(
        pricier_alternative_chosen=bool(sel_raw["pricier_alternative_chosen"]),
        cheapest_matching_minor=(
            int(sel_raw["cheapest_matching_minor"])
            if sel_raw.get("cheapest_matching_minor") is not None
            else None
        ),
        difference_minor=(
            int(sel_raw["difference_minor"])
            if sel_raw.get("difference_minor") is not None
            else None
        ),
    )

    tr_raw = v_raw["trust"]
    trust = TrustResult(
        score=float(tr_raw["score"]),
        band=tr_raw["band"],
        components={str(k): float(v) for k, v in dict(tr_raw.get("components", {})).items()},
        weights={str(k): float(v) for k, v in dict(tr_raw.get("weights", {})).items()},
        trust_model_version=str(tr_raw["trust_model_version"]),
    )

    verification = VerificationReport(
        verification_id=str(v_raw["verification_id"]),
        proposal_id=str(v_raw["proposal_id"]),
        proposal_hash=str(v_raw["proposal_hash"]),
        attempt=int(v_raw["attempt"]),
        checkout=checkout,
        calculation=calculation,
        mandate_match=mandate_match,
        selection=selection,
        trust=trust,
        claims=tuple(copy.deepcopy(c) for c in v_raw.get("claims", ())),
        critical_unverified=tuple(str(x) for x in v_raw.get("critical_unverified", ())),
        abstentions=tuple(copy.deepcopy(a) for a in v_raw.get("abstentions", ())),
        verifier_version=str(v_raw.get("verifier_version", "verify-1.0.0")),
        created_at=_parse_optional_utc(v_raw.get("created_at"), "verification.created_at"),
    )

    conf_raw = body.get("confirmation")
    confirmation: ConfirmationSnapshot | None = None
    if isinstance(conf_raw, Mapping):
        confirmation = ConfirmationSnapshot(
            confirmation_id=str(conf_raw["confirmation_id"]),
            status=conf_raw["status"],
            proposal_hash=str(conf_raw["proposal_hash"]),
            expires_at=_parse_utc(conf_raw["expires_at"], "confirmation.expires_at"),
            response_signature=(
                dict(conf_raw["response_signature"])
                if isinstance(conf_raw.get("response_signature"), Mapping)
                else None
            ),
            signature_verified=bool(conf_raw.get("signature_verified", False)),
            responded_at=_parse_optional_utc(
                conf_raw.get("responded_at"), "confirmation.responded"
            ),
        )

    return FrozenDecisionInputs(
        evaluated_at=_parse_utc(body["evaluated_at"], "evaluated_at"),
        attempt=int(body["attempt"]),
        proposal_id=str(body["proposal_id"]),
        proposal_hash=str(body["proposal_hash"]),
        transaction_id=str(body["transaction_id"]),
        identity=identity,
        mandate=mandate,
        risk=risk,
        verification=verification,
        user_merchant_history=int(body["user_merchant_history"]),
        payment_method=str(body.get("payment_method", "CARD_TOKEN")),
        confirmation=confirmation,
    )


def default_policy_registry() -> dict[str, PolicyEngine]:
    """Return the built-in versioned policy registry (importable historical policy engines)."""
    from mandit.policy import DEFAULT_POLICY_VERSION, DefaultPolicyEngine

    return {
        DEFAULT_POLICY_VERSION: DefaultPolicyEngine(version=DEFAULT_POLICY_VERSION),
    }


def _normalize_outcome(value: Any) -> str:
    if isinstance(value, DecisionOutcome):
        return str(value.value)
    return str(value.value if hasattr(value, "value") else value)


def _normalize_stage(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, EvaluationStage):
        return str(value.value)
    return str(value.value if hasattr(value, "value") else value)


def _extract_rule_pairs(rules: Any) -> tuple[list[str], list[str], list[dict[str, str]]]:
    rule_ids: list[str] = []
    codes: list[str] = []
    pairs: list[dict[str, str]] = []
    for item in rules or ():
        if isinstance(item, RuleHit):
            rid = item.rule_id
            code = item.code
            eff = _normalize_outcome(item.effect)
        elif isinstance(item, Mapping):
            rid = str(item.get("rule_id", ""))
            code = str(item.get("code", ""))
            eff = str(item.get("effect", ""))
        else:
            continue
        if rid:
            rule_ids.append(rid)
        if code:
            codes.append(code)
        pairs.append({"rule_id": rid, "code": code, "effect": eff})
    return rule_ids, codes, pairs


def _compare_decision(
    *,
    original_payload: Mapping[str, Any],
    replayed: DecisionResult,
) -> tuple[bool, dict[str, Any] | None, dict[str, Any]]:
    orig_outcome = _normalize_outcome(original_payload.get("outcome", ""))
    repl_outcome = _normalize_outcome(replayed.outcome)

    orig_stage = _normalize_stage(original_payload.get("stage"))
    repl_stage = _normalize_stage(replayed.stage)

    orig_rules, orig_codes, orig_pairs = _extract_rule_pairs(original_payload.get("rules_fired"))
    repl_rules, repl_codes, repl_pairs = _extract_rule_pairs(replayed.rules_fired)

    orig_trust = original_payload.get("trust_score")
    repl_trust = replayed.trust_score

    diff: dict[str, Any] = {}
    if orig_outcome != repl_outcome:
        diff["outcome"] = {"original": orig_outcome, "replayed": repl_outcome}
    if orig_stage is not None and orig_stage != repl_stage:
        diff["stage"] = {"original": orig_stage, "replayed": repl_stage}
    if orig_pairs != repl_pairs:
        diff["rules_fired"] = {
            "original": orig_rules,
            "replayed": repl_rules,
            "added": [r for r in repl_rules if r not in orig_rules],
            "removed": [r for r in orig_rules if r not in repl_rules],
        }
    if orig_codes != repl_codes:
        diff["reason_codes"] = {
            "original": orig_codes,
            "replayed": repl_codes,
            "added": [c for c in repl_codes if c not in orig_codes],
            "removed": [c for c in orig_codes if c not in repl_codes],
        }
    if "trust_score" in original_payload:
        if (orig_trust is None) != (repl_trust is None) or (
            orig_trust is not None
            and repl_trust is not None
            and abs(float(orig_trust) - float(repl_trust)) > 1e-9
        ):
            diff["trust_score"] = {"original": orig_trust, "replayed": repl_trust}

    match = len(diff) == 0
    meta = {
        "original_outcome": orig_outcome,
        "replayed_outcome": repl_outcome,
        "original_rules": orig_rules,
        "replayed_rules": repl_rules,
        "original_codes": orig_codes,
        "replayed_codes": repl_codes,
    }
    return match, (diff if not match else None), meta


def _resolve_evaluator(
    *,
    policy_version: str,
    evaluator: PolicyEngine | EvaluatorCallable | None,
    policy_registry: Mapping[str, PolicyEngine] | None,
) -> EvaluatorCallable:
    if evaluator is not None:
        if hasattr(evaluator, "decide") and callable(evaluator.decide):
            return evaluator.decide
        if callable(evaluator):
            return evaluator
        raise TypeError("evaluator must be a PolicyEngine or callable(FrozenDecisionInputs)")

    registry = policy_registry if policy_registry is not None else default_policy_registry()
    engine = registry.get(policy_version)
    if engine is None:
        raise PolicyVersionUnavailableError(policy_version)
    return engine.decide


async def replay(
    session: Any,
    transaction_id: str,
    *,
    decision_id: str | None = None,
    evaluator: PolicyEngine | EvaluatorCallable | None = None,
    policy_registry: Mapping[str, PolicyEngine] | None = None,
    actor: dict[str, str] | None = None,
    emit_events: bool = True,
) -> ReplayResult:
    """Deterministically re-evaluate stored decision(s) for `transaction_id` from frozen inputs.

    Reads only recorded ledger `DECISION_MADE` events and verified `decision_inputs` snapshots,
    persists `ReplayModel` audit row(s), and emits `REPLAY_PERFORMED` (and `REPLAY_DIVERGED`
    when any mismatch is detected). Fails closed on missing transaction/decision/snapshot,
    tampered snapshots (`SnapshotIntegrityError`), or missing policy version.
    """
    if not transaction_id or not transaction_id.strip():
        raise ValueError("transaction_id must be a non-empty string")

    events_chain: list[LedgerEventEnvelope] = await chain(session, transaction_id)
    if not events_chain:
        txn_res = await _maybe_await(
            session.execute(
                select(TransactionModel.transaction_id)
                .where(TransactionModel.transaction_id == transaction_id)
                .limit(1)
            )
        )
        if txn_res.first() is None:
            raise TransactionNotFoundError(transaction_id)
        raise DecisionNotFoundError(transaction_id)

    decision_events = [ev for ev in events_chain if ev.event_type == "DECISION_MADE"]
    if decision_id is not None:
        decision_events = [
            ev for ev in decision_events if ev.refs.get("decision_id") == decision_id
        ]
        if not decision_events:
            raise DecisionNotFoundError(decision_id)
    elif not decision_events:
        raise DecisionNotFoundError(transaction_id)

    resolved_actor = dict(actor) if actor is not None else {"type": "SERVICE", "id": "evidence"}
    results: list[dict[str, Any]] = []
    created_at = now_utc()

    for ev in decision_events:
        ev_decision_id = ev.refs.get("decision_id")
        payload = ev.payload
        snap_id = payload.get("inputs_snapshot_id")
        recorded_inputs_hash = payload.get("inputs_hash")
        policy_version = payload.get("policy_version")

        if not isinstance(ev_decision_id, str) or not ev_decision_id:
            raise DecisionNotFoundError(transaction_id)
        if not isinstance(snap_id, str) or not snap_id:
            raise DecisionNotFoundError(ev_decision_id)
        if not isinstance(policy_version, str) or not policy_version:
            raise PolicyVersionUnavailableError(str(policy_version or ""))

        # Fail closed on missing or tampered snapshot via load_snapshot().
        snap = await load_snapshot(session, snap_id)
        if (
            isinstance(recorded_inputs_hash, str)
            and recorded_inputs_hash
            and snap.digest != recorded_inputs_hash
        ):
            raise SnapshotIntegrityError(
                snapshot_id=snap.snapshot_id,
                expected=recorded_inputs_hash,
                actual=snap.digest,
            )

        frozen_inputs = parse_frozen_decision_inputs(snap.body)
        decide_fn = _resolve_evaluator(
            policy_version=policy_version,
            evaluator=evaluator,
            policy_registry=policy_registry,
        )
        replayed_result = decide_fn(frozen_inputs)

        match, diff, meta = _compare_decision(
            original_payload=payload,
            replayed=replayed_result,
        )

        replay_id = f"rpl_{ULID()}"
        replay_row = ReplayModel(
            replay_id=replay_id,
            transaction_id=transaction_id,
            decision_id=ev_decision_id,
            policy_version=policy_version,
            original_outcome=meta["original_outcome"],
            replayed_outcome=meta["replayed_outcome"],
            match=match,
            diff=diff,
            created_at=created_at,
        )
        session.add(replay_row)
        await _maybe_await(session.flush())

        if emit_events:
            if match:
                await events.emit(
                    session,
                    transaction_id=transaction_id,
                    event_type="REPLAY_PERFORMED",
                    producer="evidence",
                    actor=resolved_actor,
                    refs={"decision_id": ev_decision_id, "replay_id": replay_id},
                    payload={"policy_version": policy_version, "match": True},
                )
            else:
                await events.emit(
                    session,
                    transaction_id=transaction_id,
                    event_type="REPLAY_DIVERGED",
                    producer="evidence",
                    actor=resolved_actor,
                    refs={"decision_id": ev_decision_id, "replay_id": replay_id},
                    payload={
                        "policy_version": policy_version,
                        "original_outcome": meta["original_outcome"],
                        "replayed_outcome": meta["replayed_outcome"],
                        "diff": diff or {},
                    },
                )

        entry: dict[str, Any] = {
            "replay_id": replay_id,
            "decision_id": ev_decision_id,
            "policy_version": policy_version,
            "original_outcome": meta["original_outcome"],
            "replayed_outcome": meta["replayed_outcome"],
            "original_rules": meta["original_rules"],
            "replayed_rules": meta["replayed_rules"],
            "original_codes": meta["original_codes"],
            "replayed_codes": meta["replayed_codes"],
            "match": match,
        }
        if diff is not None:
            entry["diff"] = diff
        results.append(entry)

    last = results[-1]
    all_match = all(bool(r["match"]) for r in results)
    aggregated_diff: dict[str, Any] | None
    if len(results) == 1:
        aggregated_diff = results[0].get("diff")
    elif not all_match:
        aggregated_diff = {
            str(r["decision_id"]): r["diff"] for r in results if not r["match"] and "diff" in r
        }
    else:
        aggregated_diff = None

    return ReplayResult(
        replay_id=str(last["replay_id"]),
        transaction_id=transaction_id,
        decision_id=str(last["decision_id"]),
        policy_version=str(last["policy_version"]),
        original_outcome=str(last["original_outcome"]),
        replayed_outcome=str(last["replayed_outcome"]),
        match=all_match,
        diff=aggregated_diff,
        results=results,
        created_at=ensure_tz(created_at) or created_at,
    )
