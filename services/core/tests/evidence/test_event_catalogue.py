"""Contract and unit tests for the event envelope, v1 catalogue schemas, and strict emit()."""

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from mandit.common import events
from mandit.common.crypto import Ed25519Signer
from mandit.common.events import (
    EVENT_PAYLOAD_INVALID,
    EVENT_TYPE_UNKNOWN,
    EventEmitter,
    EventOutboxModel,
    EventValidationError,
    get_event_spec,
    list_registered_event_types,
    validate_event_envelope,
    validate_event_payload,
)
from mandit.common.models import Base
from mandit.evidence.models import LedgerEventModel, LedgerPayloadModel
from mandit.evidence.service import MANDIT_LEDGER_KEY_ID, append_event

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMAS_DIR = REPO_ROOT / "schemas"
EVENTS_SCHEMAS_DIR = SCHEMAS_DIR / "events"
MODULE_05_DOC = REPO_ROOT / "docs" / "modules" / "05-evidence-and-experience.md"

_SHA = "sha256:" + "a" * 64
_TS = "2026-11-23T10:13:02.114Z"

SAMPLE_EVENTS: dict[str, tuple[str | None, dict[str, str], dict[str, Any]]] = {
    # Identity (Team 1)
    "OPERATOR_REGISTERED": (
        None,
        {"operator_id": "op_01TEST"},
        {"legal_name": "Acme Agents Pvt Ltd", "domain": "acme.example"},
    ),
    "OPERATOR_VERIFIED": (
        None,
        {"operator_id": "op_01TEST"},
        {"verified_by": "usr_admin", "method": "MANUAL_KYB"},
    ),
    "AGENT_REGISTERED": (
        None,
        {"agent_id": "agt_01TEST", "operator_id": "op_01TEST"},
        {
            "key_id": "akey_01TEST",
            "key_thumbprint": "q8xR3thumbprint",
            "scopes": ["transaction:open", "merchant:read"],
            "version": "1.0.0",
            "model_declared": "demo-llm",
        },
    ),
    "AGENT_KEY_ADDED": (
        None,
        {"agent_id": "agt_01TEST"},
        {"key_id": "akey_02TEST", "key_thumbprint": "q8xR3thumbprint2"},
    ),
    "AGENT_KEY_RETIRED": (
        None,
        {"agent_id": "agt_01TEST"},
        {"key_id": "akey_01TEST"},
    ),
    "AGENT_REVOKED": (
        None,
        {"agent_id": "agt_01TEST"},
        {"reason": "key compromise", "revoked_by": "usr_admin", "keys_revoked": ["akey_01TEST"]},
    ),
    "AGENT_CREDENTIAL_ISSUED": (
        None,
        {"agent_id": "agt_01TEST"},
        {
            "jti": "kya_01TEST",
            "key_id": "akey_01TEST",
            "scopes": ["transaction:open"],
            "expires_at": _TS,
        },
    ),
    "AGENT_AUTH_FAILED": (
        None,
        {},
        {
            "code": "UNAUTHENTICATED",
            "key_id": None,
            "route": "/v1/gateway/tools/web.fetch",
            "source_ip_hash": _SHA,
        },
    ),
    "USER_KEY_REGISTERED": (
        None,
        {"user_id": "usr_01TEST"},
        {"key_id": "ukey_01TEST", "alg": "ES256", "key_thumbprint": "uThumb01"},
    ),
    # Mandates (Team 1)
    "MANDATE_CREATED": (
        None,
        {"mandate_id": "man_01TEST", "user_id": "usr_01TEST", "agent_id": "agt_01TEST"},
        {
            "version": 1,
            "digest": _SHA,
            "constraints_digest": _SHA,
            "expires_at": _TS,
            "supersedes": None,
        },
    ),
    "MANDATE_REJECTED": (
        None,
        {"user_id": "usr_01TEST"},
        {"code": "MANDATE_MALFORMED", "digest": None},
    ),
    "MANDATE_SUPERSEDED": (
        None,
        {"mandate_id": "man_01TEST"},
        {"old_version": 1, "new_version": 2},
    ),
    "MANDATE_REVOKED": (
        None,
        {"mandate_id": "man_01TEST", "user_id": "usr_01TEST"},
        {"version": 1, "reason": "user requested"},
    ),
    "MANDATE_EXPIRED": (
        None,
        {"mandate_id": "man_01TEST"},
        {"version": 1, "expired_at": _TS},
    ),
    "MANDATE_EXHAUSTED": (
        "txn_01TEST",
        {"mandate_id": "man_01TEST"},
        {"spent_minor": 100000, "txn_count": 5},
    ),
    "MANDATE_MATCH_EVALUATED": (
        "txn_01TEST",
        {"mandate_id": "man_01TEST", "proposal_id": "prop_01TEST"},
        {
            "satisfied": True,
            "violations": [],
            "signals": [],
            "matcher_version": "matcher-1.0.0",
        },
    ),
    "SPEND_RESERVED": (
        "txn_01TEST",
        {"mandate_id": "man_01TEST", "proposal_id": "prop_01TEST"},
        {
            "reservation_id": "res_01TEST",
            "amount_minor": 50000,
            "currency": "INR",
            "spent_after_minor": 50000,
        },
    ),
    "SPEND_COMMITTED": (
        "txn_01TEST",
        {"mandate_id": "man_01TEST"},
        {"reservation_id": "res_01TEST"},
    ),
    "SPEND_RELEASED": (
        "txn_01TEST",
        {"mandate_id": "man_01TEST"},
        {"reservation_id": "res_01TEST", "reason": "PAYMENT_FAILED"},
    ),
    # Safety & Gateway (Team 2)
    "TOOL_CALL_RECEIVED": (
        "txn_01TEST",
        {"agent_id": "agt_01TEST", "tool_call_id": "tc_01TEST"},
        {"tool_name": "web.fetch", "args_hash": _SHA, "latency_ms": 12},
    ),
    "TOOL_CALL_DENIED": (
        None,
        {"agent_id": "agt_01TEST", "tool_call_id": "tc_01TEST"},
        {"tool_name": "web.fetch", "code": "SCOPE_DENIED", "args_hash": _SHA},
    ),
    "CONTENT_SEEN": (
        "txn_01TEST",
        {"content_id": "cnt_01TEST", "tool_call_id": "tc_01TEST"},
        {
            "content_id": "cnt_01TEST",
            "tool_call_id": "tc_01TEST",
            "source_type": "WEB_PAGE",
            "source_url": "https://croma.example/laptop",
            "domain": "croma.example",
            "content_hash": _SHA,
            "classification": "UNTRUSTED",
            "fetched_at": _TS,
        },
    ),
    "SITE_SCANNED": (
        "txn_01TEST",
        {"content_id": "cnt_01TEST", "scan_id": "scn_01TEST"},
        {
            "content_id": "cnt_01TEST",
            "scan_id": "scn_01TEST",
            "domain": "croma.example",
            "site_risk_score": 0.1,
            "site_risk_level": "LOW",
            "signals": [],
            "scanner_version": "site-1.0.0",
        },
    ),
    "INJECTION_DETECTED": (
        "txn_01TEST",
        {"content_id": "cnt_01TEST", "scan_id": "scn_01TEST"},
        {
            "content_id": "cnt_01TEST",
            "scan_id": "scn_01TEST",
            "severity": "HIGH",
            "findings": [
                {
                    "technique": "HIDDEN_TEXT",
                    "severity": "HIGH",
                    "targets": ["agent"],
                    "finding_id": "fnd_01TEST",
                }
            ],
            "detectors_enabled": ["hidden_text"],
        },
    ),
    "PII_IN_EGRESS": (
        "txn_01TEST",
        {"agent_id": "agt_01TEST", "tool_call_id": "tc_01TEST"},
        {"tool_name": "merchant.search", "pattern_types": ["PHONE"]},
    ),
    # Grounding (Team 3)
    "CHECKOUT_SNAPSHOT": (
        "txn_01TEST",
        {"checkout_id": "co_01TEST", "merchant_id": "mer_croma"},
        {
            "checkout_hash": _SHA,
            "total_minor": 7649900,
            "currency": "INR",
            "payee_id": "acq_croma_001",
            "expires_at": _TS,
            "signature_valid": True,
            "snapshot_id": "snap_01TEST",
        },
    ),
    "CHECKOUT_SIGNATURE_INVALID": (
        "txn_01TEST",
        {"checkout_id": "co_01TEST", "merchant_id": "mer_croma"},
        {"kid": "mkey_01", "reason": "INVALID_SIGNATURE"},
    ),
    "PROPOSAL_SUBMITTED": (
        "txn_01TEST",
        {
            "proposal_id": "prop_01TEST",
            "mandate_id": "man_01TEST",
            "agent_id": "agt_01TEST",
            "checkout_id": "co_01TEST",
        },
        {
            "proposal_hash": _SHA,
            "checkout_hash": _SHA,
            "stated_amount_minor": 7649900,
            "stated_currency": "INR",
            "source_ids": ["cnt_01TEST"],
        },
    ),
    "CLAIM_VERIFIED": (
        "txn_01TEST",
        {"proposal_id": "prop_01TEST", "claim_id": "clm_01TEST"},
        {
            "claim_type": "AMOUNT",
            "criticality": "CRITICAL",
            "status": "VERIFIED",
            "method": "CHECKOUT_MATCH",
            "source_type": "CHECKOUT",
            "source_hash": _SHA,
            "confidence": 1.0,
        },
    ),
    "FACT_RECORDED": (
        "txn_01TEST",
        {"proposal_id": "prop_01TEST", "fact_id": "fct_01TEST", "claim_id": "clm_01TEST"},
        {
            "source_type": "MERCHANT_API",
            "source_ref": "co_01TEST",
            "source_hash": _SHA,
            "observed_at": _TS,
            "status": "VERIFIED",
            "confidence": 1.0,
        },
    ),
    "VERIFICATION_COMPLETED": (
        "txn_01TEST",
        {"proposal_id": "prop_01TEST", "verification_id": "ver_01TEST"},
        {
            "attempt": 1,
            "critical_unverified": [],
            "reconciled": True,
            "computed_total_minor": 7649900,
            "verifier_version": "ver-1.0.0",
            "snapshot_id": "snap_01TEST",
        },
    ),
    "TRUST_SCORE_COMPUTED": (
        "txn_01TEST",
        {"proposal_id": "prop_01TEST", "verification_id": "ver_01TEST"},
        {
            "components": {"G": 1.0, "C": 1.0, "S": 0.9, "R": 1.0, "P": 1.0},
            "weights": {"G": 0.3, "C": 0.25, "S": 0.2, "R": 0.15, "P": 0.1},
            "score": 0.98,
            "band": "ALLOW",
            "trust_model_version": "trust-1.0.0",
        },
    ),
    "ABSTENTION_RAISED": (
        "txn_01TEST",
        {"proposal_id": "prop_01TEST"},
        {"code": "AMOUNT_UNVERIFIED", "template_id": "abst-1.0.0", "params": {"claim": "total"}},
    ),
    # Policy, Confirmation, Tokens, Payments (Team 4)
    "DECISION_MADE": (
        "txn_01TEST",
        {"proposal_id": "prop_01TEST", "decision_id": "dec_01TEST", "mandate_id": "man_01TEST"},
        {
            "attempt": 1,
            "outcome": "ALLOW",
            "stage": "TRUST_SCORE",
            "rules_fired": [],
            "trust_score": 0.95,
            "policy_version": "policy-1.0.0",
            "trust_model_version": "trust-1.0.0",
            "inputs_hash": _SHA,
            "inputs_snapshot_id": "snap_01TEST",
        },
    ),
    "INCIDENT_LOGGED": (
        "txn_01TEST",
        {"proposal_id": "prop_01TEST"},
        {"incident_type": "TRUST_BAND_BLOCK", "code": "TRUST_SCORE_BLOCK", "severity": "HIGH"},
    ),
    "STEP_UP_REQUESTED": (
        "txn_01TEST",
        {"decision_id": "dec_01TEST", "confirmation_id": "cnf_01TEST"},
        {"reasons": ["ABOVE_APPROVAL_THRESHOLD"], "challenge": "chg_01", "expires_at": _TS},
    ),
    "CONFIRMATION_APPROVED": (
        None,
        {"confirmation_id": "cnf_01TEST", "user_id": "usr_01TEST"},
        {"challenge": "chg_01", "key_id": "ukey_01TEST", "signature_digest": _SHA},
    ),
    "CONFIRMATION_REJECTED": (
        None,
        {"confirmation_id": "cnf_01TEST", "user_id": "usr_01TEST"},
        {"challenge": "chg_01", "key_id": "ukey_01TEST"},
    ),
    "CONFIRMATION_EXPIRED": (
        None,
        {"confirmation_id": "cnf_01TEST"},
        {"expired_at": _TS},
    ),
    "CONFIRMATION_INVALIDATED": (
        None,
        {"confirmation_id": "cnf_01TEST"},
        {
            "code": "CONFIRMATION_PROPOSAL_CHANGED",
            "old_proposal_hash": _SHA,
            "new_proposal_hash": _SHA,
        },
    ),
    "TOKEN_ISSUED": (
        "txn_01TEST",
        {"token_id": "ptok_01TEST", "proposal_id": "prop_01TEST", "decision_id": "dec_01TEST"},
        {
            "merchant_id": "mer_croma",
            "payee_id": "acq_croma_001",
            "amount_minor": 7649900,
            "currency": "INR",
            "checkout_hash": _SHA,
            "rail": "CARD",
            "expires_at": _TS,
        },
    ),
    "TOKEN_ISSUE_REFUSED": (
        "txn_01TEST",
        {"proposal_id": "prop_01TEST", "decision_id": "dec_01TEST"},
        {"code": "DECISION_NOT_ALLOW"},
    ),
    "TOKEN_REDEEMED": (
        None,
        {"token_id": "ptok_01TEST"},
        {"status": "REDEEMING", "idempotency_key": "idem_01TEST"},
    ),
    "TOKEN_REDEMPTION_REJECTED": (
        None,
        {"token_id": "ptok_01TEST"},
        {
            "code": "TOKEN_AMOUNT_MISMATCH",
            "attempted": {"merchant_id": "mer_croma", "amount_minor": 7649900, "currency": "INR"},
        },
    ),
    "TOKEN_EXPIRED": (
        None,
        {"token_id": "ptok_01TEST"},
        {"expired_at": _TS},
    ),
    "TOKEN_REVOKED": (
        None,
        {"token_id": "ptok_01TEST"},
        {"reason": "user cancelled"},
    ),
    "PAYMENT_CREATED": (
        "txn_01TEST",
        {"payment_id": "pay_01TEST", "proposal_id": "prop_01TEST", "token_id": "ptok_01TEST"},
        {"rail": "CARD", "amount_minor": 7649900, "currency": "INR"},
    ),
    "PAYMENT_RESULT": (
        None,
        {"payment_id": "pay_01TEST", "token_id": "ptok_01TEST"},
        {
            "status": "CAPTURED",
            "psp_payment_id": "psp_01TEST",
            "failure_code": None,
            "reconciled": False,
        },
    ),
    "WEBHOOK_REJECTED": (
        None,
        {},
        {"code": "WEBHOOK_SIGNATURE_INVALID", "psp_event_id": None},
    ),
    "WEBHOOK_REPLAYED": (
        None,
        {"payment_id": "pay_01TEST"},
        {"psp_event_id": "pevt_01TEST"},
    ),
    # Evidence and Experience (Team 5)
    "TRANSACTION_OPENED": (
        "txn_01TEST",
        {"mandate_id": "man_01TEST", "agent_id": "agt_01TEST", "user_id": "usr_01TEST"},
        {"opened_at": _TS},
    ),
    "TRANSACTION_CLOSED": (
        "txn_01TEST",
        {"mandate_id": "man_01TEST"},
        {"status": "PAID", "final_outcome": "ALLOW"},
    ),
    "EXPLANATION_GENERATED": (
        "txn_01TEST",
        {"decision_id": "dec_01TEST"},
        {"template_version": "explain-1.0.0", "codes": ["OVER_TXN_CAP"], "outcome": "BLOCK"},
    ),
    "REPLAY_PERFORMED": (
        "txn_01TEST",
        {"decision_id": "dec_01TEST", "replay_id": "rpl_01TEST"},
        {"policy_version": "policy-1.0.0", "match": True},
    ),
    "REPLAY_DIVERGED": (
        "txn_01TEST",
        {"decision_id": "dec_01TEST", "replay_id": "rpl_01TEST"},
        {
            "policy_version": "policy-1.0.0",
            "original_outcome": "ALLOW",
            "replayed_outcome": "BLOCK",
            "diff": {"outcome": ["ALLOW", "BLOCK"]},
        },
    ),
    "LEDGER_VERIFIED": (
        None,
        {},
        {"scope": "global", "first_seq": 1, "last_seq": 4, "checked_events": 4},
    ),
    "LEDGER_TAMPER_DETECTED": (
        None,
        {},
        {"scope": "global", "failures": [{"seq": 2, "code": "LEDGER_HASH_MISMATCH"}]},
    ),
}


def _sqlite_session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(
        engine,
        tables=[
            EventOutboxModel.__table__,
            LedgerEventModel.__table__,
            LedgerPayloadModel.__table__,
        ],
    )
    return sessionmaker(bind=engine, expire_on_commit=False)()


def test_all_schemas_valid_and_match_doc_catalogue() -> None:
    envelope_schema = json.loads((SCHEMAS_DIR / "ledger-event.v1.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(envelope_schema)

    schema_files = sorted(EVENTS_SCHEMAS_DIR.glob("*.v1.json"))
    disk_types = {p.name.removesuffix(".v1.json") for p in schema_files}
    registered_types = set(list_registered_event_types())

    assert disk_types == registered_types
    assert set(SAMPLE_EVENTS) == registered_types

    doc_text = MODULE_05_DOC.read_text(encoding="utf-8")
    doc_section_12 = doc_text.split("## 12. Ledger Event Catalogue", maxsplit=1)[1]
    doc_types = set(re.findall(r"^\|\s*`([A-Z][A-Z0-9_]+)`\s*\|", doc_section_12, re.MULTILINE))
    assert doc_types == registered_types

    for path in schema_files:
        raw = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(raw)


def test_schema_resolution_independent_of_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events._load_envelope_validator.cache_clear()
    events._load_event_validators.cache_clear()
    monkeypatch.chdir(tmp_path)
    validate_event_payload("TRANSACTION_OPENED", {"opened_at": _TS})


def test_every_registered_event_type_validates_and_emits_to_outbox() -> None:
    session = _sqlite_session()
    try:
        emitter = EventEmitter(durable_only=True)
        for idx, event_type in enumerate(list_registered_event_types(), start=1):
            txn_id, refs, payload = SAMPLE_EVENTS[event_type]
            event_id = asyncio.run(
                emitter.emit(
                    session,
                    transaction_id=txn_id,
                    event_type=event_type,
                    producer="evidence",
                    actor={"type": "SERVICE", "id": "evidence"},
                    refs=refs,
                    payload=payload,
                )
            )
            assert event_id.startswith("evt_")

            # Exercise the second oneOf branch for TOKEN_REDEEMED (settled payment payload).
            if event_type == "TOKEN_REDEEMED":
                settled_id = asyncio.run(
                    emitter.emit(
                        session,
                        transaction_id=None,
                        event_type="TOKEN_REDEEMED",
                        producer="tokens",
                        actor={"type": "SERVICE", "id": "mandit-token-svc"},
                        refs={"token_id": "ptok_01TEST", "payment_id": "pay_01TEST"},
                        payload={"psp_payment_id": "psp_01TEST", "redeemed_at": _TS},
                    )
                )
                assert settled_id.startswith("evt_")
            assert get_event_spec(event_type) is not None
            assert idx >= 1

        session.commit()
        rows = session.execute(select(EventOutboxModel)).scalars().all()
        assert len(rows) == len(SAMPLE_EVENTS) + 1
        assert all(row.event_draft["schema_version"] == 1 for row in rows)
    finally:
        session.close()


def test_emit_rejects_unknown_event_type() -> None:
    session = _sqlite_session()
    try:
        emitter = EventEmitter(durable_only=True)
        with pytest.raises(EventValidationError) as exc_info:
            asyncio.run(
                emitter.emit(
                    session,
                    transaction_id="txn_01",
                    event_type="UNKNOWN_EVENT",
                    producer="evidence",
                    actor={"type": "SERVICE", "id": "evidence"},
                    refs={},
                    payload={},
                )
            )
        assert exc_info.value.code == EVENT_TYPE_UNKNOWN
        assert session.execute(select(EventOutboxModel)).scalars().all() == []
    finally:
        session.close()


def test_emit_rejects_unsupported_schema_version() -> None:
    session = _sqlite_session()
    try:
        emitter = EventEmitter(durable_only=True)
        with pytest.raises(EventValidationError) as exc_info:
            asyncio.run(
                emitter.emit(
                    session,
                    transaction_id="txn_01",
                    event_type="LEDGER_VERIFIED",
                    producer="evidence",
                    actor={"type": "SERVICE", "id": "evidence"},
                    refs={},
                    payload={"scope": "global", "first_seq": 1, "last_seq": 1, "checked_events": 1},
                    schema_version=2,
                )
            )
        assert exc_info.value.code == EVENT_PAYLOAD_INVALID

        with pytest.raises(EventValidationError) as bool_exc:
            validate_event_payload(
                "LEDGER_VERIFIED",
                {"scope": "global", "first_seq": 1, "last_seq": 1, "checked_events": 1},
                schema_version=True,
            )
        assert bool_exc.value.code == EVENT_PAYLOAD_INVALID
    finally:
        session.close()


def test_emit_rejects_invalid_payloads_and_envelope_fields() -> None:
    session = _sqlite_session()
    try:
        emitter = EventEmitter(durable_only=False)

        # 1. Float money instead of integer minor units
        with pytest.raises(EventValidationError) as exc_float:
            asyncio.run(
                emitter.emit(
                    session,
                    transaction_id="txn_01",
                    event_type="PAYMENT_CREATED",
                    producer="payments",
                    actor={"type": "SERVICE", "id": "payments"},
                    refs={"payment_id": "pay_1", "proposal_id": "prop_1", "token_id": "ptok_1"},
                    payload={"rail": "CARD", "amount_minor": 12.34, "currency": "INR"},
                )
            )
        assert exc_float.value.code == EVENT_PAYLOAD_INVALID

        # 2. Missing required payload field
        with pytest.raises(EventValidationError) as exc_missing:
            asyncio.run(
                emitter.emit(
                    session,
                    transaction_id="txn_01",
                    event_type="PAYMENT_CREATED",
                    producer="payments",
                    actor={"type": "SERVICE", "id": "payments"},
                    refs={"payment_id": "pay_1", "proposal_id": "prop_1", "token_id": "ptok_1"},
                    payload={"rail": "CARD", "amount_minor": 1200},
                )
            )
        assert exc_missing.value.code == EVENT_PAYLOAD_INVALID

        # 3. Extra unknown payload property (additionalProperties: false)
        with pytest.raises(EventValidationError) as exc_extra:
            asyncio.run(
                emitter.emit(
                    session,
                    transaction_id="txn_01",
                    event_type="SPEND_COMMITTED",
                    producer="mandates",
                    actor={"type": "SERVICE", "id": "mandates"},
                    refs={"mandate_id": "man_1"},
                    payload={"reservation_id": "res_1", "unexpected": True},
                )
            )
        assert exc_extra.value.code == EVENT_PAYLOAD_INVALID

        # 4. TOKEN_REDEEMED mixing both oneOf branches
        with pytest.raises(EventValidationError) as exc_oneof:
            validate_event_payload(
                "TOKEN_REDEEMED",
                {
                    "status": "REDEEMING",
                    "idempotency_key": "idem_1",
                    "psp_payment_id": "psp_1",
                    "redeemed_at": _TS,
                },
            )
        assert exc_oneof.value.code == EVENT_PAYLOAD_INVALID

        # 5. Missing required transaction_id
        with pytest.raises(EventValidationError) as exc_txn:
            asyncio.run(
                emitter.emit(
                    session,
                    transaction_id=None,
                    event_type="SPEND_COMMITTED",
                    producer="mandates",
                    actor={"type": "SERVICE", "id": "mandates"},
                    refs={"mandate_id": "man_1"},
                    payload={"reservation_id": "res_1"},
                )
            )
        assert exc_txn.value.code == EVENT_PAYLOAD_INVALID

        # 6. Missing required refs
        with pytest.raises(EventValidationError) as exc_refs:
            asyncio.run(
                emitter.emit(
                    session,
                    transaction_id="txn_01",
                    event_type="SPEND_COMMITTED",
                    producer="mandates",
                    actor={"type": "SERVICE", "id": "mandates"},
                    refs={},
                    payload={"reservation_id": "res_1"},
                )
            )
        assert exc_refs.value.code == EVENT_PAYLOAD_INVALID

        # 7. Invalid actor
        with pytest.raises(EventValidationError) as exc_actor:
            asyncio.run(
                emitter.emit(
                    session,
                    transaction_id="txn_01",
                    event_type="SPEND_COMMITTED",
                    producer="mandates",
                    actor={"type": "BOT", "id": "bot_1"},
                    refs={"mandate_id": "man_1"},
                    payload={"reservation_id": "res_1"},
                )
            )
        assert exc_actor.value.code == EVENT_PAYLOAD_INVALID

        # Never leaked invalid events to memory or outbox
        assert emitter.emitted_events == []
        assert session.execute(select(EventOutboxModel)).scalars().all() == []
    finally:
        session.close()


def test_ledger_event_envelope_schema_validates_real_envelope() -> None:
    session = _sqlite_session()
    signer = Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)
    try:
        envelope = asyncio.run(
            append_event(
                session,
                event_id="evt_01ENVTEST000000000000001",
                transaction_id="txn_01ENVTEST000000000000001",
                event_type="TRANSACTION_OPENED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_1", "agent_id": "agt_1", "user_id": "usr_1"},
                payload={"opened_at": _TS},
                signer=signer,
            )
        )
        as_json = envelope.model_dump(mode="json")
        validate_event_envelope(as_json)

        bad = dict(as_json)
        bad["seq"] = 0
        with pytest.raises(EventValidationError) as exc_env:
            validate_event_envelope(bad)
        assert exc_env.value.code == EVENT_PAYLOAD_INVALID
    finally:
        session.close()
