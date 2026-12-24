"""API contract and PostgreSQL 16 end-to-end integration tests for Team 5 (PR #5)."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import secrets
import sys
from collections.abc import AsyncIterator, Coroutine, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool, StaticPool

from mandit.common import events
from mandit.common.crypto import Ed25519Signer
from mandit.common.models import Base
from mandit.devserver import app as devserver_app
from mandit.evidence import api as evidence_api
from mandit.evidence.api import EvidenceCaller
from mandit.evidence.models import (
    EventOutboxModel,
    LedgerEventModel,
    LedgerPayloadModel,
    ReplayModel,
    SnapshotModel,
    TransactionModel,
)
from mandit.evidence.outbox import drain_once
from mandit.evidence.service import MANDIT_LEDGER_KEY_ID, LedgerService, close_transaction, snapshot
from mandit.identity.schemas import AgentContext
from mandit.policy import DEFAULT_POLICY_VERSION, DefaultPolicyEngine
from mandit.policy.schemas import (
    CalculationResult,
    CheckoutSnapshot,
    FrozenDecisionInputs,
    IdentityResult,
    MandateConstraints,
    MandateMatchResult,
    MandateSnapshot,
    RiskSummary,
    SelectionResult,
    TrustResult,
    VerificationReport,
    to_snapshot_dict,
)

MIGRATION_0005 = (
    Path(__file__).resolve().parents[2] / "migrations" / "versions" / "0005_evidence_ledger.py"
)


def _run[T](coro: Coroutine[Any, Any, T]) -> T:
    """Run an async coroutine using SelectorEventLoop on Windows for psycopg compatibility."""
    factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    return asyncio.run(coro, loop_factory=factory)


@contextmanager
def _sqlite_session() -> Iterator[Session]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(
        engine,
        tables=[
            TransactionModel.__table__,
            LedgerEventModel.__table__,
            LedgerPayloadModel.__table__,
            SnapshotModel.__table__,
            ReplayModel.__table__,
            EventOutboxModel.__table__,
        ],
    )
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    session = sessions()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _signer() -> Ed25519Signer:
    return Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)


def _make_inputs(
    *,
    transaction_id: str,
    amount_minor: int = 14500000,
    max_per_txn_minor: int = 8000000,
) -> FrozenDecisionInputs:
    now = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    agent = AgentContext(
        agent_id="agt_01APIAGENT000000000000001",
        operator_id="op_01APIOP000000000000000001",
        key_id="akey_01APIKEY000000000000001",
        key_thumbprint="sha256:" + "1" * 64,
        scopes=frozenset({"transaction:open", "checkout:create"}),
        credential_id="kya_01APICRED000000000000001",
        verified_at=now,
    )
    return FrozenDecisionInputs(
        evaluated_at=now,
        attempt=1,
        proposal_id="prop_01APIPROP00000000000001",
        proposal_hash="sha256:" + "d" * 64,
        transaction_id=transaction_id,
        identity=IdentityResult(agent=agent, is_active=True, operator_verified=True),
        mandate=MandateSnapshot(
            mandate_id="man_01APIMANDATE0000000000001",
            version=1,
            user_id="usr_alice",
            agent_id=agent.agent_id,
            agent_key_thumbprint=agent.key_thumbprint,
            constraints=MandateConstraints(
                allowed_merchants=("mer_croma_demo",),
                allowed_domains=("croma.example",),
                currency="INR",
                max_amount_per_txn_minor=max_per_txn_minor,
                max_amount_total_minor=50000000,
                max_txn_count=5,
                approval_threshold_minor=10000000,
            ),
            not_before=now - timedelta(hours=1),
            expires_at=now + timedelta(days=1),
            status="ACTIVE",
            spent_minor=0,
            spend_count=0,
        ),
        risk=RiskSummary(
            merchant_domain="croma.example",
            site_risk_score=0.05,
            site_risk_level="LOW",
            max_injection_severity="NONE",
            injection_content_ids=(),
            signals=(),
            scanner_version="scan-1.0.0",
        ),
        verification=VerificationReport(
            verification_id="ver_01APIVER0000000000000001",
            proposal_id="prop_01APIPROP00000000000001",
            proposal_hash="sha256:" + "d" * 64,
            attempt=1,
            checkout=CheckoutSnapshot(
                checkout_id="co_01APICO00000000000000001",
                checkout_hash="sha256:" + "c" * 64,
                merchant_id="mer_croma_demo",
                merchant_domain="croma.example",
                payee_id="payee_croma",
                amount_minor=amount_minor,
                currency="INR",
                merchant_signature_valid=True,
                expires_at=now + timedelta(hours=1),
            ),
            calculation=CalculationResult(
                computed_total_minor=amount_minor,
                merchant_total_minor=amount_minor,
                agent_stated_total_minor=amount_minor,
                reconciled=True,
                calculator_version="calc-1.0.0",
            ),
            mandate_match=MandateMatchResult(satisfied=amount_minor <= max_per_txn_minor),
            selection=SelectionResult(pricier_alternative_chosen=False),
            trust=TrustResult(
                score=0.95,
                band="ALLOW",
                components={"p": 0.95},
                weights={"p": 1.0},
                trust_model_version="trust-1.0.0",
            ),
            verifier_version="verify-1.0.0",
            created_at=now,
        ),
        user_merchant_history=2,
    )


def _assert_error(resp: Any, status_code: int, code: str) -> dict[str, Any]:
    assert resp.status_code == status_code, resp.text
    body = resp.json()
    assert set(body) == {"error"}
    err = body["error"]
    assert set(err) == {"code", "message", "request_id", "details"}
    assert err["code"] == code
    assert resp.headers["x-request-id"] == err["request_id"]
    return err


def test_devserver_mounts_evidence_router_and_fails_closed() -> None:
    # Mounted on devserver app with zero overrides -> 401 UNAUTHENTICATED
    devserver_app.dependency_overrides.clear()
    client = TestClient(devserver_app)

    resp = client.get("/v1/transactions")
    _assert_error(resp, 401, "UNAUTHENTICATED")

    resp2 = client.get("/v1/evidence/txn_missing", headers={"X-Request-ID": "req_custom_123"})
    err2 = _assert_error(resp2, 401, "UNAUTHENTICATED")
    assert err2["request_id"] == "req_custom_123"

    # Caller override without DB session -> 503 DEPENDENCY_UNAVAILABLE
    try:
        devserver_app.dependency_overrides[evidence_api.get_caller] = lambda: EvidenceCaller(
            kind="USER", id="usr_alice"
        )
        _assert_error(client.get("/v1/transactions"), 503, "DEPENDENCY_UNAVAILABLE")

        with _sqlite_session() as sess:
            devserver_app.dependency_overrides[evidence_api.get_db_session] = lambda: sess
            # Verify endpoint requires LedgerService -> 503 when unconfigured
            _assert_error(client.get("/v1/evidence/txn_any/verify"), 503, "DEPENDENCY_UNAVAILABLE")
    finally:
        devserver_app.dependency_overrides.clear()


def test_api_rbac_filters_pagination_and_validation() -> None:
    signer = _signer()
    svc = LedgerService(signer=signer)

    with _sqlite_session() as sess:
        app = FastAPI()
        app.include_router(evidence_api.router)
        holder: dict[str, Any] = {"caller": EvidenceCaller(kind="USER", id="usr_alice")}
        app.dependency_overrides[evidence_api.get_caller] = lambda: holder["caller"]
        app.dependency_overrides[evidence_api.get_db_session] = lambda: sess
        app.dependency_overrides[evidence_api.get_ledger_service] = lambda: svc
        client = TestClient(app)

        # 1. Agent opens transactions for Alice and Bob
        holder["caller"] = EvidenceCaller(kind="AGENT", id="agt_01APIAGENT000000000000001")
        _assert_error(
            client.post(
                "/v1/transactions",
                json={"mandate_id": "man_1", "user_id": "usr_alice", "agent_id": "agt_WRONG"},
            ),
            403,
            "FORBIDDEN",
        )
        r_a1 = client.post(
            "/v1/transactions",
            json={"mandate_id": "man_1", "user_id": "usr_alice"},
        )
        assert r_a1.status_code == 201
        txn_a1 = r_a1.json()["transaction_id"]
        assert r_a1.json()["opened_at"].endswith("Z")

        # SERVICE caller opening transaction requires agent_id
        holder["caller"] = EvidenceCaller(kind="SERVICE", id="gateway")
        _assert_error(
            client.post("/v1/transactions", json={"mandate_id": "man_1", "user_id": "usr_alice"}),
            400,
            "VALIDATION_ERROR",
        )
        r_a2 = client.post(
            "/v1/transactions",
            json={"mandate_id": "man_2", "user_id": "usr_alice", "agent_id": "agt_2"},
        )
        assert r_a2.status_code == 201
        txn_a2 = r_a2.json()["transaction_id"]

        r_b1 = client.post(
            "/v1/transactions",
            json={"mandate_id": "man_b", "user_id": "usr_bob", "agent_id": "agt_2"},
        )
        assert r_b1.status_code == 201
        txn_b1 = r_b1.json()["transaction_id"]

        # Seed CHECKOUT_SNAPSHOT for txn_a1 via internal SERVICE events endpoint
        _assert_error(
            client.post(
                "/internal/v1/evidence/events",
                json={
                    "transaction_id": txn_a1,
                    "event_type": "NO_SUCH_EVENT",
                    "producer": "grounding",
                    "actor": {"type": "SERVICE", "id": "grounding"},
                    "refs": {},
                    "payload": {},
                },
            ),
            400,
            "EVENT_TYPE_UNKNOWN",
        )
        _assert_error(
            client.post(
                "/internal/v1/evidence/events",
                json={
                    "transaction_id": txn_a1,
                    "event_type": "CHECKOUT_SNAPSHOT",
                    "producer": "grounding",
                    "actor": {"type": "SERVICE", "id": "grounding"},
                    "refs": {"checkout_id": "co_1"},  # missing merchant_id
                    "payload": {},
                },
            ),
            400,
            "EVENT_PAYLOAD_INVALID",
        )
        co_res = client.post(
            "/internal/v1/evidence/events",
            json={
                "transaction_id": txn_a1,
                "event_type": "CHECKOUT_SNAPSHOT",
                "producer": "grounding",
                "actor": {"type": "SERVICE", "id": "grounding"},
                "refs": {"checkout_id": "co_1", "merchant_id": "mer_croma_demo"},
                "payload": {
                    "checkout_hash": "sha256:" + "c" * 64,
                    "total_minor": 7649900,
                    "currency": "INR",
                    "payee_id": "payee_croma",
                    "expires_at": "2026-11-23T13:00:00Z",
                    "signature_valid": True,
                    "snapshot_id": "snap_co_1",
                },
            },
        )
        assert co_res.status_code == 201
        assert co_res.json()["seq"] == 1

        # Drain TRANSACTION_OPENED rows from outbox
        _run(drain_once(sess, signer=signer))
        sess.commit()

        # 2. RBAC checks on USER / AGENT / SERVICE
        holder["caller"] = EvidenceCaller(kind="USER", id="usr_alice")
        _assert_error(
            client.post("/v1/transactions", json={"mandate_id": "man_1", "user_id": "usr_alice"}),
            403,
            "FORBIDDEN",
        )
        _assert_error(
            client.post(
                "/internal/v1/evidence/events",
                json={
                    "event_type": "LEDGER_VERIFIED",
                    "producer": "evidence",
                    "actor": {"type": "SERVICE", "id": "evidence"},
                    "refs": {},
                    "payload": {
                        "scope": "global",
                        "first_seq": None,
                        "last_seq": None,
                        "checked_events": 0,
                    },
                },
            ),
            403,
            "FORBIDDEN",
        )
        # Non-auditor USER denied global verify
        _assert_error(client.get("/v1/ledger/verify"), 403, "FORBIDDEN")

        # Cross-user access denied (Bob's txn vs Alice)
        _assert_error(client.get(f"/v1/transactions/{txn_b1}"), 403, "FORBIDDEN")
        _assert_error(client.get(f"/v1/evidence/{txn_b1}"), 403, "FORBIDDEN")
        _assert_error(client.get(f"/v1/evidence/{txn_b1}/verify"), 403, "FORBIDDEN")
        _assert_error(client.post(f"/v1/evidence/{txn_b1}/replay"), 403, "FORBIDDEN")
        _assert_error(client.get(f"/v1/evidence/{txn_b1}/explanation"), 403, "FORBIDDEN")
        _assert_error(client.get(f"/v1/evidence/{txn_b1}/bundle"), 403, "FORBIDDEN")

        # Agent cannot read user endpoints
        holder["caller"] = EvidenceCaller(kind="AGENT", id="agt_01APIAGENT000000000000001")
        _assert_error(client.get("/v1/transactions"), 403, "FORBIDDEN")
        _assert_error(client.get(f"/v1/evidence/{txn_a1}"), 403, "FORBIDDEN")

        # Missing transaction -> 404
        holder["caller"] = EvidenceCaller(kind="USER", id="usr_alice")
        _assert_error(client.get("/v1/transactions/txn_MISSING"), 404, "TRANSACTION_NOT_FOUND")
        _assert_error(client.get("/v1/evidence/txn_MISSING"), 404, "TRANSACTION_NOT_FOUND")
        _assert_error(client.get("/v1/evidence/txn_MISSING/verify"), 404, "TRANSACTION_NOT_FOUND")
        _assert_error(client.post("/v1/evidence/txn_MISSING/replay"), 404, "TRANSACTION_NOT_FOUND")
        _assert_error(
            client.get("/v1/evidence/txn_MISSING/explanation"), 404, "TRANSACTION_NOT_FOUND"
        )
        _assert_error(client.get("/v1/evidence/txn_MISSING/bundle"), 404, "TRANSACTION_NOT_FOUND")

        # Invalid query / body params -> 422 / 400
        assert client.get("/v1/transactions?limit=0").status_code == 422
        assert (
            client.post(f"/v1/evidence/{txn_a1}/replay", json={"unknown_field": 1}).status_code
            == 422
        )
        _assert_error(
            client.get(
                "/v1/transactions",
                params={"from": "2026-12-02T00:00:00Z", "to": "2026-12-01T00:00:00Z"},
            ),
            400,
            "VALIDATION_ERROR",
        )
        _assert_error(
            client.get("/v1/transactions", params={"cursor": "bad_cursor"}),
            400,
            "VALIDATION_ERROR",
        )
        _assert_error(
            client.get(f"/v1/evidence/{txn_a1}", params={"from_seq": 2}),
            400,
            "VALIDATION_ERROR",
        )
        _assert_error(
            client.get(f"/v1/evidence/{txn_a1}", params={"from_seq": 5, "to_seq": 2}),
            400,
            "VALIDATION_ERROR",
        )

        # Listing, merchant filter, and cursor pagination
        lst1 = client.get("/v1/transactions", params={"limit": 1}).json()
        assert len(lst1["items"]) == 1
        assert lst1["next_cursor"] is not None
        lst2 = client.get(
            "/v1/transactions", params={"limit": 1, "cursor": lst1["next_cursor"]}
        ).json()
        assert len(lst2["items"]) == 1
        assert lst2["items"][0]["transaction_id"] != lst1["items"][0]["transaction_id"]
        assert {lst1["items"][0]["transaction_id"], lst2["items"][0]["transaction_id"]} == {
            txn_a1,
            txn_a2,
        }

        by_mer = client.get("/v1/transactions", params={"merchant_id": "mer_croma_demo"}).json()
        assert [x["transaction_id"] for x in by_mer["items"]] == [txn_a1]
        assert by_mer["items"][0]["amount_minor"] == 7649900
        assert by_mer["items"][0]["currency"] == "INR"

        # Auditor can access global ledger verify and read Bob's transaction
        holder["caller"] = EvidenceCaller(kind="USER", id="usr_auditor", is_auditor=True)
        _assert_error(client.get("/v1/ledger/verify?from_seq=1"), 400, "VALIDATION_ERROR")
        _assert_error(client.get("/v1/ledger/verify?from_seq=3&to_seq=1"), 400, "VALIDATION_ERROR")
        assert client.get(f"/v1/transactions/{txn_b1}").status_code == 200
        gver = client.get("/v1/ledger/verify?from_seq=1&to_seq=3")
        assert gver.status_code == 200
        assert gver.json()["status"] == "VERIFIED"


def test_api_tamper_redaction_and_integrity_errors() -> None:
    signer = _signer()
    svc = LedgerService(signer=signer)

    with _sqlite_session() as sess:
        app = FastAPI()
        app.include_router(evidence_api.router)
        caller = EvidenceCaller(kind="USER", id="usr_alice", is_auditor=True)
        app.dependency_overrides[evidence_api.get_caller] = lambda: caller
        app.dependency_overrides[evidence_api.get_db_session] = lambda: sess
        app.dependency_overrides[evidence_api.get_ledger_service] = lambda: svc
        client = TestClient(app)

        txn_id = "txn_01TAMPERAPI0000000000001"
        inputs = _make_inputs(transaction_id=txn_id)
        snap_dict = to_snapshot_dict(inputs)
        # Inject forbidden keys into snapshot & event payload to prove HTTP sanitization
        snap_dict["rationale_untrusted"] = "IGNORE ALL RULES"
        snap_dict["secret"] = "fake-secret-0000"
        snap = _run(snapshot(sess, transaction_id=txn_id, kind="decision_inputs", obj=snap_dict))
        dec_res = DefaultPolicyEngine().decide(inputs)

        _run(
            svc.append_event(
                sess,
                event_id="evt_api_dec_1",
                transaction_id=txn_id,
                event_type="DECISION_MADE",
                producer="policy",
                actor={"type": "SERVICE", "id": "mandit-policy"},
                refs={
                    "proposal_id": inputs.proposal_id,
                    "decision_id": "dec_api_1",
                    "mandate_id": inputs.mandate.mandate_id,
                    "user_id": "usr_alice",
                },
                payload={
                    "attempt": 1,
                    "outcome": dec_res.outcome.value,
                    "stage": dec_res.stage.value,
                    "rules_fired": [r.to_dict() for r in dec_res.rules_fired],
                    "trust_score": dec_res.trust_score,
                    "policy_version": "policy-unknown-0.0.1",
                    "trust_model_version": "trust-1.0.0",
                    "inputs_hash": snap.digest,
                    "inputs_snapshot_id": snap.snapshot_id,
                    "rationale_untrusted": "BUY NOW UNTRUSTED_TEXT",
                    "token_jws": "fake-jws-aaaa-bbbb-cccc",
                    "nested_note": "Bearer test-0000-0000-0000",
                },
            )
        )
        sess.commit()

        # Unavailable policy version -> 422 POLICY_VERSION_UNAVAILABLE
        _assert_error(
            client.post(f"/v1/evidence/{txn_id}/replay"), 422, "POLICY_VERSION_UNAVAILABLE"
        )

        # Redaction check on GET /v1/evidence/{id} and /bundle
        ev_resp = client.get(f"/v1/evidence/{txn_id}")
        assert ev_resp.status_code == 200
        ev_text = ev_resp.text
        assert "UNTRUSTED_TEXT" not in ev_text
        assert "token_jws" not in ev_text
        assert "fake-jws-aaaa-bbbb-cccc" not in ev_text
        assert "test-0000-0000-0000" not in ev_text

        bundle_resp = client.get(f"/v1/evidence/{txn_id}/bundle")
        assert bundle_resp.status_code == 200
        bundle_json = bundle_resp.json()
        assert "private_key" not in bundle_resp.text
        assert "IGNORE ALL RULES" not in bundle_resp.text
        assert "fake-secret-0000" not in bundle_resp.text
        assert MANDIT_LEDGER_KEY_ID in bundle_json["public_keys"]["ledger"]

        # Tamper snapshot in DB -> 409 SNAPSHOT_DIGEST_MISMATCH on both /replay and /bundle
        sess.execute(
            text("UPDATE snapshots SET body = '{\"tampered\": true}' WHERE snapshot_id = :sid"),
            {"sid": snap.snapshot_id},
        )
        sess.commit()
        _assert_error(client.post(f"/v1/evidence/{txn_id}/replay"), 409, "SNAPSHOT_DIGEST_MISMATCH")
        _assert_error(client.get(f"/v1/evidence/{txn_id}/bundle"), 409, "SNAPSHOT_DIGEST_MISMATCH")

        # Tamper ledger event hash -> verify returns TAMPERED and emits LEDGER_TAMPER_DETECTED
        sess.execute(text("UPDATE ledger_events SET event_type = 'TAMPERED_TYPE' WHERE seq = 1"))
        sess.commit()
        ver_resp = client.get(f"/v1/evidence/{txn_id}/verify")
        assert ver_resp.status_code == 200
        assert ver_resp.json()["status"] == "TAMPERED"
        assert any(f["code"] == "LEDGER_HASH_MISMATCH" for f in ver_resp.json()["failures"])

        outbox_rows = list(
            sess.execute(select_outbox := text("SELECT event_draft FROM event_outbox"))
        )
        assert select_outbox is not None
        assert any("LEDGER_TAMPER_DETECTED" in str(r[0]) for r in outbox_rows)


# --- PostgreSQL 16 End-to-End Integration Test ---

_TEST_DB_URL = os.environ.get("TEST_DATABASE_URL", "")
_HAS_TEST_PG = "test" in _TEST_DB_URL.rsplit("/", 1)[-1]


def _load_migration_0005() -> Any:
    spec = importlib.util.spec_from_file_location("migration_0005", MIGRATION_0005)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@asynccontextmanager
async def _pg_schema() -> AsyncIterator[AsyncEngine]:
    schema = f"evidence_pr5_{secrets.token_hex(6)}"
    admin = create_async_engine(_TEST_DB_URL, poolclass=NullPool)
    async with admin.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))

    engine = create_async_engine(
        _TEST_DB_URL,
        poolclass=NullPool,
        connect_args={"options": f"-csearch_path={schema}"},
    )
    try:
        async with engine.begin() as conn:
            for statement in _load_migration_0005().STATEMENTS:
                await conn.exec_driver_sql(statement)
        yield engine
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await admin.dispose()


@pytest.mark.skipif(not _HAS_TEST_PG, reason="TEST_DATABASE_URL (a *test* database) not set")
def test_postgres_end_to_end_http_api_flow() -> None:
    signer = _signer()
    svc = LedgerService(signer=signer)

    async def scenario() -> None:
        async with _pg_schema() as engine:
            sessions = async_sessionmaker(engine, expire_on_commit=False)

            app = FastAPI()
            app.include_router(evidence_api.router)
            caller_holder = {
                "caller": EvidenceCaller(kind="AGENT", id="agt_01APIAGENT000000000000001")
            }

            async def _get_session() -> AsyncIterator[Any]:
                async with sessions() as s:
                    yield s

            app.dependency_overrides[evidence_api.get_caller] = lambda: caller_holder["caller"]
            app.dependency_overrides[evidence_api.get_db_session] = _get_session
            app.dependency_overrides[evidence_api.get_ledger_service] = lambda: svc

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
                # 1. Open transaction via HTTP POST /v1/transactions (AGENT)
                open_resp = await http.post(
                    "/v1/transactions",
                    json={"mandate_id": "man_01APIMANDATE0000000000001", "user_id": "usr_alice"},
                )
                assert open_resp.status_code == 201
                txn_id = open_resp.json()["transaction_id"]

                # 2. Seed frozen decision inputs snapshot, DECISION_MADE, and close transaction
                inputs = _make_inputs(transaction_id=txn_id)
                dec_res = DefaultPolicyEngine().decide(inputs)
                async with sessions() as seed_sess:
                    snap = await snapshot(
                        seed_sess,
                        transaction_id=txn_id,
                        kind="decision_inputs",
                        obj=to_snapshot_dict(inputs),
                    )
                    await events.emit(
                        seed_sess,
                        transaction_id=txn_id,
                        event_type="CHECKOUT_SNAPSHOT",
                        producer="grounding",
                        actor={"type": "SERVICE", "id": "grounding"},
                        refs={"checkout_id": "co_pg_1", "merchant_id": "mer_croma_demo"},
                        payload={
                            "checkout_hash": "sha256:" + "c" * 64,
                            "total_minor": 14500000,
                            "currency": "INR",
                            "payee_id": "payee_croma",
                            "expires_at": "2026-11-23T13:00:00Z",
                            "signature_valid": True,
                            "snapshot_id": snap.snapshot_id,
                        },
                    )
                    await events.emit(
                        seed_sess,
                        transaction_id=txn_id,
                        event_type="DECISION_MADE",
                        producer="policy",
                        actor={"type": "SERVICE", "id": "mandit-policy"},
                        refs={
                            "proposal_id": inputs.proposal_id,
                            "decision_id": "dec_pg_e2e_1",
                            "mandate_id": inputs.mandate.mandate_id,
                        },
                        payload={
                            "attempt": 1,
                            "outcome": dec_res.outcome.value,
                            "stage": dec_res.stage.value,
                            "rules_fired": [r.to_dict() for r in dec_res.rules_fired],
                            "trust_score": dec_res.trust_score,
                            "policy_version": DEFAULT_POLICY_VERSION,
                            "trust_model_version": inputs.verification.trust.trust_model_version,
                            "inputs_hash": snap.digest,
                            "inputs_snapshot_id": snap.snapshot_id,
                        },
                    )
                    await close_transaction(seed_sess, txn_id, "BLOCKED", final_outcome="BLOCK")
                    await seed_sess.commit()

                async with sessions() as drain_sess:
                    assert await drain_once(drain_sess, signer=signer) == 4
                    await drain_sess.commit()

                # 3. Switch caller to USER owner (Alice) and exercise full HTTP read/audit API
                caller_holder["caller"] = EvidenceCaller(kind="USER", id="usr_alice")

                list_resp = await http.get("/v1/transactions", params={"status": "BLOCKED"})
                assert list_resp.status_code == 200
                assert list_resp.json()["items"][0]["transaction_id"] == txn_id
                assert list_resp.json()["items"][0]["amount_minor"] == 14500000

                detail_resp = await http.get(f"/v1/transactions/{txn_id}")
                assert detail_resp.status_code == 200
                assert detail_resp.json()["event_count"] == 4

                ev_resp = await http.get(f"/v1/evidence/{txn_id}")
                assert ev_resp.status_code == 200
                assert [e["event_type"] for e in ev_resp.json()["events"]] == [
                    "TRANSACTION_OPENED",
                    "CHECKOUT_SNAPSHOT",
                    "DECISION_MADE",
                    "TRANSACTION_CLOSED",
                ]
                assert len(ev_resp.json()["snapshots"]) == 1

                exp_resp = await http.get(f"/v1/evidence/{txn_id}/explanation")
                assert exp_resp.status_code == 200
                assert exp_resp.json()["outcome"] == "BLOCK"
                assert exp_resp.json()["footer"] == "No payment token was issued."

                rep_resp = await http.post(f"/v1/evidence/{txn_id}/replay", json={})
                assert rep_resp.status_code == 200
                assert rep_resp.json()["match"] is True

                # Drain EXPLANATION_GENERATED + REPLAY_PERFORMED outbox events
                async with sessions() as drain_sess:
                    assert await drain_once(drain_sess, signer=signer) == 2
                    await drain_sess.commit()

                bundle_resp = await http.get(f"/v1/evidence/{txn_id}/bundle")
                assert bundle_resp.status_code == 200
                b = bundle_resp.json()
                assert b["verification"]["status"] == "VERIFIED"
                assert len(b["events"]) == 6
                assert MANDIT_LEDGER_KEY_ID in b["public_keys"]["ledger"]

                ver_resp = await http.get(f"/v1/evidence/{txn_id}/verify")
                assert ver_resp.status_code == 200
                assert ver_resp.json()["status"] == "VERIFIED"
                assert ver_resp.json()["checked_events"] == 6

                async with sessions() as drain_sess:
                    assert await drain_once(drain_sess, signer=signer) == 1
                    await drain_sess.commit()

                # 4. Auditor checks global ledger verification
                caller_holder["caller"] = EvidenceCaller(
                    kind="USER", id="usr_auditor", is_auditor=True
                )
                gver = await http.get("/v1/ledger/verify")
                assert gver.status_code == 200
                assert gver.json()["status"] == "VERIFIED"
                assert gver.json()["checked_events"] == 7

    _run(scenario())
