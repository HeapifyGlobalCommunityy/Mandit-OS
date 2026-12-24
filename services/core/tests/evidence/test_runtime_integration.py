"""Tests for Team 5 Stage 1 runtime wiring and Stage 2A Evidence API improvements."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.pool import StaticPool

from mandit.common.crypto import Ed25519Signer, b64url_encode
from mandit.common.models import Base
from mandit.devserver import create_devserver_app
from mandit.evidence import EvidenceService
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
from mandit.evidence.runtime import EvidenceRuntime
from mandit.evidence.service import MANDIT_LEDGER_KEY_ID, LedgerConfigurationError, LedgerService
from mandit.identity.schemas import AgentContext
from mandit.tokens.service_auth import ServiceAuthVerifier


def _run[T](coro: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coro)


def _make_service_jwt(
    private_key: ed25519.Ed25519PrivateKey,
    *,
    kid: str,
    iss: str = "gateway",
    aud: str = "mandit-core",
    ttl_seconds: int = 120,
    iat_offset: int = 0,
) -> str:
    now = int(time.time()) + iat_offset
    header = {"alg": "EdDSA", "typ": "JWT", "kid": kid}
    claims = {
        "iss": iss,
        "aud": aud,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": f"jti_{now}_{iss}",
    }
    h_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    c_b64 = b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = private_key.sign(f"{h_b64}.{c_b64}".encode("ascii"))
    return f"{h_b64}.{c_b64}.{b64url_encode(sig)}"


def _sqlite_sync_and_async_factory() -> tuple[Any, Any]:
    # Use SQLAlchemy sync/async-compatible in-memory SQLite via thread-safe StaticPool
    # with an async adapter wrapping sync session or real sqlite async if available.
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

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
    return engine, sessionmaker(bind=engine, expire_on_commit=False)


class _AsyncSessionShim:
    """Thin async wrapper around a sync SQLite Session for exercising async FastAPI lifespans."""

    def __init__(self, session_maker: Any) -> None:
        self._sm = session_maker
        self._sess: Any = None

    async def __aenter__(self) -> _AsyncSessionShim:
        self._sess = self._sm()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if exc_type is not None:
                self._sess.rollback()
        finally:
            self._sess.close()

    def add(self, obj: Any) -> None:
        self._sess.add(obj)

    def begin_nested(self) -> Any:
        return self._sess.begin_nested()

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        return self._sess.execute(*args, **kwargs)

    async def flush(self) -> None:
        self._sess.flush()

    async def commit(self) -> None:
        self._sess.commit()

    async def rollback(self) -> None:
        self._sess.rollback()

    async def connection(self) -> Any:
        return self._sess.connection()

    async def get(self, *args: Any, **kwargs: Any) -> Any:
        return self._sess.get(*args, **kwargs)


def test_ledger_service_satisfies_evidence_service_protocol() -> None:
    svc = LedgerService(signer=Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID))
    typed: EvidenceService = svc
    assert typed.export_public_keys_b64()


def test_runtime_service_auth_untrusted_headers_and_outbox_lifespan() -> None:
    engine, sync_sm = _sqlite_sync_and_async_factory()
    ledger_signer = Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)
    service_priv = ed25519.Ed25519PrivateKey.generate()
    service_pub = service_priv.public_key()
    verifier = ServiceAuthVerifier(
        trusted_keys={"svc-key-1": service_pub},
        default_issuer="mandit-core",
        default_audience="mandit-core",
    )
    ledger_svc = LedgerService(
        signer=ledger_signer,
        component_public_keys={
            "policy": {"pol-1": ed25519.Ed25519PrivateKey.generate().public_key()},
            "token": {"tok-1": ed25519.Ed25519PrivateKey.generate().public_key()},
            "kya": {"kya-1": ed25519.Ed25519PrivateKey.generate().public_key()},
        },
    )

    async def _agent_verifier(request: Any) -> AgentContext | None:
        if request.headers.get("authorization") == "Bearer valid-agent-kya":
            return AgentContext(
                agent_id="agt_runtime_1",
                operator_id="op_1",
                key_id="akey_1",
                key_thumbprint="sha256:" + "a" * 64,
                scopes=frozenset({"transaction:open"}),
                credential_id="kya_runtime_1",
                verified_at=datetime.now(UTC),
            )
        return None

    async def _user_verifier(token: str) -> EvidenceCaller | None:
        if token == "alice-session":
            return EvidenceCaller(kind="USER", id="usr_alice")
        if token == "auditor-session":
            return EvidenceCaller(kind="USER", id="usr_auditor", is_auditor=True)
        return None

    runtime = EvidenceRuntime(
        session_factory=lambda: _AsyncSessionShim(sync_sm),  # type: ignore[arg-type]
        ledger_service=ledger_svc,
        ledger_signer=ledger_signer,
        service_verifier=verifier,
        service_issuer_keys={"gateway": frozenset({"svc-key-1"})},
        agent_verifier=_agent_verifier,
        user_verifier=_user_verifier,
        outbox_poll_interval=0.02,
    )
    app = create_devserver_app(runtime=runtime)

    try:
        with TestClient(app) as client:
            assert runtime.is_drainer_running is True
            # Guard against duplicate background OutboxDrainer workers
            assert _run(runtime.start()) is False

            # Untrusted headers never authenticate
            r_untrusted = client.get(
                "/v1/transactions",
                headers={
                    "X-User-ID": "usr_alice",
                    "X-Auditor": "true",
                    "X-Service-ID": "gateway",
                },
            )
            assert r_untrusted.status_code == 401

            # Forged/untrusted issuer or wrong scheme -> 401
            bad_jwt = _make_service_jwt(service_priv, kid="svc-key-1", iss="evil-svc")
            assert (
                client.get(
                    "/v1/ledger/verify",
                    headers={"Authorization": f"Service {bad_jwt}"},
                ).status_code
                == 401
            )
            expired_jwt = _make_service_jwt(
                service_priv, kid="svc-key-1", iss="gateway", ttl_seconds=10, iat_offset=-60
            )
            assert (
                client.get(
                    "/v1/ledger/verify",
                    headers={"Authorization": f"Service {expired_jwt}"},
                ).status_code
                == 401
            )

            # Verified SERVICE JWT opens transaction & emits outbox event
            svc_jwt = _make_service_jwt(service_priv, kid="svc-key-1", iss="gateway")
            r_open = client.post(
                "/v1/transactions",
                json={
                    "mandate_id": "man_rt_1",
                    "user_id": "usr_alice",
                    "agent_id": "agt_runtime_1",
                },
                headers={"Authorization": f"Service {svc_jwt}"},
            )
            assert r_open.status_code == 201
            txn_id = r_open.json()["transaction_id"]

            # Agent authentication works via verified HTTP sig + KYA hook
            r_agent_open = client.post(
                "/v1/transactions",
                json={"mandate_id": "man_rt_2", "user_id": "usr_alice"},
                headers={
                    "Authorization": "Bearer valid-agent-kya",
                    "Signature-Input": 'sig1=("@method");created=1',
                    "Signature": "sig1=:dGVzdA==:",
                },
            )
            assert r_agent_open.status_code == 201

            # Wait briefly for OutboxDrainer worker started by FastAPI lifespan
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with sync_sm() as check_sess:
                    count = len(list(check_sess.execute(select(LedgerEventModel)).scalars().all()))
                if count >= 2:
                    break
                time.sleep(0.03)
            with sync_sm() as check_sess:
                drained_rows = list(check_sess.execute(select(LedgerEventModel)).scalars().all())
            assert len(drained_rows) == 2

            # Verified USER owner reads transaction summary + bundle public keys
            r_get = client.get(
                f"/v1/transactions/{txn_id}",
                headers={"Authorization": "Bearer alice-session"},
            )
            assert r_get.status_code == 200
            assert r_get.json()["chain_status"] == "VERIFIED"

            # Non-auditor USER denied global verify
            assert (
                client.get(
                    "/v1/ledger/verify",
                    headers={"Authorization": "Bearer alice-session"},
                ).status_code
                == 403
            )

            # Auditor USER can run global verify
            r_aud = client.get(
                "/v1/ledger/verify",
                headers={"Authorization": "Bearer auditor-session"},
            )
            assert r_aud.status_code == 200
            assert r_aud.json()["status"] == "VERIFIED"

            # Bundle exports ledger + policy + token + kya public keys (never private keys)
            r_bundle = client.get(
                f"/v1/evidence/{txn_id}/bundle",
                headers={"Authorization": "Bearer alice-session"},
            )
            assert r_bundle.status_code == 200
            pub_keys = r_bundle.json()["public_keys"]
            assert MANDIT_LEDGER_KEY_ID in pub_keys["ledger"]
            assert "pol-1" in pub_keys["policy"]
            assert "tok-1" in pub_keys["token"]
            assert "kya-1" in pub_keys["kya"]
            assert "private" not in r_bundle.text.lower()

        # After TestClient context exit, FastAPI lifespan stops OutboxDrainer cleanly
        assert runtime.is_drainer_running is False
    finally:
        engine.dispose()


def test_runtime_from_env_fail_closed_and_malformed_config_rejected() -> None:
    rt = EvidenceRuntime.from_env({})
    assert rt.ledger_service is None
    assert rt.session_factory is None
    assert _run(rt.start()) is False

    # Bearer token with no user_verifier stays fail-closed (401)
    app = create_devserver_app(runtime=rt)
    client = TestClient(app)
    assert (
        client.get(
            "/v1/transactions",
            headers={"Authorization": "Bearer forged.jwt.token"},
        ).status_code
        == 401
    )

    with pytest.raises(LedgerConfigurationError):
        EvidenceRuntime.from_env({"MANDIT_LEDGER_SIGNING_KEY": "not-valid-base64"})

    # Configured signing key + component public keys load cleanly into LedgerService bundle keys
    seed_b64 = b64url_encode(b"\x11" * 32)
    pol_pub = b64url_encode(
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    rt_keys = EvidenceRuntime.from_env(
        {
            "MANDIT_LEDGER_SIGNING_KEY": seed_b64,
            "MANDIT_POLICY_PUBLIC_KEY": pol_pub,
            "MANDIT_POLICY_KEY_ID": "pol-env-1",
            # Private signing keys for other components must never leak or populate public keys
            "MANDIT_KYA_SIGNING_KEY": b64url_encode(b"\x22" * 32),
        }
    )
    assert rt_keys.ledger_service is not None
    bundle_keys = rt_keys.ledger_service.export_bundle_public_keys_b64()
    assert MANDIT_LEDGER_KEY_ID in bundle_keys["ledger"]
    assert bundle_keys["policy"] == {"pol-env-1": pol_pub}
    assert "kya" not in bundle_keys
    assert seed_b64 not in json.dumps(bundle_keys)

    from mandit.evidence.keys import load_component_public_keys_from_env

    rotated = load_component_public_keys_from_env(
        {
            "MANDIT_TOKEN_PUBLIC_KEYS": json.dumps({"tok-1": pol_pub, "tok-2": pol_pub}),
            "MANDIT_KYA_PUBLIC_KEY": pol_pub,
            "MANDIT_KYA_KEY_ID": "kya-main",
        }
    )
    assert set(rotated["token"]) == {"tok-1", "tok-2"}
    assert set(rotated["kya"]) == {"kya-main"}
    with pytest.raises(LedgerConfigurationError):
        load_component_public_keys_from_env({"MANDIT_POLICY_PUBLIC_KEYS": "[]"})


def test_service_jwt_issuer_bound_to_authorized_key_id() -> None:
    gw_priv = ed25519.Ed25519PrivateKey.generate()
    pay_priv = ed25519.Ed25519PrivateKey.generate()
    gw_pub = b64url_encode(gw_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    pay_pub = b64url_encode(pay_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

    # Public keys without explicit issuer->key bindings fail closed
    unbound_rt = EvidenceRuntime.from_env(
        {"MANDIT_SERVICE_PUBLIC_KEYS": json.dumps({"gw-k1": gw_pub})}
    )
    assert unbound_rt.service_issuer_keys == {}
    gw_jwt = _make_service_jwt(gw_priv, kid="gw-k1", iss="gateway")

    engine, sync_sm = _sqlite_sync_and_async_factory()
    ledger_signer = Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)
    ledger_svc = LedgerService(signer=ledger_signer)

    unbound_app = create_devserver_app(runtime=unbound_rt)
    assert (
        TestClient(unbound_app)
        .get("/v1/ledger/verify", headers={"Authorization": f"Service {gw_jwt}"})
        .status_code
        == 401
    )

    # Configured issuer->kid binding rejects cross-service key impersonation
    rt = EvidenceRuntime.from_env(
        {
            "MANDIT_SERVICE_PUBLIC_KEYS": json.dumps({"gw-k1": gw_pub, "pay-k1": pay_pub}),
            "MANDIT_SERVICE_ISSUER_KEYS": json.dumps(
                {"gateway": ["gw-k1"], "payments": ["pay-k1"]}
            ),
        }
    )
    rt.session_factory = lambda: _AsyncSessionShim(sync_sm)  # type: ignore[arg-type]
    rt.ledger_service = ledger_svc
    rt.ledger_signer = ledger_signer

    app = create_devserver_app(runtime=rt)
    client = TestClient(app)
    try:
        # Legitimate binding succeeds
        assert (
            client.get(
                "/v1/ledger/verify",
                headers={"Authorization": f"Service {gw_jwt}"},
            ).status_code
            == 200
        )

        # Cross-service substitution: gateway key tries to claim iss="payments" -> 401!
        impersonate_payments = _make_service_jwt(gw_priv, kid="gw-k1", iss="payments")
        assert (
            client.get(
                "/v1/ledger/verify",
                headers={"Authorization": f"Service {impersonate_payments}"},
            ).status_code
            == 401
        )

        # Payments key tries to claim iss="gateway" -> 401!
        impersonate_gw = _make_service_jwt(pay_priv, kid="pay-k1", iss="gateway")
        assert (
            client.get(
                "/v1/ledger/verify",
                headers={"Authorization": f"Service {impersonate_gw}"},
            ).status_code
            == 401
        )

        # Unknown issuer / unbound key -> 401
        unknown_iss = _make_service_jwt(gw_priv, kid="gw-k1", iss="policy")
        assert (
            client.get(
                "/v1/ledger/verify",
                headers={"Authorization": f"Service {unknown_iss}"},
            ).status_code
            == 401
        )
    finally:
        engine.dispose()


def test_db_level_pagination_tiebreaker_merchant_filter_and_chain_status() -> None:
    engine, sync_sm = _sqlite_sync_and_async_factory()
    signer = Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)
    svc = LedgerService(signer=signer)

    with sync_sm() as sess:
        from fastapi import FastAPI

        from mandit.evidence.outbox import drain_once

        app = FastAPI()
        app.include_router(evidence_api.router)
        holder: dict[str, Any] = {"caller": EvidenceCaller(kind="USER", id="usr_alice")}
        app.dependency_overrides[evidence_api.get_caller] = lambda: holder["caller"]
        app.dependency_overrides[evidence_api.get_db_session] = lambda: sess
        app.dependency_overrides[evidence_api.get_ledger_service] = lambda: svc
        client = TestClient(app)

        same_ts = datetime(2026, 11, 24, 10, 0, 0, tzinfo=UTC)
        older_ts = same_ts - timedelta(minutes=5)
        agent = AgentContext(
            agent_id="agt_pg_1",
            operator_id="op_1",
            key_id="akey_1",
            key_thumbprint="sha256:" + "1" * 64,
            scopes=frozenset({"transaction:open"}),
            credential_id="kya_1",
            verified_at=same_ts,
        )

        # Two transactions with identical opened_at to exercise tie-breaker cursor ordering,
        # plus one older transaction and one belonging to Bob.
        _run(
            svc.open_transaction(
                sess,
                "man_1",
                agent,
                user_id="usr_alice",
                transaction_id="txn_01B",
                opened_at=same_ts,
            )
        )
        _run(
            svc.open_transaction(
                sess,
                "man_1",
                agent,
                user_id="usr_alice",
                transaction_id="txn_01A",
                opened_at=same_ts,
            )
        )
        _run(
            svc.open_transaction(
                sess,
                "man_1",
                agent,
                user_id="usr_alice",
                transaction_id="txn_01OLD",
                opened_at=older_ts,
            )
        )
        _run(
            svc.open_transaction(
                sess, "man_b", agent, user_id="usr_bob", transaction_id="txn_BOB", opened_at=same_ts
            )
        )
        # Attach merchant_id via CHECKOUT_SNAPSHOT payload only (no refs.merchant_id) on txn_01A
        _run(
            svc.append_event(
                sess,
                event_id="evt_co_payload_merchant",
                transaction_id="txn_01A",
                event_type="CHECKOUT_SNAPSHOT",
                producer="grounding",
                actor={"type": "SERVICE", "id": "grounding"},
                refs={"checkout_id": "co_m_1"},
                payload={
                    "checkout_hash": "sha256:" + "e" * 64,
                    "merchant_id": "mer_payload_only",
                    "total_minor": 50000,
                    "currency": "INR",
                    "payee_id": "payee_1",
                    "expires_at": "2026-11-24T12:00:00Z",
                    "signature_valid": True,
                    "snapshot_id": "snap_m_1",
                },
            )
        )
        _run(drain_once(sess, signer=signer))
        sess.commit()

        # Keyset pagination walks txn_01B -> txn_01A -> txn_01OLD cleanly despite equal timestamps
        p1 = client.get("/v1/transactions", params={"limit": 1}).json()
        assert [x["transaction_id"] for x in p1["items"]] == ["txn_01B"]
        assert p1["items"][0]["chain_status"] == "VERIFIED"
        assert p1["next_cursor"] == "txn_01B"

        p2 = client.get("/v1/transactions", params={"limit": 1, "cursor": p1["next_cursor"]}).json()
        assert [x["transaction_id"] for x in p2["items"]] == ["txn_01A"]
        assert p2["next_cursor"] == "txn_01A"

        p3 = client.get("/v1/transactions", params={"limit": 1, "cursor": p2["next_cursor"]}).json()
        assert [x["transaction_id"] for x in p3["items"]] == ["txn_01OLD"]
        assert p3["next_cursor"] is None

        # merchant_id DB filter matches payload.merchant_id as well as refs.merchant_id
        mer_res = client.get("/v1/transactions", params={"merchant_id": "mer_payload_only"}).json()
        assert [x["transaction_id"] for x in mer_res["items"]] == ["txn_01A"]

        # Alice cannot use Bob's transaction_id as cursor (no oracle / cross-user enumeration)
        bad_cursor = client.get("/v1/transactions", params={"cursor": "txn_BOB"})
        assert bad_cursor.status_code == 400
        assert bad_cursor.json()["error"]["code"] == "VALIDATION_ERROR"

        # Corrupted ledger prefix (mutating anchor event_hash at seq=1) invalidates cache
        # automatically and switches TransactionSummary.chain_status to TAMPERED
        from sqlalchemy import text

        sess.execute(
            text("UPDATE ledger_events SET event_hash = :bad WHERE seq = 1"),
            {"bad": "sha256:" + "f" * 64},
        )
        sess.commit()
        tampered_list = client.get("/v1/transactions", params={"limit": 1}).json()
        assert tampered_list["items"][0]["chain_status"] == "TAMPERED"
        tampered_detail = client.get(
            f"/v1/transactions/{tampered_list['items'][0]['transaction_id']}"
        ).json()
        assert tampered_detail["chain_status"] == "TAMPERED"

    engine.dispose()


def test_verification_progress_cache_incremental_tamper_and_concurrency() -> None:
    from sqlalchemy import text

    engine, sync_sm = _sqlite_sync_and_async_factory()
    signer = Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)
    svc = LedgerService(signer=signer)
    seen_ranges: list[tuple[int, int] | None] = []
    orig_verify = svc.verify

    async def _spy_verify(
        session: Any,
        transaction_id: str | None = None,
        seq_range: tuple[int, int] | None = None,
    ) -> Any:
        seen_ranges.append(seq_range)
        return await orig_verify(session, transaction_id=transaction_id, seq_range=seq_range)

    svc.verify = _spy_verify  # type: ignore[method-assign]

    try:
        with sync_sm() as sess:
            for idx in range(1, 4):
                _run(
                    svc.append_event(
                        sess,
                        event_id=f"evt_cache_{idx}",
                        transaction_id="txn_01CACHE1",
                        event_type="TRANSACTION_OPENED",
                        producer="evidence",
                        actor={"type": "AGENT", "id": "agt_1"},
                        refs={
                            "mandate_id": "man_1",
                            "agent_id": "agt_1",
                            "user_id": "usr_alice",
                        },
                        payload={"opened_at": "2026-11-24T10:00:00Z"},
                    )
                )
            sess.commit()

            # 1. First call verifies full prefix (1..3)
            v1 = _run(svc.verify_prefix_cached(sess, target_seq=3))
            assert v1.status == "VERIFIED"
            assert seen_ranges[-1] == (1, 3)
            assert svc.get_verified_progress(sess) == 3

            # 2. Subsequent call at same/smaller seq performs 0 full verify calls
            calls_before = len(seen_ranges)
            v2 = _run(svc.verify_prefix_cached(sess, target_seq=3))
            assert v2.status == "VERIFIED"
            assert v2.checked_events == 0
            assert len(seen_ranges) == calls_before

            # 3. Newly appended events (4..5) verify only the delta (3..5)
            for idx in (4, 5):
                _run(
                    svc.append_event(
                        sess,
                        event_id=f"evt_cache_{idx}",
                        transaction_id="txn_01CACHE2",
                        event_type="TRANSACTION_OPENED",
                        producer="evidence",
                        actor={"type": "AGENT", "id": "agt_1"},
                        refs={
                            "mandate_id": "man_1",
                            "agent_id": "agt_1",
                            "user_id": "usr_alice",
                        },
                        payload={"opened_at": "2026-11-24T10:00:00Z"},
                    )
                )
            sess.commit()

            v3 = _run(svc.verify_prefix_cached(sess, target_seq=5))
            assert v3.status == "VERIFIED"
            assert seen_ranges[-1] == (3, 5)
            assert svc.get_verified_progress(sess) == 5

            # 4. Concurrent requests hitting verify_prefix_cached stay safe and consistent
            async def _concurrent_checks() -> list[Any]:
                return list(
                    await asyncio.gather(
                        *(svc.verify_prefix_cached(sess, target_seq=5) for _ in range(6))
                    )
                )

            conc_results = _run(_concurrent_checks())
            assert all(r.status == "VERIFIED" for r in conc_results)
            assert svc.get_verified_progress(sess) == 5

            # 5. Explicit cache invalidation forces rebuild from seq=1
            svc.invalidate_verification_cache()
            assert svc.get_verified_progress(sess) == 0
            v4 = _run(svc.verify_prefix_cached(sess, target_seq=5))
            assert v4.status == "VERIFIED"
            assert seen_ranges[-1] == (1, 5)
            assert svc.get_verified_progress(sess) == 5

            # 6. Corrupted prefix (anchor mismatch at seq=1) invalidates cache & fails closed
            sess.execute(
                text("UPDATE ledger_events SET event_hash = :bad WHERE seq = 1"),
                {"bad": "sha256:" + "e" * 64},
            )
            sess.commit()
            v5 = _run(svc.verify_prefix_cached(sess, target_seq=5))
            assert v5.status == "TAMPERED"
            assert svc.get_verified_progress(sess) == 0
    finally:
        engine.dispose()
