"""Unit, tamper-detection, and PostgreSQL integration tests for the Evidence Ledger (PR #1)."""

import asyncio
import importlib.util
import json
import os
import secrets
import sys
from collections.abc import AsyncIterator, Coroutine, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from mandit.common.crypto import Ed25519Signer, b64url_encode
from mandit.common.models import Base
from mandit.evidence.models import (
    EventOutboxModel,
    LedgerEventModel,
    LedgerPayloadModel,
    ReplayModel,
    SnapshotModel,
    TransactionModel,
)
from mandit.evidence.service import (
    GENESIS,
    MANDIT_LEDGER_KEY_ID,
    LedgerConfigurationError,
    LedgerService,
    append_event,
    compute_event_hash,
    load_ledger_public_keys_from_env,
    load_ledger_signer_from_env,
    sign_event_hash,
    verify,
    verify_event_signature,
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
    """Create a fresh in-memory SQLite database containing all Team 5 ORM tables."""
    engine = create_engine("sqlite:///:memory:")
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


def _signer(key_id: str = MANDIT_LEDGER_KEY_ID) -> Ed25519Signer:
    return Ed25519Signer(key_id=key_id)


async def _append_sample_chain(
    session: Any,
    signer: Ed25519Signer,
) -> list[Any]:
    """Append 4 synthetic events (including a duplicate payload) across two transactions."""
    e1 = await append_event(
        session,
        event_id="evt_01TEST000000000000000001",
        transaction_id="txn_01TEST000000000000000001",
        event_type="TRANSACTION_OPENED",
        producer="evidence",
        actor={"type": "SERVICE", "id": "evidence"},
        refs={"mandate_id": "man_01TEST", "agent_id": "agt_01TEST", "user_id": "usr_01TEST"},
        payload={"opened_at": "2026-11-23T10:00:00Z"},
        occurred_at=datetime(2026, 11, 23, 10, 0, 0, tzinfo=UTC),
        signer=signer,
    )
    e2 = await append_event(
        session,
        event_id="evt_01TEST000000000000000002",
        transaction_id="txn_01TEST000000000000000001",
        event_type="DECISION_MADE",
        producer="policy",
        actor={"type": "SERVICE", "id": "policy"},
        refs={
            "mandate_id": "man_01TEST",
            "proposal_id": "prop_01TEST",
            "decision_id": "dec_01TEST",
        },
        payload={"outcome": "ALLOW", "rules_fired": [], "policy_version": "policy-1.0.0"},
        # Exercise non-UTC timezone normalization (+05:30 -> UTC)
        occurred_at=datetime(
            2026, 11, 23, 15, 31, 0, 123456, tzinfo=timezone(timedelta(hours=5, minutes=30))
        ),
        signer=signer,
    )
    # Duplicate payload on a second transaction to exercise idempotent ledger_payloads insert.
    e3 = await append_event(
        session,
        event_id="evt_01TEST000000000000000003",
        transaction_id="txn_01TEST000000000000000002",
        event_type="DECISION_MADE",
        producer="policy",
        actor={"type": "SERVICE", "id": "policy"},
        refs={
            "mandate_id": "man_01TEST",
            "proposal_id": "prop_02TEST",
            "decision_id": "dec_02TEST",
        },
        payload={"outcome": "ALLOW", "rules_fired": [], "policy_version": "policy-1.0.0"},
        occurred_at=datetime(2026, 11, 23, 10, 2, 0, tzinfo=UTC),
        signer=signer,
    )
    e4 = await append_event(
        session,
        event_id="evt_01TEST000000000000000004",
        transaction_id="txn_01TEST000000000000000001",
        event_type="TRANSACTION_CLOSED",
        producer="evidence",
        actor={"type": "SERVICE", "id": "evidence"},
        refs={"mandate_id": "man_01TEST"},
        payload={"status": "PAID", "final_outcome": "ALLOW"},
        occurred_at=datetime(2026, 11, 23, 10, 3, 0, tzinfo=UTC),
        signer=signer,
    )
    session.commit()
    return [e1, e2, e3, e4]


def test_valid_chain_append_and_verify() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        events = _run(_append_sample_chain(session, signer))

        assert [e.seq for e in events] == [1, 2, 3, 4]
        assert events[0].prev_hash == GENESIS
        assert events[1].prev_hash == events[0].event_hash
        assert events[2].prev_hash == events[1].event_hash
        assert events[3].prev_hash == events[2].event_hash
        assert events[1].payload_hash == events[2].payload_hash
        assert all(verify_event_signature(signer, e.event_hash, e.signature) for e in events)

        global_res = _run(verify(session, signer=signer))
        assert global_res.status == "VERIFIED"
        assert global_res.checked_events == 4
        assert global_res.first_seq == 1
        assert global_res.last_seq == 4
        assert global_res.failures == []

        # Transaction-scoped verification proves provenance across full prefix 1..4.
        txn_res = _run(
            verify(session, transaction_id="txn_01TEST000000000000000001", signer=signer)
        )
        assert txn_res.status == "VERIFIED"
        assert txn_res.checked_events == 4
        assert txn_res.first_seq == 1
        assert txn_res.last_seq == 4
        assert txn_res.failures == []

        unknown_res = _run(verify(session, transaction_id="txn_UNKNOWN", signer=signer))
        assert unknown_res.status == "VERIFIED"
        assert unknown_res.checked_events == 0
        assert unknown_res.first_seq is None
        assert unknown_res.last_seq is None
        assert unknown_res.failures == []

        range_res = _run(verify(session, seq_range=(2, 3), signer=signer))
        assert range_res.status == "VERIFIED"
        assert range_res.checked_events == 2
        assert range_res.failures == []


def test_empty_ledger_verifies_cleanly() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        res = _run(verify(session, signer=signer))
        assert res.status == "VERIFIED"
        assert res.checked_events == 0
        assert res.first_seq is None
        assert res.last_seq is None
        assert res.failures == []


def test_missing_signing_config_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    for env_name in (
        "MANDIT_LEDGER_SIGNING_KEY",
        "MANDIT_LEDGER_KEY_ID",
        "MANDIT_LEDGER_PUBLIC_KEY",
        "MANDIT_LEDGER_PUBLIC_KEYS",
    ):
        monkeypatch.delenv(env_name, raising=False)

    with pytest.raises(LedgerConfigurationError, match="MANDIT_LEDGER_SIGNING_KEY"):
        load_ledger_signer_from_env({})
    with pytest.raises(LedgerConfigurationError, match="No ledger verification keys"):
        load_ledger_public_keys_from_env({})
    with pytest.raises(LedgerConfigurationError):
        LedgerService.from_env({})
    with pytest.raises(LedgerConfigurationError, match="32-byte Ed25519 seed"):
        load_ledger_signer_from_env({"MANDIT_LEDGER_SIGNING_KEY": "not-valid-base64url"})

    with _sqlite_session() as session:
        with pytest.raises(LedgerConfigurationError, match="MANDIT_LEDGER_SIGNING_KEY"):
            _run(
                append_event(
                    session,
                    transaction_id="txn_noconfig",
                    event_type="TRANSACTION_OPENED",
                    producer="evidence",
                    actor={"type": "SERVICE", "id": "evidence"},
                    refs={"mandate_id": "man_1"},
                    payload={"opened_at": "2026-11-23T10:00:00Z"},
                )
            )
        with pytest.raises(LedgerConfigurationError, match="No ledger verification keys"):
            _run(verify(session))


def test_signatures_survive_service_restart_from_env() -> None:
    seed_b64 = b64url_encode(secrets.token_bytes(32))
    env = {
        "MANDIT_LEDGER_SIGNING_KEY": seed_b64,
        "MANDIT_LEDGER_KEY_ID": "mandit-ledger-2026-11",
    }
    svc_before_restart = LedgerService.from_env(env)
    pub_b64 = b64url_encode(svc_before_restart._signer.public_key.public_bytes_raw())

    with _sqlite_session() as session:
        _run(
            svc_before_restart.append_event(
                session,
                event_id="evt_restart_1",
                transaction_id="txn_restart",
                event_type="TRANSACTION_OPENED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_restart"},
                payload={"opened_at": "2026-11-23T10:00:00Z"},
            )
        )
        _run(
            svc_before_restart.append_event(
                session,
                event_id="evt_restart_2",
                transaction_id="txn_restart",
                event_type="TRANSACTION_CLOSED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_restart"},
                payload={"status": "PAID", "final_outcome": "ALLOW"},
            )
        )
        session.commit()

        # Simulate a fresh process/service instance reading only persistent config.
        svc_after_restart = LedgerService.from_env(env)
        res = _run(svc_after_restart.verify(session, transaction_id="txn_restart"))
        assert res.status == "VERIFIED"
        assert res.checked_events == 2
        assert res.failures == []

        # Also verify using public-key-only environment configuration (no private key).
        verifier_keys = load_ledger_public_keys_from_env(
            {"MANDIT_LEDGER_PUBLIC_KEY": pub_b64, "MANDIT_LEDGER_KEY_ID": "mandit-ledger-2026-11"}
        )
        pub_only_res = _run(verify(session, trusted_keys=verifier_keys))
        assert pub_only_res.status == "VERIFIED"
        assert pub_only_res.checked_events == 2


def test_verify_resolves_rotated_signer_key_ids_and_rejects_unknown_key_id() -> None:
    signer_v1 = _signer("mandit-ledger-2026-11")
    signer_v2 = _signer("mandit-ledger-2026-12")
    rotated_env_keys = load_ledger_public_keys_from_env(
        {
            "MANDIT_LEDGER_PUBLIC_KEYS": json.dumps(
                {
                    signer_v1.key_id: b64url_encode(signer_v1.public_key.public_bytes_raw()),
                    signer_v2.key_id: b64url_encode(signer_v2.public_key.public_bytes_raw()),
                }
            )
        }
    )

    with _sqlite_session() as session:
        e1 = _run(
            append_event(
                session,
                event_id="evt_rot_1",
                transaction_id="txn_rot",
                event_type="TRANSACTION_OPENED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_rot"},
                payload={"step": 1},
                signer=signer_v1,
            )
        )
        e2 = _run(
            append_event(
                session,
                event_id="evt_rot_2",
                transaction_id="txn_rot",
                event_type="TRANSACTION_CLOSED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_rot"},
                payload={"step": 2},
                signer=signer_v2,
            )
        )
        session.commit()

        assert e1.signer_key_id == "mandit-ledger-2026-11"
        assert e2.signer_key_id == "mandit-ledger-2026-12"

        ok_res = _run(verify(session, trusted_keys=rotated_env_keys))
        assert ok_res.status == "VERIFIED"
        assert ok_res.checked_events == 2

        # Missing rotated key in resolver fails closed with LEDGER_SIGNATURE_INVALID.
        partial_res = _run(verify(session, trusted_keys={signer_v1.key_id: signer_v1.public_key}))
        assert partial_res.status == "TAMPERED"
        assert [(f.seq, f.code) for f in partial_res.failures] == [(2, "LEDGER_SIGNATURE_INVALID")]

        # Unknown signer_key_id in stored event fails closed with LEDGER_SIGNATURE_INVALID.
        session.execute(
            text("UPDATE ledger_events SET signer_key_id = 'mandit-ledger-unknown' WHERE seq = 1")
        )
        session.commit()
        unknown_res = _run(verify(session, trusted_keys=rotated_env_keys))
        assert unknown_res.status == "TAMPERED"
        assert [(f.seq, f.code) for f in unknown_res.failures] == [(1, "LEDGER_SIGNATURE_INVALID")]


def test_tamper_payload_mismatch_detected() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        events = _run(_append_sample_chain(session, signer))
        target_hash = events[0].payload_hash

        session.execute(
            text(
                'UPDATE ledger_payloads SET payload = \'{"opened_at": "tampered"}\' '
                "WHERE payload_hash = :h"
            ),
            {"h": target_hash},
        )
        session.commit()

        res = _run(verify(session, signer=signer))
        assert res.status == "TAMPERED"
        assert any(f.seq == 1 and f.code == "LEDGER_PAYLOAD_MISMATCH" for f in res.failures)


def test_tamper_event_hash_mismatch_detected() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        _run(_append_sample_chain(session, signer))

        # Mutate a hashed envelope field (event_type) without recomputing event_hash,
        # and also test mutating event_hash directly on another row.
        session.execute(text("UPDATE ledger_events SET event_type = 'TAMPERED_TYPE' WHERE seq = 2"))
        session.execute(
            text("UPDATE ledger_events SET event_hash = 'sha256:" + "f" * 64 + "' WHERE seq = 1")
        )
        session.commit()

        res = _run(verify(session, signer=signer))
        assert res.status == "TAMPERED"
        assert any(f.seq == 1 and f.code == "LEDGER_HASH_MISMATCH" for f in res.failures)
        assert any(f.seq == 2 and f.code == "LEDGER_HASH_MISMATCH" for f in res.failures)


def test_tamper_chain_broken_detected() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        _run(_append_sample_chain(session, signer))
        row2 = session.get(LedgerEventModel, 2)
        assert row2 is not None
        broken_prev = "sha256:" + "a" * 64
        new_hash = compute_event_hash(
            seq=row2.seq,
            prev_hash=broken_prev,
            event_id=row2.event_id,
            transaction_id=row2.transaction_id,
            event_type=row2.event_type,
            schema_version=row2.schema_version,
            producer=row2.producer,
            actor=row2.actor,
            refs=row2.refs,
            payload_hash=row2.payload_hash,
            occurred_at=row2.occurred_at,
        )
        new_sig = sign_event_hash(signer, new_hash)
        session.execute(
            text(
                "UPDATE ledger_events SET prev_hash = :p, event_hash = :h, signature = :s "
                "WHERE seq = 2"
            ),
            {"p": broken_prev, "h": new_hash, "s": new_sig},
        )
        session.commit()

        res = _run(verify(session, signer=signer))
        assert res.status == "TAMPERED"
        assert any(f.seq == 2 and f.code == "LEDGER_CHAIN_BROKEN" for f in res.failures)


def test_tamper_signature_invalid_detected() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        _run(_append_sample_chain(session, signer))

        session.execute(
            text("UPDATE ledger_events SET signature = 'invalid-sig-b64' WHERE seq = 3")
        )
        session.commit()

        res = _run(verify(session, signer=signer))
        assert res.status == "TAMPERED"
        assert any(f.seq == 3 and f.code == "LEDGER_SIGNATURE_INVALID" for f in res.failures)


def test_tamper_seq_gap_detected() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        _run(_append_sample_chain(session, signer))

        session.execute(text("DELETE FROM ledger_events WHERE seq = 2"))
        session.commit()

        res = _run(verify(session, signer=signer))
        assert res.status == "TAMPERED"
        assert any(f.seq == 2 and f.code == "LEDGER_SEQ_GAP" for f in res.failures)

        # Transaction-scoped verification catches the missing global seq=2 in between.
        txn_res = _run(
            verify(session, transaction_id="txn_01TEST000000000000000001", signer=signer)
        )
        assert txn_res.status == "TAMPERED"
        assert any(f.seq == 2 and f.code == "LEDGER_SEQ_GAP" for f in txn_res.failures)


@pytest.mark.parametrize("tamper_mode", ["payload", "hash", "signature"])
def test_transaction_verify_detects_intervening_other_transaction_tampering(
    tamper_mode: str,
) -> None:
    """Verify(transaction_id=tx_a) catches tampering on intervening tx_b events."""
    signer = _signer()
    with _sqlite_session() as session:
        # seq 1: tx_b (before tx_a's first event), seq 2: tx_a, seq 3: tx_b (intervening),
        # seq 4: tx_a (last event of tx_a).
        _run(
            append_event(
                session,
                event_id="evt_interleave_1",
                transaction_id="tx_b",
                event_type="TRANSACTION_OPENED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_b"},
                payload={"tx": "b", "step": 1},
                signer=signer,
            )
        )
        _run(
            append_event(
                session,
                event_id="evt_interleave_2",
                transaction_id="tx_a",
                event_type="TRANSACTION_OPENED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_a"},
                payload={"tx": "a", "step": 1},
                signer=signer,
            )
        )
        e3 = _run(
            append_event(
                session,
                event_id="evt_interleave_3",
                transaction_id="tx_b",
                event_type="DECISION_MADE",
                producer="policy",
                actor={"type": "SERVICE", "id": "policy"},
                refs={"mandate_id": "man_b"},
                payload={"tx": "b", "step": 2},
                signer=signer,
            )
        )
        _run(
            append_event(
                session,
                event_id="evt_interleave_4",
                transaction_id="tx_a",
                event_type="TRANSACTION_CLOSED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_a"},
                payload={"tx": "a", "step": 2},
                signer=signer,
            )
        )
        session.commit()

        assert _run(verify(session, transaction_id="tx_a", signer=signer)).status == "VERIFIED"

        if tamper_mode == "payload":
            session.execute(
                text(
                    'UPDATE ledger_payloads SET payload = \'{"tx":"evil"}\' WHERE payload_hash = :h'
                ),
                {"h": e3.payload_hash},
            )
            expected_code = "LEDGER_PAYLOAD_MISMATCH"
        elif tamper_mode == "hash":
            session.execute(
                text("UPDATE ledger_events SET event_type = 'TAMPERED_EVENT' WHERE seq = 3")
            )
            expected_code = "LEDGER_HASH_MISMATCH"
        else:
            session.execute(
                text("UPDATE ledger_events SET signature = 'tampered-sig' WHERE seq = 3")
            )
            expected_code = "LEDGER_SIGNATURE_INVALID"
        session.commit()

        res = _run(verify(session, transaction_id="tx_a", signer=signer))
        assert res.status == "TAMPERED"
        assert res.checked_events == 4
        assert any(f.seq == 3 and f.code == expected_code for f in res.failures)


# --- PostgreSQL integration checks (run only when TEST_DATABASE_URL points to a test DB) ---

_TEST_DB_URL = os.environ.get("TEST_DATABASE_URL", "")
_HAS_TEST_PG = "test" in _TEST_DB_URL.rsplit("/", 1)[-1]


def _load_migration_0005() -> Any:
    spec = importlib.util.spec_from_file_location("migration_0005", MIGRATION_0005)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@asynccontextmanager
async def _pg_schema(
    *, pool_size: int | None = None, max_overflow: int = 0
) -> AsyncIterator[AsyncEngine]:
    schema = f"evidence_test_{secrets.token_hex(6)}"
    admin = create_async_engine(_TEST_DB_URL, poolclass=NullPool)
    async with admin.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))

    engine_kwargs: dict[str, Any] = {"connect_args": {"options": f"-csearch_path={schema}"}}
    if pool_size is None:
        engine_kwargs["poolclass"] = NullPool
    else:
        engine_kwargs["pool_size"] = pool_size
        engine_kwargs["max_overflow"] = max_overflow

    engine = create_async_engine(_TEST_DB_URL, **engine_kwargs)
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
def test_postgres_schema_append_verify_and_immutability_trigger() -> None:
    signer = _signer()

    async def scenario() -> None:
        async with _pg_schema() as engine:
            # 1. Verify ORM models match migration 0005 column sets.
            async with engine.connect() as conn:
                for model in (
                    TransactionModel,
                    LedgerEventModel,
                    LedgerPayloadModel,
                    SnapshotModel,
                    ReplayModel,
                    EventOutboxModel,
                ):
                    cols = await conn.run_sync(
                        lambda sync, m=model: {
                            c["name"] for c in inspect(sync).get_columns(m.__tablename__)
                        }
                    )
                    assert {c.name for c in model.__table__.columns} == cols, model.__tablename__

            # 2. Verify advisory lock + append_event + verify against PostgreSQL.
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            async with sessions() as session:
                e1 = await append_event(
                    session,
                    event_id="evt_01PG00000000000000000001",
                    transaction_id="txn_01PG00000000000000000001",
                    event_type="TRANSACTION_OPENED",
                    producer="evidence",
                    actor={"type": "SERVICE", "id": "evidence"},
                    refs={"mandate_id": "man_pg", "agent_id": "agt_pg", "user_id": "usr_pg"},
                    payload={"opened_at": "2026-11-23T10:00:00Z"},
                    signer=signer,
                )
                e2 = await append_event(
                    session,
                    event_id="evt_01PG00000000000000000002",
                    transaction_id="txn_01PG00000000000000000001",
                    event_type="TRANSACTION_CLOSED",
                    producer="evidence",
                    actor={"type": "SERVICE", "id": "evidence"},
                    refs={"mandate_id": "man_pg"},
                    payload={"opened_at": "2026-11-23T10:00:00Z"},
                    signer=signer,
                )
                await session.commit()

                assert (e1.seq, e2.seq) == (1, 2)
                assert e2.prev_hash == e1.event_hash

                res = await verify(
                    session,
                    trusted_keys={signer.key_id: signer.public_key},
                )
                assert res.status == "VERIFIED"
                assert res.checked_events == 2

            # 3. Verify ledger_no_mutation trigger blocks UPDATE and DELETE.
            async with sessions() as session:
                with pytest.raises(DBAPIError, match="append-only"):
                    await session.execute(
                        text("UPDATE ledger_events SET event_type = 'BAD' WHERE seq = 1")
                    )
                await session.rollback()

                with pytest.raises(DBAPIError, match="append-only"):
                    await session.execute(text("DELETE FROM ledger_events WHERE seq = 1"))
                await session.rollback()

    _run(scenario())


@pytest.mark.skipif(not _HAS_TEST_PG, reason="TEST_DATABASE_URL (a *test* database) not set")
def test_postgres_concurrent_appends_with_independent_sessions() -> None:
    signer = _signer()
    total_events = 60

    async def scenario() -> None:
        # Bound pool connections well below PostgreSQL's default max_connections (100).
        async with _pg_schema(pool_size=10, max_overflow=10) as engine:
            sessions = async_sessionmaker(engine, expire_on_commit=False)

            async def worker(idx: int) -> int:
                async with sessions() as session:
                    env = await append_event(
                        session,
                        event_id=f"evt_conc_{idx:04d}",
                        transaction_id=f"txn_conc_{idx % 4}",
                        event_type="DECISION_MADE",
                        producer="policy",
                        actor={"type": "SERVICE", "id": "policy"},
                        refs={"mandate_id": "man_conc", "worker": str(idx)},
                        # Reuse 5 payloads across 60 workers to stress ON CONFLICT DO NOTHING too.
                        payload={"bucket": idx % 5, "outcome": "ALLOW"},
                        signer=signer,
                    )
                    await session.commit()
                    return env.seq

            seqs = await asyncio.gather(*(worker(i) for i in range(total_events)))

            assert len(seqs) == total_events
            assert sorted(seqs) == list(range(1, total_events + 1))

            async with sessions() as verify_session:
                rows = list(
                    (
                        await verify_session.execute(
                            select(LedgerEventModel).order_by(LedgerEventModel.seq.asc())
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(rows) == total_events
                assert rows[0].prev_hash == GENESIS
                for i in range(1, total_events):
                    assert rows[i].prev_hash == rows[i - 1].event_hash

                res = await verify(
                    verify_session,
                    trusted_keys={signer.key_id: signer.public_key},
                )
                assert res.status == "VERIFIED"
                assert res.checked_events == total_events
                assert res.first_seq == 1
                assert res.last_seq == total_events
                assert res.failures == []

    _run(scenario())
