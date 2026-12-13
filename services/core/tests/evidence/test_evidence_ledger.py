"""Unit, tamper-detection, and PostgreSQL integration tests for the Evidence Ledger (PR #1)."""

import asyncio
import importlib.util
import os
import secrets
import sys
from collections.abc import AsyncIterator, Coroutine, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from mandit.common.crypto import Ed25519Signer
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
    append_event,
    compute_event_hash,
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


def _signer() -> Ed25519Signer:
    return Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)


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

        txn_res = _run(
            verify(session, transaction_id="txn_01TEST000000000000000001", signer=signer)
        )
        assert txn_res.status == "VERIFIED"
        assert txn_res.checked_events == 3
        assert txn_res.first_seq == 1
        assert txn_res.last_seq == 4
        assert txn_res.failures == []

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

        # Also verify transaction-scoped verification catches the missing global seq=2 in between.
        txn_res = _run(
            verify(session, transaction_id="txn_01TEST000000000000000001", signer=signer)
        )
        assert txn_res.status == "TAMPERED"
        assert any(f.seq == 2 and f.code == "LEDGER_SEQ_GAP" for f in txn_res.failures)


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
async def _pg_schema() -> AsyncIterator[AsyncEngine]:
    schema = f"evidence_test_{secrets.token_hex(6)}"
    admin = create_async_engine(_TEST_DB_URL, poolclass=NullPool)
    async with admin.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
    engine = create_async_engine(
        _TEST_DB_URL, poolclass=NullPool, connect_args={"options": f"-csearch_path={schema}"}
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

                res = await verify(session, signer=signer)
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
