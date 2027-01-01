"""Unit and PG integration tests for PR #3: outbox drainer, transactions, chain, and snapshots."""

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

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from mandit.common import events, hashing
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
from mandit.evidence.outbox import OutboxDrainer, drain_batch, drain_once
from mandit.evidence.service import (
    GENESIS,
    MANDIT_LEDGER_KEY_ID,
    LedgerIntegrityError,
    LedgerService,
    SnapshotIntegrityError,
    SnapshotNotFoundError,
    TransactionConflictError,
    TransactionNotFoundError,
    chain,
    close_transaction,
    load_snapshot,
    open_transaction,
    snapshot,
    verify,
)
from mandit.identity.schemas import AgentContext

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


def _agent(agent_id: str = "agt_01TESTAGENT000000000000001") -> AgentContext:
    return AgentContext(
        agent_id=agent_id,
        operator_id="op_01TESTOPERATOR00000000001",
        key_id="akey_01TESTKEY00000000000001",
        key_thumbprint="sha256:" + "1" * 64,
        scopes=("checkout:create", "payment:execute"),
        credential_id="kya_01TESTCRED0000000000001",
        verified_at=datetime(2026, 11, 23, 10, 0, tzinfo=UTC),
    )


# --- Outbox Drainer Unit Tests ---


def test_drain_empty_outbox_returns_zero() -> None:
    with _sqlite_session() as session:
        # Does not even require signing key when outbox has no rows.
        count = _run(drain_once(session))
        assert count == 0

        drainer = OutboxDrainer()
        res = _run(drainer.drain_batch(session))
        assert res.drained == 0
        assert res.skipped_duplicates == 0
        assert res.failed == 0
        assert res.failures == []


def test_drain_batch_preserves_order_hashes_and_idempotency() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        eid1 = _run(
            events.emit(
                session,
                transaction_id="txn_01OUTBOX0000000000000001",
                event_type="TRANSACTION_OPENED",
                producer="evidence",
                actor={"type": "AGENT", "id": "agt_1"},
                refs={"mandate_id": "man_1", "agent_id": "agt_1", "user_id": "usr_1"},
                payload={"opened_at": "2026-11-23T10:00:00Z"},
            )
        )
        eid2 = _run(
            events.emit(
                session,
                transaction_id="txn_01OUTBOX0000000000000001",
                event_type="DECISION_MADE",
                producer="policy",
                actor={"type": "SERVICE", "id": "policy"},
                refs={"decision_id": "dec_1", "proposal_id": "prop_1", "mandate_id": "man_1"},
                payload={
                    "attempt": 1,
                    "outcome": "ALLOW",
                    "stage": "TRUST_SCORE",
                    "rules_fired": [],
                    "trust_score": 0.95,
                    "policy_version": "policy-1.0.0",
                    "trust_model_version": "trust-1.0.0",
                    "inputs_hash": "sha256:" + "a" * 64,
                    "inputs_snapshot_id": "snap_1",
                },
            )
        )
        eid3 = _run(
            events.emit(
                session,
                transaction_id="txn_01OUTBOX0000000000000001",
                event_type="TRANSACTION_CLOSED",
                producer="evidence",
                actor={"type": "SERVICE", "id": "evidence"},
                refs={"mandate_id": "man_1"},
                payload={"status": "PAID", "final_outcome": "ALLOW"},
            )
        )
        session.commit()

        drained = _run(drain_once(session, batch_size=10, signer=signer))
        session.commit()
        assert drained == 3

        outbox_rows = list(
            session.execute(select(EventOutboxModel).order_by(EventOutboxModel.outbox_id.asc()))
            .scalars()
            .all()
        )
        assert all(row.appended_at is not None for row in outbox_rows)

        ledger_rows = list(
            session.execute(select(LedgerEventModel).order_by(LedgerEventModel.seq.asc()))
            .scalars()
            .all()
        )
        assert [r.event_id for r in ledger_rows] == [eid1, eid2, eid3]
        assert [r.seq for r in ledger_rows] == [1, 2, 3]

        ver = _run(verify(session, signer=signer))
        assert ver.status == "VERIFIED"
        assert ver.checked_events == 3

        # Re-running drain_once() is a no-op.
        assert _run(drain_once(session, signer=signer)) == 0

        # Duplicate event_id in outbox is marked appended without duplicating ledger_events.
        session.add(
            EventOutboxModel(
                event_draft={
                    "event_id": eid2,
                    "transaction_id": "txn_01OUTBOX0000000000000001",
                    "event_type": "DECISION_MADE",
                    "producer": "policy",
                    "actor": {"type": "SERVICE", "id": "policy"},
                    "refs": {"decision_id": "dec_1"},
                    "payload": {"outcome": "ALLOW"},
                    "created_at": "2026-11-23T10:00:05Z",
                }
            )
        )
        session.commit()

        dup_res = _run(drain_batch(session, signer=signer))
        session.commit()
        assert dup_res.drained == 0
        assert dup_res.skipped_duplicates == 1
        assert dup_res.failed == 0
        total_ledger = session.execute(
            select(func.count()).select_from(LedgerEventModel)
        ).scalar_one()
        assert total_ledger == 3


def test_drain_batch_pagination_and_intra_batch_duplicate() -> None:
    signer = _signer()
    with _sqlite_session() as session:
        for i in range(5):
            _run(
                events.emit(
                    session,
                    transaction_id="txn_01PAGE000000000000000001",
                    event_type="CLAIM_VERIFIED",
                    producer="grounding",
                    actor={"type": "SERVICE", "id": "grounding"},
                    refs={"claim_id": f"clm_{i}", "proposal_id": "prop_page"},
                    payload={
                        "claim_type": "PRODUCT_TITLE",
                        "criticality": "CRITICAL",
                        "status": "VERIFIED",
                        "method": "REGEX",
                        "source_type": "MERCHANT_API",
                        "source_hash": "sha256:" + f"{i:064x}",
                        "confidence": 0.95,
                    },
                )
            )
        session.commit()

        assert _run(drain_once(session, batch_size=2, signer=signer)) == 2
        assert _run(drain_once(session, batch_size=2, signer=signer)) == 2
        assert _run(drain_once(session, batch_size=2, signer=signer)) == 1
        assert _run(drain_once(session, batch_size=2, signer=signer)) == 0
        session.commit()

        # Verify intra-batch duplicate event_id is deduplicated cleanly too.
        for _ in range(2):
            session.add(
                EventOutboxModel(
                    event_draft={
                        "event_id": "evt_intra_dup_001",
                        "transaction_id": "txn_01PAGE000000000000000001",
                        "event_type": "CLAIM_VERIFIED",
                        "producer": "grounding",
                        "actor": {"type": "SERVICE", "id": "grounding"},
                        "refs": {"claim_id": "clm_dup"},
                        "payload": {"dup": True},
                    }
                )
            )
        session.commit()

        res = _run(drain_batch(session, batch_size=10, signer=signer))
        session.commit()
        assert res.drained == 1
        assert res.skipped_duplicates == 1
        assert _run(verify(session, signer=signer)).status == "VERIFIED"


def test_drain_isolates_and_quarantines_poison_rows() -> None:
    signer = _signer()
    poison_seen: list[tuple[int, str]] = []

    with _sqlite_session() as session:
        t0 = datetime(2026, 11, 23, 10, 0, tzinfo=UTC)
        # Poison 1: missing event_type and non-dict payload
        p1 = EventOutboxModel(
            event_draft={"event_id": "evt_poison_1", "payload": "bad"},
            created_at=t0,
        )
        # Healthy event behind poison 1
        h1 = EventOutboxModel(
            event_draft={
                "event_id": "evt_healthy_1",
                "transaction_id": "txn_01POISON0000000000000001",
                "event_type": "DECISION_MADE",
                "schema_version": 1,
                "producer": "policy",
                "actor": {"type": "SERVICE", "id": "policy"},
                "refs": {"decision_id": "dec_1"},
                "payload": {"outcome": "ALLOW"},
                "created_at": (t0 + timedelta(seconds=1)).isoformat(),
            },
            created_at=t0 + timedelta(seconds=1),
        )
        # Poison 2: bad timestamp and bad actor
        p2 = EventOutboxModel(
            event_draft={
                "event_id": "evt_poison_2",
                "event_type": "DECISION_MADE",
                "producer": "policy",
                "actor": {"type": "", "id": "policy"},
                "refs": {},
                "payload": {},
            },
            created_at=t0 + timedelta(seconds=2),
        )
        # Healthy event behind poison 2
        h2 = EventOutboxModel(
            event_draft={
                "event_id": "evt_healthy_2",
                "transaction_id": "txn_01POISON0000000000000001",
                "event_type": "TRANSACTION_CLOSED",
                "producer": "evidence",
                "actor": {"type": "SERVICE", "id": "evidence"},
                "refs": {"mandate_id": "man_1"},
                "payload": {"status": "PAID", "final_outcome": "ALLOW"},
            },
            created_at=t0 + timedelta(seconds=3),
        )
        session.add_all([p1, h1, p2, h2])
        session.commit()

        # Callback verifies standalone drain_batch reports failures without marking poison appended.
        res1 = _run(
            drain_batch(
                session,
                batch_size=2,
                signer=signer,
                on_poison=lambda row, exc: poison_seen.append((int(row.outbox_id), str(exc))),
            )
        )
        session.commit()
        assert res1.drained == 1
        assert res1.failed == 1
        assert len(poison_seen) == 1
        assert poison_seen[0][0] == p1.outbox_id
        session.refresh(p1)
        assert p1.appended_at is None

        # OutboxDrainer quarantines p1 and p2 so batch_size=1 drains h2 without stalling.
        session.add(
            EventOutboxModel(
                event_draft={
                    "event_id": "evt_healthy_3",
                    "transaction_id": "txn_01POISON0000000000000001",
                    "event_type": "EXPLANATION_GENERATED",
                    "producer": "evidence",
                    "actor": {"type": "SERVICE", "id": "evidence"},
                    "refs": {"transaction_id": "txn_01POISON0000000000000001"},
                    "payload": {"template_version": "v1"},
                },
                created_at=t0 + timedelta(seconds=4),
            )
        )
        session.commit()

        drainer = OutboxDrainer(signer=signer, batch_size=1)
        # First poll hits p1 -> 0 drained, p1 quarantined
        assert _run(drainer.drain_once(session)) == 0
        # Next poll skips p1 and hits p2 -> 0 drained, p2 quarantined
        assert _run(drainer.drain_once(session)) == 0
        # Next two polls drain h2 and evt_healthy_3 without head-of-line blocking!
        assert _run(drainer.drain_once(session)) == 1
        assert _run(drainer.drain_once(session)) == 1
        assert _run(drainer.drain_once(session)) == 0
        session.commit()

        assert drainer.poison_outbox_ids == frozenset({p1.outbox_id, p2.outbox_id})
        assert len(drainer.failures) == 2

        ver = _run(verify(session, signer=signer))
        assert ver.status == "VERIFIED"
        assert ver.checked_events == 3


def test_outbox_drainer_async_run_loop_shutdown() -> None:
    signer = _signer()

    async def scenario() -> None:
        engine = create_engine("sqlite:///:memory:")
        try:
            Base.metadata.create_all(
                engine,
                tables=[
                    EventOutboxModel.__table__,
                    LedgerEventModel.__table__,
                    LedgerPayloadModel.__table__,
                ],
            )
            sync_sessions = sessionmaker(bind=engine, expire_on_commit=False)

            @asynccontextmanager
            async def session_factory() -> AsyncIterator[Session]:
                sess = sync_sessions()
                try:
                    yield sess
                finally:
                    sess.close()

            async with session_factory() as seed_session:
                await events.emit(
                    seed_session,
                    transaction_id="txn_01LOOP000000000000000001",
                    event_type="TRANSACTION_OPENED",
                    producer="evidence",
                    actor={"type": "AGENT", "id": "agt_loop"},
                    refs={
                        "mandate_id": "man_loop",
                        "agent_id": "agt_loop",
                        "user_id": "usr_loop",
                    },
                    payload={"opened_at": "2026-11-23T10:00:00Z"},
                )
                seed_session.commit()

            stop_event = asyncio.Event()
            drainer = OutboxDrainer(
                session_factory,
                signer=signer,
                batch_size=5,
                poll_interval_seconds=0.01,
            )

            async def trigger_stop() -> None:
                await asyncio.sleep(0.05)
                drainer.request_stop()

            task = asyncio.create_task(trigger_stop())
            summary = await drainer.run(stop_event=stop_event)
            await task

            assert summary.drained == 1
            assert summary.failed == 0

            async with session_factory() as check_session:
                ver = await verify(check_session, signer=signer)
                assert ver.status == "VERIFIED"
                assert ver.checked_events == 1
        finally:
            engine.dispose()

    _run(scenario())


# --- Transaction Lifecycle & chain() Tests ---


def test_transaction_lifecycle_chain_and_idempotency() -> None:
    signer = _signer()
    svc = LedgerService(signer=signer)
    agent = _agent()

    with _sqlite_session() as session:
        t0 = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
        txn = _run(
            svc.open_transaction(
                session,
                mandate_id="man_01TXN0000000000000000001",
                agent=agent,
                user_id="usr_01TXN0000000000000000001",
                opened_at=t0,
            )
        )
        assert txn.transaction_id.startswith("txn_")
        assert txn.status == "OPEN"
        assert txn.user_id == "usr_01TXN0000000000000000001"
        assert txn.opened_at == t0
        assert txn.closed_at is None

        # Idempotent re-open with explicit transaction_id does not duplicate outbox events.
        txn_same = _run(
            open_transaction(
                session,
                mandate_id="man_01TXN0000000000000000001",
                agent=agent,
                user_id="usr_01TXN0000000000000000001",
                transaction_id=txn.transaction_id,
            )
        )
        assert txn_same == txn
        outbox_count = session.execute(
            select(func.count()).select_from(EventOutboxModel)
        ).scalar_one()
        assert outbox_count == 1

        # Conflicting metadata on existing transaction_id fails closed.
        with pytest.raises(TransactionConflictError):
            _run(
                open_transaction(
                    session,
                    mandate_id="man_OTHER",
                    agent=agent,
                    user_id="usr_01TXN0000000000000000001",
                    transaction_id=txn.transaction_id,
                )
            )

        # Emit an intervening business event before closing.
        _run(
            events.emit(
                session,
                transaction_id=txn.transaction_id,
                event_type="DECISION_MADE",
                producer="policy",
                actor={"type": "SERVICE", "id": "policy"},
                refs={
                    "decision_id": "dec_01TXN",
                    "proposal_id": "prop_01TXN",
                    "mandate_id": "man_01TXN0000000000000000001",
                },
                payload={
                    "attempt": 1,
                    "outcome": "ALLOW",
                    "stage": "TRUST_SCORE",
                    "rules_fired": [],
                    "trust_score": 0.95,
                    "policy_version": "policy-1.0.0",
                    "trust_model_version": "trust-1.0.0",
                    "inputs_hash": "sha256:" + "b" * 64,
                    "inputs_snapshot_id": "snap_01TXN",
                },
            )
        )

        t1 = t0 + timedelta(seconds=10)
        closed = _run(
            svc.close_transaction(
                session,
                txn.transaction_id,
                "PAID",
                final_outcome="ALLOW",
                closed_at=t1,
            )
        )
        assert closed.status == "PAID"
        assert closed.final_outcome == "ALLOW"
        assert closed.closed_at == t1

        # Matching terminal close is idempotent (no duplicate TRANSACTION_CLOSED).
        closed_again = _run(
            close_transaction(session, txn.transaction_id, "PAID", final_outcome="ALLOW")
        )
        assert closed_again.status == "PAID"

        # Different terminal status fails closed.
        with pytest.raises(TransactionConflictError):
            _run(close_transaction(session, txn.transaction_id, "FAILED", final_outcome="ERROR"))

        # Unknown transaction or invalid status fails closed.
        with pytest.raises(TransactionNotFoundError) as exc_info:
            _run(close_transaction(session, "txn_MISSING", "PAID"))
        assert exc_info.value.code == "TRANSACTION_NOT_FOUND"
        with pytest.raises(ValueError):
            _run(close_transaction(session, txn.transaction_id, "OPEN"))

        session.commit()
        assert _run(drain_once(session, signer=signer)) == 3
        session.commit()

        # Verify chain() returns strictly seq ASC hydrated envelopes.
        full_chain = _run(svc.chain(session, txn.transaction_id))
        assert [e.seq for e in full_chain] == [1, 2, 3]
        assert [e.event_type for e in full_chain] == [
            "TRANSACTION_OPENED",
            "DECISION_MADE",
            "TRANSACTION_CLOSED",
        ]
        assert full_chain[0].actor == {"type": "AGENT", "id": agent.agent_id}
        assert full_chain[0].refs == {
            "mandate_id": "man_01TXN0000000000000000001",
            "agent_id": agent.agent_id,
            "user_id": "usr_01TXN0000000000000000001",
        }
        assert full_chain[2].payload == {
            "status": "PAID",
            "final_outcome": "ALLOW",
            "event_hashes": [full_chain[0].event_hash, full_chain[1].event_hash],
        }

        # Filtering and pagination in chain()
        only_decision = _run(chain(session, txn.transaction_id, event_type="DECISION_MADE"))
        assert [e.seq for e in only_decision] == [2]

        paged = _run(chain(session, txn.transaction_id, seq_range=(2, 3), offset=1, limit=1))
        assert [e.seq for e in paged] == [3]

        assert _run(chain(session, "txn_NONEXISTENT")) == []
        assert _run(svc.verify(session, transaction_id=txn.transaction_id)).status == "VERIFIED"

        # Missing payload causes chain() to fail closed.
        session.execute(
            text("DELETE FROM ledger_payloads WHERE payload_hash = :h"),
            {"h": full_chain[1].payload_hash},
        )
        session.commit()
        with pytest.raises(LedgerIntegrityError):
            _run(chain(session, txn.transaction_id))


# --- Immutable Snapshots Tests ---


def test_snapshots_round_trip_idempotency_and_tamper_detection() -> None:
    signer = _signer()
    svc = LedgerService(signer=signer)
    obj = {"amount_minor": 149999, "currency": "INR", "nested": {"b": 2, "a": 1}}

    with _sqlite_session() as session:
        snap = _run(
            svc.snapshot(
                session,
                transaction_id="txn_01SNAP000000000000000001",
                kind="decision_inputs",
                obj=obj,
            )
        )
        assert snap.snapshot_id.startswith("snap_")
        assert snap.digest == hashing.digest(obj)

        # Mutating caller dict does not alter stored snapshot body.
        obj["amount_minor"] = 1
        loaded = _run(svc.load_snapshot(session, snap.snapshot_id))
        assert loaded.body["amount_minor"] == 149999
        assert loaded.digest == snap.digest

        # Idempotent duplicate (same transaction_id, kind, digest) returns existing snapshot.
        snap_dup = _run(
            snapshot(
                session,
                transaction_id="txn_01SNAP000000000000000001",
                kind="decision_inputs",
                obj={"nested": {"a": 1, "b": 2}, "currency": "INR", "amount_minor": 149999},
            )
        )
        assert snap_dup.snapshot_id == snap.snapshot_id

        # Distinct body creates a new snapshot row even for same transaction_id + kind.
        snap_other = _run(
            snapshot(
                session,
                transaction_id="txn_01SNAP000000000000000001",
                kind="decision_inputs",
                obj={"amount_minor": 5000, "currency": "INR"},
            )
        )
        assert snap_other.snapshot_id != snap.snapshot_id

        # Reusing an explicit snapshot_id with different content fails closed.
        with pytest.raises(TransactionConflictError):
            _run(
                snapshot(
                    session,
                    transaction_id="txn_01SNAP000000000000000001",
                    kind="decision_inputs",
                    obj={"tampered": True},
                    snapshot_id=snap.snapshot_id,
                )
            )

        # Missing snapshot fails closed with SNAPSHOT_NOT_FOUND.
        with pytest.raises(SnapshotNotFoundError) as not_found:
            _run(load_snapshot(session, "snap_DOES_NOT_EXIST"))
        assert not_found.value.code == "SNAPSHOT_NOT_FOUND"

        session.commit()

        # Direct DB mutation triggers SNAPSHOT_DIGEST_MISMATCH fail-closed on load_snapshot().
        session.execute(
            text("UPDATE snapshots SET body = '{\"amount_minor\": 999}' WHERE snapshot_id = :sid"),
            {"sid": snap.snapshot_id},
        )
        session.commit()

        with pytest.raises(SnapshotIntegrityError) as mismatch:
            _run(load_snapshot(session, snap.snapshot_id))
        assert mismatch.value.code == "SNAPSHOT_DIGEST_MISMATCH"

        # Tampered duplicate snapshot returns SNAPSHOT_DIGEST_MISMATCH on idempotent snapshot() too.
        with pytest.raises(SnapshotIntegrityError):
            _run(
                snapshot(
                    session,
                    transaction_id="txn_01SNAP000000000000000001",
                    kind="decision_inputs",
                    obj={"nested": {"a": 1, "b": 2}, "currency": "INR", "amount_minor": 149999},
                )
            )


def test_outbox_and_service_validation_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    signer = _signer()
    agent = _agent()

    with _sqlite_session() as session:
        # Drainer & drain_batch parameter validation
        with pytest.raises(ValueError):
            _run(drain_batch(session, batch_size=0))
        with pytest.raises(ValueError):
            OutboxDrainer(batch_size=0)
        with pytest.raises(ValueError):
            OutboxDrainer(poll_interval_seconds=-1.0)
        with pytest.raises(ValueError):
            _run(OutboxDrainer().run())

        # Draft parsing edge cases (invalid event_id, producer, transaction_id, schema, refs, ts)
        bad_drafts: list[Any] = [
            "not-a-dict",
            {
                "event_id": "",
                "event_type": "X",
                "producer": "p",
                "actor": {"type": "S", "id": "1"},
                "refs": {},
                "payload": {},
            },
            {
                "event_id": "evt_1",
                "event_type": "X",
                "producer": "",
                "actor": {"type": "S", "id": "1"},
                "refs": {},
                "payload": {},
            },
            {
                "event_id": "evt_2",
                "event_type": "X",
                "producer": "p",
                "transaction_id": "",
                "actor": {"type": "S", "id": "1"},
                "refs": {},
                "payload": {},
            },
            {
                "event_id": "evt_3",
                "event_type": "X",
                "producer": "p",
                "schema_version": 0,
                "actor": {"type": "S", "id": "1"},
                "refs": {},
                "payload": {},
            },
            {
                "event_id": "evt_4",
                "event_type": "X",
                "producer": "p",
                "actor": "bad",
                "refs": {},
                "payload": {},
            },
            {
                "event_id": "evt_5",
                "event_type": "X",
                "producer": "p",
                "actor": {"type": "S", "id": 1},
                "refs": {},
                "payload": {},
            },
            {
                "event_id": "evt_6",
                "event_type": "X",
                "producer": "p",
                "actor": {"type": "S", "id": "1"},
                "refs": {"k": 9},
                "payload": {},
            },
            {
                "event_id": "evt_7",
                "event_type": "X",
                "producer": "p",
                "actor": {"type": "S", "id": "1"},
                "refs": {},
                "payload": {},
                "created_at": 12345,
            },
        ]
        for draft in bad_drafts:
            session.add(EventOutboxModel(event_draft=draft))
        session.commit()

        async def async_cb(_row: EventOutboxModel, _exc: Exception) -> None:
            return None

        res = _run(drain_batch(session, batch_size=20, signer=signer, on_poison=async_cb))
        assert res.failed == len(bad_drafts)
        session.rollback()

        # Savepoint rollback isolation if append_event raises unexpectedly
        import mandit.evidence.outbox as outbox_mod

        session.add(
            EventOutboxModel(
                event_draft={
                    "event_id": "evt_boom",
                    "transaction_id": "txn_boom",
                    "event_type": "DECISION_MADE",
                    "producer": "policy",
                    "actor": {"type": "SERVICE", "id": "policy"},
                    "refs": {},
                    "payload": {"outcome": "ALLOW"},
                }
            )
        )
        session.commit()

        async def boom(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("injected append failure")

        monkeypatch.setattr(outbox_mod, "append_event", boom)
        boom_res = _run(drain_batch(session, batch_size=5, signer=signer))
        assert boom_res.failed >= 1
        session.rollback()

        # Service parameter validations
        with pytest.raises(ValueError):
            _run(open_transaction(session, "", agent, user_id="usr_1"))
        with pytest.raises(ValueError):
            _run(open_transaction(session, "man_1", agent, user_id=""))
        with pytest.raises(ValueError):
            _run(open_transaction(session, "man_1", agent, user_id="usr_1", transaction_id=""))
        with pytest.raises(ValueError):
            _run(chain(session, "txn_1", offset=-1))
        with pytest.raises(ValueError):
            _run(chain(session, "txn_1", limit=-1))
        with pytest.raises(ValueError):
            _run(chain(session, "txn_1", seq_range=(5, 2)))
        with pytest.raises(ValueError):
            _run(snapshot(session, transaction_id="", kind="k", obj={}))
        with pytest.raises(ValueError):
            _run(snapshot(session, transaction_id="txn_1", kind="", obj={}))
        with pytest.raises(ValueError):
            _run(snapshot(session, transaction_id="txn_1", kind="k", obj="bad"))  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            _run(snapshot(session, transaction_id="txn_1", kind="k", obj={}, snapshot_id=""))
        with pytest.raises(ValueError):
            _run(load_snapshot(session, ""))

        # Explicit snapshot_id idempotency & max_iterations loop check
        s_exp = _run(
            snapshot(
                session,
                transaction_id="txn_exp",
                kind="checkout",
                obj={"x": 1},
                snapshot_id="snap_EXPLICIT_001",
            )
        )
        s_exp_dup = _run(
            snapshot(
                session,
                transaction_id="txn_exp",
                kind="checkout",
                obj={"x": 1},
                snapshot_id="snap_EXPLICIT_001",
            )
        )
        assert s_exp_dup == s_exp
        session.commit()

        async def empty_loop() -> None:
            eng = create_engine("sqlite:///:memory:")
            Base.metadata.create_all(eng, tables=[EventOutboxModel.__table__])
            sm = sessionmaker(bind=eng, expire_on_commit=False)

            @asynccontextmanager
            async def sf() -> AsyncIterator[Session]:
                s = sm()
                try:
                    yield s
                finally:
                    s.close()

            d = OutboxDrainer(sf, signer=signer, poll_interval_seconds=0.001)
            loop_res = await d.run(max_iterations=1)
            assert loop_res.drained == 0
            eng.dispose()

        _run(empty_loop())


# --- PostgreSQL Integration Tests ---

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
    *,
    pool_size: int | None = None,
    max_overflow: int = 0,
) -> AsyncIterator[AsyncEngine]:
    schema = f"evidence_pr3_{secrets.token_hex(6)}"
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
def test_postgres_concurrent_outbox_drainers() -> None:
    signer = _signer()
    total_events = 60
    worker_count = 6

    async def scenario() -> None:
        async with _pg_schema(pool_size=10, max_overflow=10) as engine:
            sessions = async_sessionmaker(engine, expire_on_commit=False)

            async with sessions() as seed_session:
                seeded_ids: list[str] = []
                for idx in range(total_events):
                    eid = await events.emit(
                        seed_session,
                        transaction_id=f"txn_pg_drain_{idx % 4}",
                        event_type="CLAIM_VERIFIED",
                        producer="grounding",
                        actor={"type": "SERVICE", "id": "grounding"},
                        refs={"claim_id": f"clm_{idx:03d}", "proposal_id": "prop_pg"},
                        payload={
                            "claim_type": "PRODUCT_TITLE",
                            "criticality": "CRITICAL",
                            "status": "VERIFIED",
                            "method": "REGEX",
                            "source_type": "MERCHANT_API",
                            "source_hash": "sha256:" + f"{idx:064x}",
                            "confidence": 0.95,
                        },
                    )
                    seeded_ids.append(eid)
                await seed_session.commit()

            async def drain_worker() -> int:
                worker_total = 0
                drainer = OutboxDrainer(signer=signer, batch_size=5)
                while True:
                    async with sessions() as worker_session:
                        count = await drainer.drain_once(worker_session)
                        await worker_session.commit()
                    if count == 0:
                        return worker_total
                    worker_total += count

            counts = await asyncio.gather(*(drain_worker() for _ in range(worker_count)))
            assert sum(counts) == total_events

            async with sessions() as check_session:
                unappended = (
                    await check_session.execute(
                        select(func.count())
                        .select_from(EventOutboxModel)
                        .where(EventOutboxModel.appended_at.is_(None))
                    )
                ).scalar_one()
                assert unappended == 0

                rows = list(
                    (
                        await check_session.execute(
                            select(LedgerEventModel).order_by(LedgerEventModel.seq.asc())
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(rows) == total_events
                assert [int(r.seq) for r in rows] == list(range(1, total_events + 1))
                assert sorted(r.event_id for r in rows) == sorted(seeded_ids)
                assert rows[0].prev_hash == GENESIS
                for i in range(1, total_events):
                    assert rows[i].prev_hash == rows[i - 1].event_hash

                ver = await verify(
                    check_session,
                    trusted_keys={signer.key_id: signer.public_key},
                )
                assert ver.status == "VERIFIED"
                assert ver.checked_events == total_events
                assert ver.failures == []

    _run(scenario())


@pytest.mark.skipif(not _HAS_TEST_PG, reason="TEST_DATABASE_URL (a *test* database) not set")
def test_postgres_transaction_chain_and_snapshots() -> None:
    signer = _signer()
    agent = _agent("agt_01PGAGENT000000000000001")

    async def scenario() -> None:
        async with _pg_schema() as engine:
            sessions = async_sessionmaker(engine, expire_on_commit=False)

            async with sessions() as session:
                txn = await open_transaction(
                    session,
                    "man_01PGMANDATE0000000000001",
                    agent,
                    user_id="usr_01PGUSER0000000000000001",
                )
                snap = await snapshot(
                    session,
                    transaction_id=txn.transaction_id,
                    kind="checkout",
                    obj={"checkout_id": "co_1", "total_minor": 149999, "currency": "INR"},
                )
                await close_transaction(session, txn.transaction_id, "PAID", final_outcome="ALLOW")
                await session.commit()

                assert txn.user_id == "usr_01PGUSER0000000000000001"
                assert await drain_once(session, signer=signer) == 2
                await session.commit()

                loaded = await load_snapshot(session, snap.snapshot_id)
                assert loaded.digest == snap.digest

                events_chain = await chain(session, txn.transaction_id)
                assert [e.event_type for e in events_chain] == [
                    "TRANSACTION_OPENED",
                    "TRANSACTION_CLOSED",
                ]
                assert (
                    await verify(
                        session,
                        transaction_id=txn.transaction_id,
                        trusted_keys={signer.key_id: signer.public_key},
                    )
                ).status == "VERIFIED"

    _run(scenario())
