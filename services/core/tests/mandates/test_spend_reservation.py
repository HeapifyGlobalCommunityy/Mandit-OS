"""Unit, error-handling, and PostgreSQL concurrency tests for R10 and PR #17 fixes."""

from __future__ import annotations

import asyncio
import os
import runpy
import secrets
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from mandit.mandates import api
from mandit.mandates.interface import (
    Caller,
    MandateError,
    MandateRegistry,
    SpendReservation,
    UsableMandate,
)
from mandit.mandates.models import MandateRow, MandateSpendRow

ROOT = Path(__file__).resolve().parents[4]
NOW = datetime(2026, 11, 23, 10, 20, 0, tzinfo=UTC)
THUMBPRINT = "q8xR3" + "A" * 38


def _constraints(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "allowed_merchants": ["mer_croma_demo"],
        "allowed_domains": ["Croma.Mock.Mandit.Local"],
        "allowed_categories": ["electronics.laptops"],
        "currency": "INR",
        "max_amount_per_txn_minor": 6_000_000,
        "max_amount_total_minor": 10_000_000,
        "max_txn_count": 2,
        "approval_threshold_minor": 5_000_000,
        "payment_methods": ["CARD_TOKEN"],
        "require_refund_policy": True,
        "min_returns_window_days": 7,
        "max_delivery_days": 5,
        "forbidden_line_types": [],
        "selection_rule": "NONE",
    }
    base.update(overrides)
    return base


def _mandate_row(**overrides: Any) -> MandateRow:
    now = datetime.now(UTC)
    base: dict[str, Any] = {
        "mandate_id": "man_01JD3Z0000LAPTOP60K0000000",
        "version": 1,
        "user_id": "usr_test",
        "agent_id": "agt_test",
        "agent_key_thumbprint": THUMBPRINT,
        "task_description": "Laptop",
        "constraints": _constraints(),
        "not_before": now - timedelta(hours=1),
        "expires_at": now + timedelta(days=2),
        "nonce": "0123456789abcdef",
        "supersedes": None,
        "signature": {
            "alg": "ES256",
            "key_id": "ukey_1",
            "signed_digest": "sha256:" + "0" * 64,
            "value": "A" * 86,
        },
        "digest": "sha256:" + "0" * 64,
        "status": "ACTIVE",
        "created_at": now - timedelta(hours=1),
        "revoked_at": None,
    }
    base.update(overrides)
    return MandateRow(**base)


def _spend_row(**overrides: Any) -> MandateSpendRow:
    base: dict[str, Any] = {
        "reservation_id": "res_01JD3Z00000000000000000000",
        "mandate_id": "man_01JD3Z0000LAPTOP60K0000000",
        "proposal_id": "prp_01JD3Z00000000000000000000",
        "amount_minor": 4_000_000,
        "currency": "INR",
        "status": "RESERVED",
        "created_at": NOW,
    }
    base.update(overrides)
    return MandateSpendRow(**base)


def _mock_sessions(session: AsyncMock) -> MagicMock:
    @asynccontextmanager
    async def ctx() -> Any:
        yield session

    sessions = MagicMock()
    sessions.side_effect = ctx
    sessions.begin.side_effect = ctx
    return sessions


def test_api_unexpected_error_is_500_and_db_error_is_503() -> None:
    app = FastAPI()
    app.include_router(api.router)
    registry = AsyncMock(spec=MandateRegistry)
    app.dependency_overrides[api.get_caller] = lambda: Caller("USER", "usr_test")
    app.dependency_overrides[api.get_registry] = lambda: registry
    client = TestClient(app, raise_server_exceptions=False)

    registry.list_owned.side_effect = KeyError("bug")
    resp_500 = client.get("/v1/mandates")
    assert resp_500.status_code == 500
    assert resp_500.json()["error"]["code"] == "INTERNAL_ERROR"

    registry.list_owned.side_effect = OperationalError("SELECT 1", {}, Exception("down"))
    resp_503 = client.get("/v1/mandates")
    assert resp_503.status_code == 503
    assert resp_503.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"


def test_assert_usable_checks_status_window_and_agent_binding() -> None:
    row = _mandate_row()
    session = AsyncMock()
    session.scalar.return_value = row
    registry = MandateRegistry(_mock_sessions(session), AsyncMock())

    usable = asyncio.run(
        registry.assert_usable(
            row.mandate_id,
            SimpleNamespace(agent_id="agt_test", key_thumbprint=THUMBPRINT),
        )
    )
    assert isinstance(usable, UsableMandate)
    assert usable.allowed_domains == ("croma.mock.mandit.local",)
    assert usable.allowed_merchants == ("mer_croma_demo",)

    assert asyncio.run(registry.assert_usable(row.mandate_id)).mandate_id == row.mandate_id

    with pytest.raises(MandateError, match="AGENT_NOT_BOUND_TO_MANDATE"):
        asyncio.run(
            registry.assert_usable(
                row.mandate_id,
                SimpleNamespace(agent_id="agt_other", key_thumbprint=THUMBPRINT),
            )
        )

    with pytest.raises(MandateError, match="AGENT_NOT_BOUND_TO_MANDATE"):
        asyncio.run(
            registry.assert_usable(
                row.mandate_id,
                SimpleNamespace(agent_id="agt_test", key_thumbprint="wrong"),
            )
        )

    session.scalar.return_value = _mandate_row(status="REVOKED")
    with pytest.raises(MandateError, match="MANDATE_REVOKED"):
        asyncio.run(registry.assert_usable(row.mandate_id))

    session.scalar.return_value = _mandate_row(expires_at=datetime.now(UTC) - timedelta(seconds=1))
    with pytest.raises(MandateError, match="MANDATE_EXPIRED"):
        asyncio.run(registry.assert_usable(row.mandate_id))

    session.scalar.return_value = _mandate_row(not_before=datetime.now(UTC) + timedelta(minutes=5))
    with pytest.raises(MandateError, match="MANDATE_NOT_YET_VALID"):
        asyncio.run(registry.assert_usable(row.mandate_id))

    session.scalar.return_value = None
    with pytest.raises(MandateError, match="NOT_FOUND"):
        asyncio.run(registry.assert_usable(row.mandate_id))


def test_reserve_spend_validations_and_idempotency() -> None:
    row = _mandate_row()
    session = AsyncMock()
    session.add = MagicMock()
    totals = MagicMock()
    totals.one.return_value = (4_000_000, 1)
    session.execute.return_value = totals

    registry = MandateRegistry(_mock_sessions(session), AsyncMock())
    registry.events = AsyncMock()

    with pytest.raises(MandateError, match="MANDATE_MALFORMED"):
        asyncio.run(registry.reserve_spend(row.mandate_id, "prp_1", 0, "INR"))

    session.scalar.side_effect = [row, None]
    with pytest.raises(MandateError, match="CURRENCY_MISMATCH"):
        asyncio.run(registry.reserve_spend(row.mandate_id, "prp_1", 1_000, "USD"))

    session.scalar.side_effect = [row, None]
    with pytest.raises(MandateError, match="OVER_TXN_CAP"):
        asyncio.run(registry.reserve_spend(row.mandate_id, "prp_1", 6_000_001, "INR"))

    totals.one.return_value = (7_000_000, 1)
    session.scalar.side_effect = [row, None]
    with pytest.raises(MandateError, match="OVER_TOTAL_CAP"):
        asyncio.run(registry.reserve_spend(row.mandate_id, "prp_1", 3_000_001, "INR"))

    totals.one.return_value = (4_000_000, 2)
    session.scalar.side_effect = [row, None]
    with pytest.raises(MandateError, match="TXN_COUNT_EXCEEDED"):
        asyncio.run(registry.reserve_spend(row.mandate_id, "prp_1", 1_000, "INR"))

    existing = _spend_row(proposal_id="prp_dup", amount_minor=1_000)
    session.scalar.side_effect = [row, existing]
    same = asyncio.run(registry.reserve_spend(row.mandate_id, "prp_dup", 1_000, "INR"))
    assert same.reservation_id == existing.reservation_id
    registry.events.emit.assert_not_awaited()

    session.scalar.side_effect = [row, existing]
    with pytest.raises(MandateError, match="CONFLICT"):
        asyncio.run(registry.reserve_spend(row.mandate_id, "prp_dup", 2_000, "INR"))

    totals.one.return_value = (4_000_000, 1)
    session.scalar.side_effect = [row, None]
    reserved = asyncio.run(
        registry.reserve_spend(
            row.mandate_id,
            "prp_new",
            5_000_000,
            "INR",
            session=session,
            transaction_id="txn_1",
        )
    )
    assert isinstance(reserved, SpendReservation)
    assert reserved.status == "RESERVED"
    assert reserved.spent_after_minor == 9_000_000
    assert reserved.reservation_id.startswith("res_")
    registry.events.emit.assert_awaited_once()
    emit_kwargs = registry.events.emit.await_args.kwargs
    assert emit_kwargs["event_type"] == "SPEND_RESERVED"
    assert emit_kwargs["transaction_id"] == "txn_1"
    assert emit_kwargs["refs"] == {"mandate_id": row.mandate_id, "proposal_id": "prp_new"}


def test_commit_and_release_spend_and_exhaustion() -> None:
    mandate = _mandate_row(constraints=_constraints(max_txn_count=1))
    spend = _spend_row(status="RESERVED", amount_minor=5_000_000)
    session = AsyncMock()
    committed_totals = MagicMock()
    committed_totals.one.return_value = (5_000_000, 1)
    session.execute.return_value = committed_totals

    registry = MandateRegistry(_mock_sessions(session), AsyncMock())
    registry.events = AsyncMock()

    session.scalar.side_effect = [spend.mandate_id, mandate, spend]
    committed = asyncio.run(
        registry.commit_spend(spend.reservation_id, session=session, transaction_id="txn_2")
    )
    assert committed.status == "COMMITTED"
    assert mandate.status == "EXHAUSTED"
    assert [c.kwargs["event_type"] for c in registry.events.emit.await_args_list] == [
        "SPEND_COMMITTED",
        "MANDATE_EXHAUSTED",
    ]

    with pytest.raises(MandateError, match="CONFLICT"):
        session.scalar.side_effect = [spend]
        asyncio.run(registry.release_spend(spend.reservation_id))

    releasable = _spend_row(status="RESERVED")
    session.scalar.side_effect = [releasable]
    registry.events.reset_mock()
    released = asyncio.run(
        registry.release_spend(releasable.reservation_id, reason="psp_declined", session=session)
    )
    assert released.status == "RELEASED"
    assert registry.events.emit.await_args.kwargs["event_type"] == "SPEND_RELEASED"
    assert registry.events.emit.await_args.kwargs["payload"]["reason"] == "psp_declined"


def test_create_outbox_outage_does_not_emit_rejected_and_returns_503(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = AsyncMock()
    session.add = MagicMock()
    session.scalar.return_value = "man_01JD3Z00000000000000000000"
    merchants = AsyncMock()
    merchants.get_merchant.return_value = SimpleNamespace(
        merchant_id="mer_croma_demo",
        status="VERIFIED",
        domains=("croma.mock.mandit.local",),
    )
    registry = MandateRegistry(_mock_sessions(session), merchants)
    registry.events = AsyncMock()
    registry.events.emit.side_effect = RuntimeError("outbox down")
    registry.rejected = AsyncMock()  # type: ignore[method-assign]

    monkeypatch.setattr(
        "mandit.mandates.service.active_user_jwk",
        AsyncMock(return_value={"kty": "EC", "crv": "P-256", "x": "A" * 43, "y": "B" * 43}),
    )
    monkeypatch.setattr("mandit.mandates.service.verify", lambda *args: None)
    monkeypatch.setattr(
        "mandit.mandates.service.agent_key_active",
        AsyncMock(return_value=True),
    )

    now = datetime.now(UTC)
    doc = {
        "mandate_id": "man_01JD3Z00000000000000000000",
        "version": 1,
        "supersedes": None,
        "user_id": "usr_test",
        "agent_id": "agt_test",
        "agent_key_thumbprint": THUMBPRINT,
        "task_description": "Laptop",
        "constraints": _constraints(allowed_domains=["croma.mock.mandit.local"]),
        "not_before": now.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "expires_at": (
            (now + timedelta(days=1))
            .astimezone(UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        ),
        "nonce": "0123456789abcdef",
        "signature": {
            "alg": "ES256",
            "key_id": "ukey_1",
            "signed_digest": "sha256:" + "0" * 64,
            "value": "A" * 86,
        },
    }
    with pytest.raises(MandateError, match="DEPENDENCY_UNAVAILABLE"):
        asyncio.run(registry.create(Caller("USER", "usr_test"), doc))
    registry.rejected.assert_not_awaited()


def test_sql_100_concurrent_reservations_never_exceed_cap() -> None:
    url = os.getenv("TEST_DATABASE_URL", "")
    if not url or "test" not in (make_url(url).database or ""):
        pytest.skip("Requires TEST_DATABASE_URL pointing to a test database")

    async def scenario() -> None:
        engine = create_async_engine(url, pool_size=20, max_overflow=30)
        schema = "r10_test_" + secrets.token_hex(6)
        try:
            async with engine.begin() as conn:
                await conn.execute(text(f"CREATE SCHEMA {schema}"))
            scoped = make_url(url).update_query_dict({"options": f"-csearch_path={schema}"})
            scoped_engine = create_async_engine(scoped, pool_size=20, max_overflow=30)
            try:
                async with scoped_engine.begin() as conn:

                    def migrate(sync_connection: Any) -> None:
                        with Operations.context(MigrationContext.configure(sync_connection)):
                            for path in sorted(
                                (ROOT / "services/core/migrations/versions").glob("[0-9]*.py")
                            ):
                                runpy.run_path(str(path))["upgrade"]()

                    await conn.run_sync(migrate)
                    now = datetime.now(UTC)
                    await conn.execute(
                        text(
                            "INSERT INTO mandates ("
                            "mandate_id, version, user_id, agent_id, agent_key_thumbprint, "
                            "task_description, constraints, not_before, expires_at, nonce, "
                            "supersedes, signature, digest, status"
                            ") VALUES ("
                            "'man_01JD3Z00000000000000000001', 1, 'usr_1', 'agt_1', :thumb, "
                            "'Concurrency test', CAST(:constraints AS jsonb), :nb, :exp, 'nonce1', "
                            "NULL, '{}'::jsonb, :digest, 'ACTIVE')"
                        ),
                        {
                            "thumb": THUMBPRINT,
                            "constraints": (
                                '{"allowed_merchants":["mer_1"],"allowed_domains":["m.example"],'
                                '"allowed_categories":["laptop"],"currency":"INR",'
                                '"max_amount_per_txn_minor":100,"max_amount_total_minor":1000,'
                                '"max_txn_count":50,"approval_threshold_minor":50,'
                                '"payment_methods":["CARD_TOKEN"],"require_refund_policy":false,'
                                '"min_returns_window_days":0,"max_delivery_days":5,'
                                '"forbidden_line_types":[],"selection_rule":"NONE"}'
                            ),
                            "nb": now - timedelta(minutes=1),
                            "exp": now + timedelta(days=1),
                            "digest": "sha256:" + "0" * 64,
                        },
                    )

                sessions = async_sessionmaker(scoped_engine, expire_on_commit=False)
                registry = MandateRegistry(sessions, AsyncMock())

                async def attempt(idx: int) -> str:
                    try:
                        await registry.reserve_spend(
                            "man_01JD3Z00000000000000000001",
                            f"prp_{idx}",
                            100,
                            "INR",
                            transaction_id=f"txn_{idx}",
                        )
                        return "OK"
                    except MandateError as exc:
                        return exc.code

                outcomes = await asyncio.gather(*(attempt(i) for i in range(100)))
                assert outcomes.count("OK") == 10
                assert outcomes.count("OVER_TOTAL_CAP") == 90
                async with scoped_engine.connect() as conn:
                    total = (
                        await conn.execute(
                            text(
                                "SELECT COALESCE(SUM(amount_minor), 0) FROM mandate_spend "
                                "WHERE mandate_id='man_01JD3Z00000000000000000001' "
                                "AND status IN ('RESERVED', 'COMMITTED')"
                            )
                        )
                    ).scalar_one()
                    assert int(total) == 1000
            finally:
                await scoped_engine.dispose()
        finally:
            async with engine.begin() as conn:
                await conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
            await engine.dispose()

    factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    with asyncio.Runner(loop_factory=factory) as runner:
        runner.run(scenario())
