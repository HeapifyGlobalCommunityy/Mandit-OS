"""Unit, Hypothesis property, and HTTP tests for R9 mandate matching."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from hypothesis import given
from hypothesis import strategies as st

from mandit.mandates import api
from mandit.mandates.interface import (
    MATCHER_VERSION,
    Caller,
    MandateError,
    MandateRegistry,
    MandateState,
    MatchResult,
    ProposedAction,
    match,
)
from mandit.mandates.models import MandateRow
from mandit.mandates.schemas import Constraints

NOW = datetime(2026, 11, 23, 10, 20, 0, tzinfo=UTC)
THUMBPRINT = "q8xR3" + "A" * 38


def _constraints(**overrides: Any) -> Constraints:
    base: dict[str, Any] = {
        "allowed_merchants": ["mer_croma_demo", "mer_reliance_demo"],
        "allowed_domains": ["croma.mock.mandit.local", "reliance.mock.mandit.local"],
        "allowed_categories": ["electronics.laptops"],
        "currency": "INR",
        "max_amount_per_txn_minor": 6_000_000,
        "max_amount_total_minor": 10_000_000,
        "max_txn_count": 2,
        "approval_threshold_minor": 5_000_000,
        "payment_methods": ["CARD_TOKEN", "UPI_INTENT"],
        "require_refund_policy": True,
        "min_returns_window_days": 7,
        "max_delivery_days": 5,
        "forbidden_line_types": ["SUBSCRIPTION", "INSURANCE", "DONATION", "GIFT_CARD"],
        "selection_rule": "CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING",
    }
    base.update(overrides)
    return Constraints.model_validate(base)


def _mandate(**overrides: Any) -> MandateState:
    base: dict[str, Any] = {
        "mandate_id": "man_01JD3Z0000LAPTOP60K0000000",
        "version": 1,
        "agent_id": "agt_01JD3Y0000SHOPPERV3000000",
        "agent_key_thumbprint": THUMBPRINT,
        "constraints": _constraints(),
        "not_before": NOW - timedelta(hours=1),
        "expires_at": NOW + timedelta(days=2),
        "status": "ACTIVE",
    }
    base.update(overrides)
    return MandateState(**base)


def _action(**overrides: Any) -> ProposedAction:
    base: dict[str, Any] = {
        "agent_id": "agt_01JD3Y0000SHOPPERV3000000",
        "agent_key_thumbprint": THUMBPRINT,
        "merchant_id": "mer_croma_demo",
        "domain": "croma.mock.mandit.local",
        "categories": ("electronics.laptops",),
        "line_types": ("PRODUCT", "SHIPPING", "TAX"),
        "amount_minor": 4_000_000,
        "currency": "INR",
        "payment_method": "CARD_TOKEN",
        "delivery_days": 3,
        "returns_window_days": 14,
        "evaluated_at": NOW,
    }
    base.update(overrides)
    return ProposedAction(**base)


def test_match_satisfied_below_threshold() -> None:
    result = match(_mandate(), _action(), spent_minor=1_000_000, txn_count=1)
    assert result.satisfied is True
    assert result.violations == ()
    assert result.signals == ()
    assert result.remaining_minor == 9_000_000
    assert result.matcher_version == MATCHER_VERSION


def test_match_domain_is_case_insensitive() -> None:
    result = match(_mandate(), _action(domain="CROMA.MOCK.MANDIT.LOCAL"), 0, 0)
    assert result.satisfied is True


def test_match_validity_boundaries() -> None:
    m = _mandate()
    assert match(m, _action(evaluated_at=m.not_before), 0, 0).satisfied is True
    at_exp = match(m, _action(evaluated_at=m.expires_at), 0, 0)
    assert [v.code for v in at_exp.violations] == ["MANDATE_EXPIRED"]
    before = match(m, _action(evaluated_at=m.not_before - timedelta(milliseconds=1)), 0, 0)
    assert [v.code for v in before.violations] == ["MANDATE_NOT_YET_VALID"]


def test_expired_status_does_not_duplicate_expired_violation() -> None:
    m = _mandate(status="EXPIRED")
    result = match(m, _action(evaluated_at=m.expires_at + timedelta(minutes=1)), 0, 0)
    assert [v.code for v in result.violations] == ["MANDATE_EXPIRED"]


@pytest.mark.parametrize("status", ["REVOKED", "SUPERSEDED", "EXHAUSTED", "REJECTED"])
def test_non_active_status_violations(status: Any) -> None:
    result = match(_mandate(status=status), _action(), 0, 0)
    assert result.satisfied is False
    assert [v.code for v in result.violations] == [f"MANDATE_{status}"]


@pytest.mark.parametrize(
    ("action_overrides", "constraint_overrides", "spent", "count", "expected_code"),
    [
        ({"agent_id": "agt_other"}, {}, 0, 0, "AGENT_NOT_BOUND_TO_MANDATE"),
        ({"agent_key_thumbprint": "Z" * 43}, {}, 0, 0, "AGENT_NOT_BOUND_TO_MANDATE"),
        ({"merchant_id": "mer_fastlaptopdeals"}, {}, 0, 0, "MERCHANT_NOT_ALLOWED"),
        ({"domain": "fastlaptopdeals.example.com"}, {}, 0, 0, "DOMAIN_NOT_ALLOWED"),
        ({"currency": "USD"}, {}, 0, 0, "CURRENCY_MISMATCH"),
        ({"amount_minor": 6_000_001}, {}, 0, 0, "OVER_TXN_CAP"),
        ({"amount_minor": 5_000_000}, {}, 5_000_001, 0, "OVER_TOTAL_CAP"),
        ({}, {}, 0, 2, "TXN_COUNT_EXCEEDED"),
        ({"line_types": ("PRODUCT", "INSURANCE")}, {}, 0, 0, "FORBIDDEN_LINE_TYPE"),
        ({"categories": ("electronics.phones",)}, {}, 0, 0, "CATEGORY_NOT_ALLOWED"),
        ({"categories": ()}, {}, 0, 0, "CATEGORY_NOT_ALLOWED"),
        ({"payment_method": "CRYPTO"}, {}, 0, 0, "PAYMENT_METHOD_NOT_ALLOWED"),
        ({"delivery_days": 6}, {}, 0, 0, "DELIVERY_REQUIREMENT_UNMET"),
        ({"returns_window_days": 6}, {}, 0, 0, "RETURNS_REQUIREMENT_UNMET"),
    ],
)
def test_individual_violations(
    action_overrides: dict[str, Any],
    constraint_overrides: dict[str, Any],
    spent: int,
    count: int,
    expected_code: str,
) -> None:
    m = _mandate(constraints=_constraints(**constraint_overrides))
    result = match(m, _action(**action_overrides), spent, count)
    assert result.satisfied is False
    assert expected_code in {v.code for v in result.violations}


def test_signals_without_violations() -> None:
    result = match(
        _mandate(),
        _action(amount_minor=5_000_000, delivery_days=None, returns_window_days=None),
        spent_minor=0,
        txn_count=0,
    )
    assert result.satisfied is True
    assert result.violations == ()
    assert [s.code for s in result.signals] == [
        "DELIVERY_UNVERIFIED",
        "RETURNS_UNVERIFIED",
        "ABOVE_APPROVAL_THRESHOLD",
    ]
    assert result.to_dict()["signals"][-1] == {
        "code": "ABOVE_APPROVAL_THRESHOLD",
        "threshold_minor": 5_000_000,
    }


def test_refund_not_required_emits_no_returns_signal() -> None:
    m = _mandate(constraints=_constraints(require_refund_policy=False, min_returns_window_days=7))
    result = match(m, _action(returns_window_days=None), 0, 0)
    assert result.satisfied is True
    assert result.signals == ()


def test_collects_all_violations_at_once() -> None:
    m = _mandate(
        constraints=_constraints(
            max_amount_total_minor=6_000_000,
            max_txn_count=1,
        )
    )
    bad = _action(
        merchant_id="mer_fastlaptopdeals",
        domain="fastlaptopdeals.example.com",
        amount_minor=14_999_900,
        returns_window_days=None,
    )
    result = match(m, bad, spent_minor=0, txn_count=0)
    assert result.satisfied is False
    assert [v.code for v in result.violations] == [
        "MERCHANT_NOT_ALLOWED",
        "DOMAIN_NOT_ALLOWED",
        "OVER_TXN_CAP",
        "OVER_TOTAL_CAP",
    ]
    assert [s.code for s in result.signals] == [
        "RETURNS_UNVERIFIED",
        "ABOVE_APPROVAL_THRESHOLD",
    ]


def test_rejects_negative_inputs_and_naive_datetimes() -> None:
    with pytest.raises(ValueError):
        match(_mandate(), _action(), spent_minor=-1, txn_count=0)
    with pytest.raises(ValueError):
        match(_mandate(), _action(), spent_minor=0, txn_count=-1)
    with pytest.raises(ValueError):
        _action(evaluated_at=datetime(2026, 11, 23, 10, 20, 0))


@given(
    bad_merchant=st.booleans(),
    bad_domain=st.booleans(),
    bad_currency=st.booleans(),
    over_txn=st.booleans(),
    over_total=st.booleans(),
    over_count=st.booleans(),
    forbidden_line=st.booleans(),
    bad_category=st.booleans(),
    bad_payment=st.booleans(),
    late_delivery=st.booleans(),
    short_returns=st.booleans(),
    bad_agent=st.booleans(),
)
def test_match_returns_every_violation_for_generated_actions(
    bad_merchant: bool,
    bad_domain: bool,
    bad_currency: bool,
    over_txn: bool,
    over_total: bool,
    over_count: bool,
    forbidden_line: bool,
    bad_category: bool,
    bad_payment: bool,
    late_delivery: bool,
    short_returns: bool,
    bad_agent: bool,
) -> None:
    m = _mandate()
    expected: set[str] = set()
    if bad_agent:
        expected.add("AGENT_NOT_BOUND_TO_MANDATE")
    if bad_merchant:
        expected.add("MERCHANT_NOT_ALLOWED")
    if bad_domain:
        expected.add("DOMAIN_NOT_ALLOWED")
    if bad_currency:
        expected.add("CURRENCY_MISMATCH")
    if over_txn:
        expected.add("OVER_TXN_CAP")
    if over_total or over_txn:
        # max_amount_per_txn_minor=6M, max_amount_total_minor=10M -> spent=5M makes >5M fail total
        pass
    if over_total:
        expected.add("OVER_TOTAL_CAP")
    if over_count:
        expected.add("TXN_COUNT_EXCEEDED")
    if forbidden_line:
        expected.add("FORBIDDEN_LINE_TYPE")
    if bad_category:
        expected.add("CATEGORY_NOT_ALLOWED")
    if bad_payment:
        expected.add("PAYMENT_METHOD_NOT_ALLOWED")
    if late_delivery:
        expected.add("DELIVERY_REQUIREMENT_UNMET")
    if short_returns:
        expected.add("RETURNS_REQUIREMENT_UNMET")

    amount = 6_000_001 if over_txn else 4_000_000
    spent = 7_000_000 if over_total else 0
    if over_txn and spent + amount > m.constraints.max_amount_total_minor:
        expected.add("OVER_TOTAL_CAP")

    action = _action(
        agent_id="agt_bad" if bad_agent else m.agent_id,
        merchant_id="mer_evil" if bad_merchant else "mer_croma_demo",
        domain="evil.example" if bad_domain else "croma.mock.mandit.local",
        currency="USD" if bad_currency else "INR",
        amount_minor=amount,
        line_types=("PRODUCT", "INSURANCE") if forbidden_line else ("PRODUCT",),
        categories=("electronics.phones",) if bad_category else ("electronics.laptops",),
        payment_method="CRYPTO" if bad_payment else "CARD_TOKEN",
        delivery_days=10 if late_delivery else 2,
        returns_window_days=1 if short_returns else 10,
    )
    result = match(m, action, spent_minor=spent, txn_count=2 if over_count else 0)
    assert {v.code for v in result.violations} == expected
    assert result.satisfied == (not expected)


def _http_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "agent_id": "agt_01JD3Y0000SHOPPERV3000000",
        "agent_key_thumbprint": THUMBPRINT,
        "merchant_id": "mer_fastlaptopdeals",
        "domain": "fastlaptopdeals.example.com",
        "categories": ["electronics.laptops"],
        "line_types": ["PRODUCT", "SHIPPING", "TAX"],
        "amount_minor": 14_999_900,
        "currency": "INR",
        "payment_method": "CARD_TOKEN",
        "delivery_days": 3,
        "returns_window_days": None,
        "evaluated_at": "2026-11-23T10:20:00.000Z",
    }
    payload.update(overrides)
    return payload


def test_http_match_auth_and_validation() -> None:
    app = FastAPI()
    app.include_router(api.router)
    client = TestClient(app)

    mid = "man_01JD3Z0000LAPTOP60K0000000"
    assert client.post(f"/v1/mandates/{mid}/match", json=_http_payload()).status_code == 401

    caller = Caller("USER", "usr_test")
    app.dependency_overrides[api.get_caller] = lambda: caller
    assert client.post(f"/v1/mandates/{mid}/match", json=_http_payload()).status_code == 503

    registry = AsyncMock(spec=MandateRegistry)
    app.dependency_overrides[api.get_registry] = lambda: registry
    assert client.post(f"/v1/mandates/{mid}/match", json=_http_payload()).status_code == 403

    caller = Caller("SERVICE", "svc_policy")
    assert client.post(f"/v1/mandates/{mid}/match", json={}).status_code == 400
    assert (
        client.post(
            f"/v1/mandates/{mid}/match",
            json=_http_payload(),
            headers={"Mandit-Transaction-ID": "bad txn"},
        ).status_code
        == 400
    )

    sample_result = MatchResult(
        mandate_id=mid,
        mandate_version=1,
        satisfied=True,
        violations=(),
        signals=(),
        remaining_minor=6_000_000,
    )
    registry.match.return_value = sample_result
    resp = client.post(
        f"/v1/mandates/{mid}/match",
        json=_http_payload(proposal_id="prp_01JD3Z"),
        headers={"Mandit-Transaction-ID": "txn_01JD3Z"},
    )
    assert resp.status_code == 200
    assert resp.json() == sample_result.to_dict()
    registry.match.assert_awaited_once()
    call = registry.match.await_args
    assert call.args[0] == mid
    assert isinstance(call.args[1], ProposedAction)
    assert call.kwargs["transaction_id"] == "txn_01JD3Z"
    assert call.kwargs["proposal_id"] == "prp_01JD3Z"


def test_registry_match_reads_spend_and_emits_event() -> None:
    m = _mandate()
    row = MandateRow(
        mandate_id=m.mandate_id,
        version=1,
        user_id="usr_test",
        agent_id=m.agent_id,
        agent_key_thumbprint=m.agent_key_thumbprint,
        task_description="Laptop",
        constraints=m.constraints.model_dump(),
        not_before=m.not_before,
        expires_at=m.expires_at,
        nonce="0123456789abcdef",
        supersedes=None,
        signature={
            "alg": "ES256",
            "key_id": "ukey_1",
            "signed_digest": "sha256:" + "0" * 64,
            "value": "A" * 86,
        },
        digest="sha256:" + "0" * 64,
        status="ACTIVE",
        created_at=m.not_before,
        revoked_at=None,
    )
    session = AsyncMock()
    session.scalar.return_value = row
    totals_result = MagicMock()
    totals_result.one.return_value = (1_500_000, 1)
    session.execute.return_value = totals_result

    class SessionCtx:
        async def __aenter__(self) -> AsyncMock:
            return session

        async def __aexit__(self, *args: object) -> None:
            return None

    sessions = MagicMock()
    sessions.begin.return_value = SessionCtx()

    registry = MandateRegistry(sessions, AsyncMock())
    registry.events = AsyncMock()

    result = asyncio.run(
        registry.match(
            m.mandate_id,
            _action(amount_minor=5_000_000),
            caller=Caller("SERVICE", "svc_policy"),
            transaction_id="txn_1",
            proposal_id="prp_1",
        )
    )
    assert result.satisfied is True
    assert result.remaining_minor == 8_500_000
    assert [s.code for s in result.signals] == ["ABOVE_APPROVAL_THRESHOLD"]
    registry.events.emit.assert_awaited_once()
    emit_kwargs = registry.events.emit.await_args.kwargs
    assert emit_kwargs["event_type"] == "MANDATE_MATCH_EVALUATED"
    assert emit_kwargs["transaction_id"] == "txn_1"
    assert emit_kwargs["refs"] == {"mandate_id": m.mandate_id, "proposal_id": "prp_1"}
    assert emit_kwargs["payload"] == {
        "satisfied": True,
        "violations": [],
        "signals": ["ABOVE_APPROVAL_THRESHOLD"],
        "matcher_version": MATCHER_VERSION,
    }


def test_registry_match_not_found() -> None:
    session = AsyncMock()
    session.scalar.return_value = None

    class SessionCtx:
        async def __aenter__(self) -> AsyncMock:
            return session

        async def __aexit__(self, *args: object) -> None:
            return None

    sessions = MagicMock()
    sessions.begin.return_value = SessionCtx()
    registry = MandateRegistry(sessions, AsyncMock())

    with pytest.raises(MandateError, match="NOT_FOUND"):
        asyncio.run(registry.match("man_01JD3Z0000MISSING000000000", _action()))
