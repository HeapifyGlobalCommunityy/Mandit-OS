"""Unit and HTTP tests for Grounding proposal intake and canonical hashing (R4)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from mandit.common import events, hashing
from mandit.common.crypto import b64url_encode
from mandit.common.models import Base
from mandit.grounding.api import (
    get_agent_context,
    get_db_session,
    get_proposal_service,
    proposals_router,
)
from mandit.grounding.checkout import (
    CheckoutSnapshotServiceImpl,
    InMemoryMerchantKeyProvider,
)
from mandit.grounding.models import ProposalModel
from mandit.grounding.proposal import (
    InMemoryMandateLookup,
    ProposalServiceImpl,
    compute_proposal_hash,
)
from mandit.grounding.registry.yaml_directory import (
    DEFAULT_REGISTRY_PATH,
    YamlMerchantDirectory,
)
from mandit.grounding.schemas import (
    CheckoutExpiredError,
    CheckoutNotFoundError,
    CheckoutValidationError,
    MandateNotFoundError,
    ProposalCreate,
)


def _run[T](coro: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coro)


@dataclass(frozen=True)
class _FakeAgent:
    agent_id: str = "agt_01JD3X7Q9Z8K4M2N6P0R5S7T1V"
    key_thumbprint: str = "jkt_test_agent_01"


def _make_signed_checkout(
    *,
    checkout_id: str = "co_01JD42PROP0000000000000001",
    expires_delta: timedelta = timedelta(minutes=15),
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwk = {
        "kid": "mk_croma_01",
        "kty": "OKP",
        "crv": "Ed25519",
        "x": b64url_encode(pub_bytes),
    }
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "checkout_id": checkout_id,
        "merchant_id": "mer_croma_demo",
        "payee": {"card_acquirer_id": "acq_croma_001", "upi_vpa": "croma.demo@mockbank"},
        "lines": [
            {
                "line_id": "l1",
                "type": "PRODUCT",
                "sku": "ASUS-TUF-A15-4060",
                "category": "electronics.laptops",
                "description": "ASUS TUF A15",
                "quantity": 1,
                "unit_price_minor": 6482966,
                "amount_minor": 6482966,
            },
            {
                "line_id": "l2",
                "type": "TAX",
                "description": "GST 18%",
                "quantity": 1,
                "unit_price_minor": 1166934,
                "amount_minor": 1166934,
            },
        ],
        "subtotal_minor": 6482966,
        "discount_minor": 0,
        "fees_minor": 0,
        "tax_minor": 1166934,
        "total_minor": 7649900,
        "currency": "INR",
        "delivery": {"eta_days": 3, "method": "STANDARD"},
        "returns": {"window_days": 7, "refundable": True},
        "created_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + expires_delta).isoformat().replace("+00:00", "Z"),
    }
    header_b64 = b64url_encode(
        json.dumps({"alg": "EdDSA", "kid": "mk_croma_01"}, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig_b64 = b64url_encode(priv.sign(f"{header_b64}.{payload_b64}".encode("ascii")))
    return f"{header_b64}.{payload_b64}.{sig_b64}", jwk, payload


@pytest.fixture
def db_session():
    events.clear()
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        events.clear()


def _build_services(jwk: dict[str, Any]):
    directory = YamlMerchantDirectory.from_yaml(DEFAULT_REGISTRY_PATH)
    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): jwk})
    checkout_svc = CheckoutSnapshotServiceImpl(directory=directory, key_provider=keys)
    mandates = InMemoryMandateLookup({"man_01JD3Z0000LAPTOP60K000000": {"status": "ACTIVE"}})
    proposal_svc = ProposalServiceImpl(checkout_service=checkout_svc, mandate_lookup=mandates)
    return checkout_svc, proposal_svc


def test_create_and_get_proposal_with_canonical_hash(db_session) -> None:
    jws, jwk, payload = _make_signed_checkout()
    checkout_svc, proposal_svc = _build_services(jwk)
    snap = _run(
        checkout_svc.store_checkout(jws, "mer_croma_demo", "txn_01JD3Y9X", session=db_session)
    )

    req = ProposalCreate(
        transaction_id="txn_01JD3Y9X",
        mandate_id="man_01JD3Z0000LAPTOP60K000000",
        checkout_id=snap.checkout_id,
        payment_method="CARD_TOKEN",
        stated={
            "amount_minor": 7649900,
            "currency": "INR",
            "merchant_id": "mer_croma_demo",
            "sku": "ASUS-TUF-A15-4060",
            "product_title": "ASUS TUF A15",
        },
        source_ids=("cnt_01JD40",),
        alternatives_seen=(
            {"merchant_id": "mer_croma_demo", "sku": "LENOVO-LOQ-4050", "price_minor": 6599000},
        ),
        rationale_untrusted="RTX 4060 is faster",
    )
    prop = _run(proposal_svc.create_proposal(req, _FakeAgent(), session=db_session))

    assert prop.status == "SUBMITTED"
    assert prop.checkout_hash == snap.checkout_hash
    assert prop.rail == "CARD"

    expected_hash = compute_proposal_hash(
        proposal_id=prop.proposal_id,
        transaction_id="txn_01JD3Y9X",
        mandate_id="man_01JD3Z0000LAPTOP60K000000",
        agent_id=_FakeAgent.agent_id,
        checkout_id=snap.checkout_id,
        checkout_hash=snap.checkout_hash,
        payment_method="CARD_TOKEN",
    )
    assert prop.proposal_hash == expected_hash

    # Stated values are excluded from proposal_hash (modules/03 section 6.1)
    other_stated_hash = compute_proposal_hash(
        proposal_id=prop.proposal_id,
        transaction_id="txn_01JD3Y9X",
        mandate_id="man_01JD3Z0000LAPTOP60K000000",
        agent_id=_FakeAgent.agent_id,
        checkout_id=snap.checkout_id,
        checkout_hash=snap.checkout_hash,
        payment_method="CARD_TOKEN",
    )
    assert other_stated_hash == prop.proposal_hash

    # Changing checkout_hash invalidates / changes proposal_hash
    changed_hash = hashing.digest(
        {
            "proposal_id": prop.proposal_id,
            "transaction_id": "txn_01JD3Y9X",
            "mandate_id": "man_01JD3Z0000LAPTOP60K000000",
            "agent_id": _FakeAgent.agent_id,
            "checkout_id": snap.checkout_id,
            "checkout_hash": "sha256:" + "0" * 64,
            "payment_method": "CARD_TOKEN",
        }
    )
    assert changed_hash != prop.proposal_hash

    fetched = _run(proposal_svc.get_proposal(prop.proposal_id, session=db_session))
    assert fetched is not None
    assert fetched.proposal_id == prop.proposal_id

    rows = db_session.execute(select(ProposalModel)).scalars().all()
    assert len(rows) == 1
    assert any(
        e["event_type"] == "PROPOSAL_SUBMITTED" for e in events._default_emitter.emitted_events
    )


def test_create_proposal_rejects_missing_checkout_expired_checkout_and_missing_mandate(
    db_session,
) -> None:
    jws, jwk, _ = _make_signed_checkout()
    checkout_svc, proposal_svc = _build_services(jwk)

    missing_co = ProposalCreate(
        transaction_id="txn_01",
        mandate_id="man_01JD3Z0000LAPTOP60K000000",
        checkout_id="co_missing",
        payment_method="CARD_TOKEN",
        stated={"amount_minor": 100, "currency": "INR", "merchant_id": "mer_croma_demo"},
    )
    with pytest.raises(CheckoutNotFoundError):
        _run(proposal_svc.create_proposal(missing_co, _FakeAgent(), session=db_session))

    snap = _run(checkout_svc.store_checkout(jws, "mer_croma_demo", "txn_01", session=db_session))

    missing_man = ProposalCreate(
        transaction_id="txn_01",
        mandate_id="man_missing",
        checkout_id=snap.checkout_id,
        payment_method="CARD_TOKEN",
        stated={"amount_minor": 7649900, "currency": "INR", "merchant_id": "mer_croma_demo"},
    )
    with pytest.raises(MandateNotFoundError):
        _run(proposal_svc.create_proposal(missing_man, _FakeAgent(), session=db_session))

    # Manually expire stored snapshot to verify 410 CHECKOUT_EXPIRED at proposal intake
    from mandit.grounding.models import CheckoutSnapshotModel

    row = db_session.execute(
        select(CheckoutSnapshotModel).where(CheckoutSnapshotModel.checkout_id == snap.checkout_id)
    ).scalar_one()
    row.expires_at = datetime.now(UTC) - timedelta(seconds=10)
    db_session.flush()

    expired_req = ProposalCreate(
        transaction_id="txn_01",
        mandate_id="man_01JD3Z0000LAPTOP60K000000",
        checkout_id=snap.checkout_id,
        payment_method="CARD_TOKEN",
        stated={"amount_minor": 7649900, "currency": "INR", "merchant_id": "mer_croma_demo"},
    )
    with pytest.raises(CheckoutExpiredError):
        _run(proposal_svc.create_proposal(expired_req, _FakeAgent(), session=db_session))


def test_proposal_http_endpoints(db_session) -> None:
    jws, jwk, _ = _make_signed_checkout()
    checkout_svc, proposal_svc = _build_services(jwk)
    snap = _run(checkout_svc.store_checkout(jws, "mer_croma_demo", "txn_http", session=db_session))

    app = FastAPI()
    app.include_router(proposals_router)
    app.dependency_overrides[get_proposal_service] = lambda: proposal_svc
    app.dependency_overrides[get_agent_context] = lambda: _FakeAgent()
    app.dependency_overrides[get_db_session] = lambda: db_session

    client = TestClient(app)

    resp = client.post(
        "/v1/proposals",
        json={
            "transaction_id": "txn_http",
            "mandate_id": "man_01JD3Z0000LAPTOP60K000000",
            "checkout_id": snap.checkout_id,
            "payment_method": "CARD_TOKEN",
            "stated": {
                "amount_minor": 7649900,
                "currency": "INR",
                "merchant_id": "mer_croma_demo",
                "sku": "ASUS-TUF-A15-4060",
            },
            "source_ids": ["cnt_01"],
            "alternatives_seen": [],
            "rationale_untrusted": "Best match",
        },
    )
    assert resp.status_code == 201
    created = resp.json()
    assert created["proposal_id"].startswith("prop_")
    assert created["status"] == "SUBMITTED"

    get_resp = client.get(f"/v1/proposals/{created['proposal_id']}")
    assert get_resp.status_code == 200
    assert get_resp.json()["proposal_hash"] == created["proposal_hash"]

    missing = client.get("/v1/proposals/prop_missing")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "NOT_FOUND"

    # Only the owning agent can read it; other agents cannot tell that it exists.
    app.dependency_overrides[get_agent_context] = lambda: _FakeAgent(agent_id="agt_other")
    other = client.get(f"/v1/proposals/{created['proposal_id']}")
    assert other.status_code == 404
    assert other.json()["error"]["code"] == "NOT_FOUND"

    # Without an override the default provider supplies no agent, so the route fails closed.
    del app.dependency_overrides[get_agent_context]
    anonymous = client.get(f"/v1/proposals/{created['proposal_id']}")
    assert anonymous.status_code == 401
    assert anonymous.json()["error"]["code"] == "UNAUTHENTICATED"


def _stored_checkout_request(db_session, transaction_id: str):
    """Store a checkout in ``txn_owner`` and build a proposal for ``transaction_id``."""
    jws, jwk, _ = _make_signed_checkout()
    checkout_svc, proposal_svc = _build_services(jwk)
    snap = _run(checkout_svc.store_checkout(jws, "mer_croma_demo", "txn_owner", session=db_session))
    req = ProposalCreate(
        transaction_id=transaction_id,
        mandate_id="man_01JD3Z0000LAPTOP60K000000",
        checkout_id=snap.checkout_id,
        payment_method="CARD_TOKEN",
        stated={"amount_minor": 7649900, "currency": "INR", "merchant_id": "mer_croma_demo"},
    )
    return proposal_svc, req


def test_create_proposal_rejects_a_checkout_from_another_transaction(db_session) -> None:
    proposal_svc, req = _stored_checkout_request(db_session, "txn_other")
    with pytest.raises(CheckoutNotFoundError):
        _run(proposal_svc.create_proposal(req, _FakeAgent(), session=db_session))
    assert db_session.execute(select(ProposalModel)).scalars().all() == []


@pytest.mark.parametrize("thumbprint", ["", "   ", None])
def test_create_proposal_rejects_an_agent_without_a_key_thumbprint(db_session, thumbprint) -> None:
    proposal_svc, req = _stored_checkout_request(db_session, "txn_owner")
    with pytest.raises(CheckoutValidationError):
        _run(
            proposal_svc.create_proposal(
                req, _FakeAgent(key_thumbprint=thumbprint), session=db_session
            )
        )
    assert db_session.execute(select(ProposalModel)).scalars().all() == []
