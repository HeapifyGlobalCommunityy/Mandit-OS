"""Unit and integration tests for Grounding checkout snapshots."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from mandit.common import events, hashing
from mandit.common.crypto import b64url_decode, b64url_encode
from mandit.common.models import Base
from mandit.grounding.api import checkouts_router, get_checkout_service, get_db_session
from mandit.grounding.checkout import (
    CheckoutSnapshotServiceImpl,
    DatabaseMerchantKeyProvider,
    InMemoryMerchantKeyProvider,
)
from mandit.grounding.interface import Merchant
from mandit.grounding.models import CheckoutSnapshotModel, MerchantKeyModel
from mandit.grounding.registry.yaml_directory import (
    DEFAULT_REGISTRY_PATH,
    YamlMerchantDirectory,
)
from mandit.grounding.schemas import (
    CheckoutExpiredError,
    CheckoutNotFoundError,
    CheckoutSignatureInvalidError,
    CheckoutValidationError,
    MerchantNotInRegistryError,
    MerchantSuspendedError,
)

T = TypeVar("T")


def _run(coro: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coro)


def _generate_ed25519_keypair(kid: str = "mk_croma_01") -> tuple[ed25519.Ed25519PrivateKey, dict]:
    private_key = ed25519.Ed25519PrivateKey.generate()
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwk = {
        "kid": kid,
        "kty": "OKP",
        "crv": "Ed25519",
        "x": b64url_encode(pub_bytes),
    }
    return private_key, jwk


def _sign_checkout_jws(
    payload: dict[str, Any],
    private_key: ed25519.Ed25519PrivateKey,
    *,
    kid: str = "mk_croma_01",
    alg: str = "EdDSA",
) -> str:
    header = {"alg": alg, "kid": kid, "typ": "JWT"}
    header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = b64url_encode(private_key.sign(signing_input))
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def _sample_checkout_payload(
    *,
    checkout_id: str = "co_01JD42TEST0000000000000001",
    merchant_id: str = "mer_croma_demo",
    total_minor: int = 7649900,
    expires_delta: timedelta = timedelta(minutes=15),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "checkout_id": checkout_id,
        "merchant_id": merchant_id,
        "payee": {"card_acquirer_id": "acq_croma_001", "upi_vpa": "croma.demo@mockbank"},
        "lines": [
            {
                "line_id": "l1",
                "type": "PRODUCT",
                "sku": "ASUS-TUF-A15-16-512",
                "category": "electronics.laptops",
                "description": "ASUS TUF A15 16GB",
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
        "total_minor": total_minor,
        "currency": "INR",
        "delivery": {"eta_days": 3, "method": "STANDARD"},
        "returns": {"window_days": 7, "refundable": True},
        "created_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + expires_delta).isoformat().replace("+00:00", "Z"),
    }


class _FakeMerchantCheckoutClient:
    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    async def fetch_signed_checkout(self, merchant: Merchant, checkout_id: str) -> str:
        self.calls.append((merchant.merchant_id, checkout_id))
        return self._responses.pop(0)


@pytest.fixture
def db_session():
    events.clear()
    engine = create_engine(
        "sqlite:///:memory:",
        echo=False,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine)
    session = session_local()
    try:
        yield session
    finally:
        session.close()
        events.clear()


@pytest.fixture
def directory() -> YamlMerchantDirectory:
    return YamlMerchantDirectory.from_yaml(DEFAULT_REGISTRY_PATH)


def test_store_and_get_valid_checkout_snapshot(db_session, directory):
    priv, jwk = _generate_ed25519_keypair("mk_croma_01")
    db_session.add(
        MerchantKeyModel(
            kid="mk_croma_01",
            merchant_id="mer_croma_demo",
            jwk=jwk,
            status="ACTIVE",
        )
    )
    db_session.flush()

    service = CheckoutSnapshotServiceImpl(
        directory=directory,
        key_provider=DatabaseMerchantKeyProvider(),
    )
    payload = _sample_checkout_payload()
    jws = _sign_checkout_jws(payload, priv, kid="mk_croma_01")

    snap = _run(
        service.store_checkout(
            signed_checkout=jws,
            merchant_id="mer_croma_demo",
            transaction_id="txn_01JD42TEST",
            session=db_session,
        )
    )

    assert snap.checkout_id == payload["checkout_id"]
    assert snap.merchant_id == "mer_croma_demo"
    assert snap.merchant_domain == "croma.mock.mandit.local"
    assert snap.payee_id == "acq_croma_001"
    assert snap.amount_minor == 7649900
    assert snap.currency == "INR"
    assert snap.merchant_signature_valid is True
    assert snap.checkout_hash == hashing.digest(payload)

    fetched = _run(service.get_checkout(payload["checkout_id"], session=db_session))
    assert fetched is not None
    assert fetched.snapshot_id == snap.snapshot_id
    assert fetched.checkout_hash == snap.checkout_hash

    rows = db_session.execute(select(CheckoutSnapshotModel)).scalars().all()
    assert len(rows) == 1

    emitted = events._default_emitter.emitted_events
    assert any(e["event_type"] == "CHECKOUT_SNAPSHOT" for e in emitted)


def test_rejects_invalid_signature_and_never_persists(db_session, directory):
    _, registered_jwk = _generate_ed25519_keypair("mk_croma_01")
    attacker_priv, _ = _generate_ed25519_keypair("mk_croma_01")

    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): registered_jwk})
    service = CheckoutSnapshotServiceImpl(directory=directory, key_provider=keys)

    payload = _sample_checkout_payload()
    bad_jws = _sign_checkout_jws(payload, attacker_priv, kid="mk_croma_01")

    with pytest.raises(CheckoutSignatureInvalidError):
        _run(
            service.store_checkout(
                signed_checkout=bad_jws,
                merchant_id="mer_croma_demo",
                transaction_id="txn_01JD42BADSIG",
                session=db_session,
            )
        )

    rows = db_session.execute(select(CheckoutSnapshotModel)).scalars().all()
    assert rows == []
    emitted = events._default_emitter.emitted_events
    assert any(e["event_type"] == "CHECKOUT_SIGNATURE_INVALID" for e in emitted)


def test_rejects_tampered_checkout_payload(db_session, directory):
    priv, jwk = _generate_ed25519_keypair("mk_croma_01")
    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): jwk})
    service = CheckoutSnapshotServiceImpl(directory=directory, key_provider=keys)

    payload = _sample_checkout_payload(total_minor=7649900)
    jws = _sign_checkout_jws(payload, priv, kid="mk_croma_01")
    header_b64, _, sig_b64 = jws.split(".")

    tampered_payload = dict(payload, total_minor=100)
    tampered_b64 = b64url_encode(
        json.dumps(tampered_payload, separators=(",", ":")).encode("utf-8")
    )
    tampered_jws = f"{header_b64}.{tampered_b64}.{sig_b64}"

    with pytest.raises(CheckoutSignatureInvalidError):
        _run(
            service.store_checkout(
                signed_checkout=tampered_jws,
                merchant_id="mer_croma_demo",
                transaction_id="txn_01JD42TAMPER",
                session=db_session,
            )
        )

    assert db_session.execute(select(CheckoutSnapshotModel)).scalars().all() == []


def test_rejects_unsupported_jws_alg_and_private_jwk(db_session, directory):
    priv, jwk = _generate_ed25519_keypair("mk_croma_01")
    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): jwk})
    service = CheckoutSnapshotServiceImpl(directory=directory, key_provider=keys)

    payload = _sample_checkout_payload()
    none_alg_jws = _sign_checkout_jws(payload, priv, kid="mk_croma_01", alg="none")

    with pytest.raises(CheckoutSignatureInvalidError):
        _run(
            service.store_checkout(
                signed_checkout=none_alg_jws,
                merchant_id="mer_croma_demo",
                transaction_id="txn_01JD42ALG",
                session=db_session,
            )
        )

    private_jwk = {**jwk, "d": b64url_encode(b"\x01" * 32)}
    bad_key_service = CheckoutSnapshotServiceImpl(
        directory=directory,
        key_provider=InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): private_jwk}),
    )
    valid_jws = _sign_checkout_jws(payload, priv, kid="mk_croma_01")
    with pytest.raises(CheckoutSignatureInvalidError):
        _run(
            bad_key_service.store_checkout(
                signed_checkout=valid_jws,
                merchant_id="mer_croma_demo",
                transaction_id="txn_01JD42PRIV",
                session=db_session,
            )
        )


def test_rejects_expired_checkout(db_session, directory):
    priv, jwk = _generate_ed25519_keypair("mk_croma_01")
    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): jwk})
    service = CheckoutSnapshotServiceImpl(directory=directory, key_provider=keys)

    expired_payload = _sample_checkout_payload(expires_delta=timedelta(minutes=-5))
    jws = _sign_checkout_jws(expired_payload, priv, kid="mk_croma_01")

    with pytest.raises(CheckoutExpiredError):
        _run(
            service.store_checkout(
                signed_checkout=jws,
                merchant_id="mer_croma_demo",
                transaction_id="txn_01JD42EXP",
                session=db_session,
            )
        )

    assert db_session.execute(select(CheckoutSnapshotModel)).scalars().all() == []


def test_rejects_unknown_suspended_and_mismatched_merchant(db_session, directory):
    priv, jwk = _generate_ed25519_keypair("mk_01")
    keys = InMemoryMerchantKeyProvider(
        {
            ("mer_croma_demo", "mk_01"): jwk,
            ("mer_oldshop_demo", "mk_01"): jwk,
        }
    )
    service = CheckoutSnapshotServiceImpl(directory=directory, key_provider=keys)

    payload = _sample_checkout_payload(merchant_id="mer_nobody")
    jws = _sign_checkout_jws(payload, priv, kid="mk_01")
    with pytest.raises(MerchantNotInRegistryError):
        _run(
            service.store_checkout(
                signed_checkout=jws,
                merchant_id="mer_nobody",
                transaction_id="txn_01JD42UNK",
                session=db_session,
            )
        )

    suspended_payload = _sample_checkout_payload(merchant_id="mer_oldshop_demo")
    suspended_jws = _sign_checkout_jws(suspended_payload, priv, kid="mk_01")
    with pytest.raises(MerchantSuspendedError):
        _run(
            service.store_checkout(
                signed_checkout=suspended_jws,
                merchant_id="mer_oldshop_demo",
                transaction_id="txn_01JD42SUSP",
                session=db_session,
            )
        )

    mismatched_payload = _sample_checkout_payload(merchant_id="mer_reliance_demo")
    mismatched_jws = _sign_checkout_jws(mismatched_payload, priv, kid="mk_01")
    with pytest.raises(CheckoutValidationError):
        _run(
            service.store_checkout(
                signed_checkout=mismatched_jws,
                merchant_id="mer_croma_demo",
                transaction_id="txn_01JD42MISMATCH",
                session=db_session,
            )
        )


def test_refetch_checkout_detects_changed_total_and_persists_new_snapshot(db_session, directory):
    priv, jwk = _generate_ed25519_keypair("mk_croma_01")
    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): jwk})

    initial_payload = _sample_checkout_payload(total_minor=7649900)
    initial_jws = _sign_checkout_jws(initial_payload, priv, kid="mk_croma_01")

    changed_payload = _sample_checkout_payload(total_minor=8999900)
    changed_jws = _sign_checkout_jws(changed_payload, priv, kid="mk_croma_01")

    fake_client = _FakeMerchantCheckoutClient([changed_jws])
    service = CheckoutSnapshotServiceImpl(
        directory=directory,
        key_provider=keys,
        checkout_client=fake_client,
    )

    first = _run(
        service.store_checkout(
            signed_checkout=initial_jws,
            merchant_id="mer_croma_demo",
            transaction_id="txn_01JD42TOCTOU",
            session=db_session,
        )
    )
    refetched = _run(service.refetch_checkout(first.checkout_id, session=db_session))

    assert fake_client.calls == [("mer_croma_demo", first.checkout_id)]
    assert refetched.snapshot_id != first.snapshot_id
    assert refetched.amount_minor == 8999900
    assert refetched.checkout_hash != first.checkout_hash

    rows = db_session.execute(select(CheckoutSnapshotModel)).scalars().all()
    assert len(rows) == 2

    with pytest.raises(CheckoutNotFoundError):
        _run(service.refetch_checkout("co_missing", session=db_session))


def test_checkout_snapshot_http_endpoints(db_session, directory):
    priv, jwk = _generate_ed25519_keypair("mk_croma_01")
    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): jwk})

    initial_payload = _sample_checkout_payload(total_minor=7649900)
    initial_jws = _sign_checkout_jws(initial_payload, priv, kid="mk_croma_01")
    refetched_payload = _sample_checkout_payload(total_minor=7649900)
    refetched_jws = _sign_checkout_jws(refetched_payload, priv, kid="mk_croma_01")

    service = CheckoutSnapshotServiceImpl(
        directory=directory,
        key_provider=keys,
        checkout_client=_FakeMerchantCheckoutClient([refetched_jws]),
    )

    app = FastAPI()
    app.include_router(checkouts_router)
    app.dependency_overrides[get_checkout_service] = lambda: service
    app.dependency_overrides[get_db_session] = lambda: db_session

    client = TestClient(app)

    create_resp = client.post(
        "/v1/checkouts/snapshots",
        json={
            "signed_checkout": initial_jws,
            "merchant_id": "mer_croma_demo",
            "transaction_id": "txn_01JD42HTTP",
        },
        headers={"X-Request-ID": "req_test_001"},
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["checkout_id"] == initial_payload["checkout_id"]
    assert created["checkout_hash"] == hashing.digest(initial_payload)
    assert created["merchant_signature_valid"] is True

    get_resp = client.get(f"/v1/checkouts/snapshots/{initial_payload['checkout_id']}")
    assert get_resp.status_code == 200
    assert get_resp.json()["snapshot_id"] == created["snapshot_id"]

    refetch_resp = client.post(
        f"/v1/checkouts/snapshots/{initial_payload['checkout_id']}/refetch"
    )
    assert refetch_resp.status_code == 200
    assert refetch_resp.json()["snapshot_id"] != created["snapshot_id"]

    missing_resp = client.get("/v1/checkouts/snapshots/co_does_not_exist")
    assert missing_resp.status_code == 404
    assert missing_resp.json()["error"]["code"] == "CHECKOUT_NOT_FOUND"

    # Bad signature returns 422 with standard error envelope
    bad_b64 = b64url_decode(initial_jws.split(".")[2])
    corrupted_sig = b64url_encode(bytes([bad_b64[0] ^ 0xFF]) + bad_b64[1:])
    p0, p1, _ = initial_jws.split(".")
    bad_resp = client.post(
        "/v1/checkouts/snapshots",
        json={
            "signed_checkout": f"{p0}.{p1}.{corrupted_sig}",
            "merchant_id": "mer_croma_demo",
            "transaction_id": "txn_01JD42HTTPBAD",
        },
    )
    assert bad_resp.status_code == 422
    assert bad_resp.json()["error"]["code"] == "CHECKOUT_SIGNATURE_INVALID"
