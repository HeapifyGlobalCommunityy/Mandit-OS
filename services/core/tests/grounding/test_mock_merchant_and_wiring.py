"""Tests for mock_merchant spec endpoints and checkout snapshot wiring."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any

from fastapi.testclient import TestClient
from mock_merchant.app import app as merchant_app
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from mandit.common import events
from mandit.common.models import Base
from mandit.devserver import app as devserver_app
from mandit.grounding.api import get_db_session
from mandit.grounding.checkout import (
    CheckoutSnapshotServiceImpl,
    InMemoryMerchantKeyProvider,
)
from mandit.grounding.registry.yaml_directory import (
    DEFAULT_REGISTRY_PATH,
    YamlMerchantDirectory,
)


def _run[T](coro: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coro)


def test_devserver_mounts_checkout_snapshot_routes() -> None:
    events.clear()
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    devserver_app.dependency_overrides[get_db_session] = lambda: session
    try:
        client = TestClient(devserver_app)

        merchant_resp = client.get("/v1/merchants/mer_croma_demo")
        assert merchant_resp.status_code == 200
        assert merchant_resp.json()["merchant_id"] == "mer_croma_demo"

        get_missing = client.get("/v1/checkouts/snapshots/co_missing")
        assert get_missing.status_code == 404
        assert get_missing.json()["error"]["code"] == "CHECKOUT_NOT_FOUND"

        bad_create = client.post(
            "/v1/checkouts/snapshots",
            json={
                "signed_checkout": "bad",
                "merchant_id": "mer_croma_demo",
                "transaction_id": "txn_01JD42WIRING",
            },
        )
        assert bad_create.status_code == 422
        assert bad_create.json()["error"]["code"] == "CHECKOUT_SIGNATURE_INVALID"

        refetch_missing = client.post("/v1/checkouts/snapshots/co_missing/refetch")
        assert refetch_missing.status_code == 404
        assert refetch_missing.json()["error"]["code"] == "CHECKOUT_NOT_FOUND"
    finally:
        devserver_app.dependency_overrides.clear()
        session.close()
        events.clear()


def test_mock_merchant_policies_and_checkout_formats() -> None:
    client = TestClient(merchant_app)

    keys_resp = client.get("/merchants/mer_croma_demo/.well-known/merchant-keys.json")
    assert keys_resp.status_code == 200
    keys = keys_resp.json()["keys"]
    assert len(keys) == 1
    jwk = keys[0]

    pol_resp = client.get("/merchants/mer_croma_demo/v1/policies")
    assert pol_resp.status_code == 200
    pol = pol_resp.json()
    assert pol["merchant_id"] == "mer_croma_demo"
    assert pol["returns_window_days"] == 7
    assert pol["refundable"] is True
    assert pol["warranty_months"] == 12
    assert pol["delivery_sla_days"] >= 3
    assert pol["jws"].count(".") == 2

    body = {
        "items": [{"sku": "ASUS-TUF-A15-4060", "quantity": 1}],
        "ship_to": {"pincode": "400001"},
        "payment_method": "CARD_TOKEN",
    }

    # Default JSON response keeps demo-agent compatibility
    json_resp = client.post("/merchants/mer_croma_demo/v1/checkouts", json=body)
    assert json_resp.status_code == 201
    json_data = json_resp.json()
    assert json_data["checkout_id"].startswith("co_")
    assert json_data["jws"].count(".") == 2

    # application/jose returns compact JWS directly per modules/03 section 4.2
    jose_resp = client.post(
        "/merchants/mer_croma_demo/v1/checkouts",
        json=body,
        headers={"Accept": "application/jose"},
    )
    assert jose_resp.status_code == 201
    compact_jws = jose_resp.text.strip()
    assert compact_jws.count(".") == 2

    # Store and verify the mock_merchant compact JWS inside Grounding CheckoutSnapshotServiceImpl
    events.clear()
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        directory = YamlMerchantDirectory.from_yaml(DEFAULT_REGISTRY_PATH)
        key_provider = InMemoryMerchantKeyProvider({("mer_croma_demo", jwk["kid"]): jwk})
        service = CheckoutSnapshotServiceImpl(directory=directory, key_provider=key_provider)
        snap = _run(
            service.store_checkout(
                signed_checkout=compact_jws,
                merchant_id="mer_croma_demo",
                transaction_id="txn_01JD42MOCK",
                session=session,
            )
        )
        assert snap.total_minor == snap.amount_minor == 7649900
        assert len(snap.lines) >= 2
        assert snap.delivery["eta_days"] == 3
        assert snap.returns["window_days"] == 7

        get_jose = client.get(
            f"/merchants/mer_croma_demo/v1/checkouts/{snap.checkout_id}",
            headers={"Accept": "application/jose"},
        )
        assert get_jose.status_code == 200
        assert get_jose.text.strip() == compact_jws
    finally:
        session.close()
        events.clear()
