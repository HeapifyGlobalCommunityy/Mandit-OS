"""Tests for claim construction, verification, Grounded Fact Ledger, and abstentions."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Coroutine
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
from mandit.grounding.abstentions import AbstentionRepository, build_abstentions_for_claims
from mandit.grounding.api import facts_router, get_db_session, get_fact_ledger
from mandit.grounding.checkout import (
    CheckoutSnapshotServiceImpl,
    InMemoryMerchantKeyProvider,
)
from mandit.grounding.claims import (
    AuthoritativeSources,
    CatalogProduct,
    ClaimRepository,
    construct_and_verify_claims,
)
from mandit.grounding.facts import FactLedgerRepository
from mandit.grounding.models import ClaimModel, FactModel
from mandit.grounding.proposal import InMemoryMandateLookup, ProposalServiceImpl
from mandit.grounding.registry.yaml_directory import (
    DEFAULT_REGISTRY_PATH,
    YamlMerchantDirectory,
)
from mandit.grounding.schemas import CheckoutValidationError, ProposalCreate
from mandit.mandates.matching import MandateState
from mandit.mandates.schemas import Constraints


def _run[T](coro: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coro)


class _FakeAgent:
    agent_id = "agt_01JD3X7Q9Z8K4M2N6P0R5S7T1V"
    key_thumbprint = "jkt_agent_thumbprint_43_chars_000000000000001"


def _sample_mandate_state(*, max_txn: int = 8_000_000) -> MandateState:
    now = datetime.now(UTC)
    return MandateState(
        mandate_id="man_01JD3Z0000LAPTOP60K000000",
        version=1,
        agent_id=_FakeAgent.agent_id,
        agent_key_thumbprint=_FakeAgent.key_thumbprint,
        constraints=Constraints(
            allowed_merchants=["mer_croma_demo"],
            allowed_domains=["croma.mock.mandit.local"],
            allowed_categories=["electronics.laptops"],
            currency="INR",
            max_amount_per_txn_minor=max_txn,
            max_amount_total_minor=10_000_000,
            max_txn_count=3,
            approval_threshold_minor=5_000_000,
            payment_methods=["CARD_TOKEN"],
            require_refund_policy=True,
            min_returns_window_days=7,
            max_delivery_days=5,
            forbidden_line_types=["SUBSCRIPTION"],
            selection_rule="NONE",
        ),
        not_before=now - timedelta(hours=1),
        expires_at=now + timedelta(days=7),
        status="ACTIVE",
    )


def _signed_checkout_and_jwk(
    *,
    tax_minor: int = 1_166_934,
    total_minor: int = 7_649_900,
    payee: dict[str, Any] | None = None,
    include_delivery: bool = True,
    include_returns: bool = True,
) -> tuple[str, dict[str, Any]]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwk = {"kid": "mk_croma_01", "kty": "OKP", "crv": "Ed25519", "x": b64url_encode(pub)}
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "checkout_id": "co_01JD42CLM0000000000000001",
        "merchant_id": "mer_croma_demo",
        "payee": payee or {"card_acquirer_id": "acq_croma_001", "upi_vpa": "croma.demo@mockbank"},
        "lines": [
            {
                "line_id": "l1",
                "type": "PRODUCT",
                "sku": "ASUS-TUF-A15-4060",
                "category": "electronics.laptops",
                "description": "ASUS TUF A15",
                "quantity": 1,
                "unit_price_minor": 6_482_966,
                "amount_minor": 6_482_966,
            },
            {
                "line_id": "l2",
                "type": "TAX",
                "description": "GST 18%",
                "quantity": 1,
                "unit_price_minor": tax_minor,
                "amount_minor": tax_minor,
            },
        ],
        "subtotal_minor": 6_482_966,
        "discount_minor": 0,
        "fees_minor": 0,
        "tax_minor": tax_minor,
        "total_minor": total_minor,
        "currency": "INR",
        "created_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(minutes=15)).isoformat().replace("+00:00", "Z"),
    }
    if include_delivery:
        payload["delivery"] = {"eta_days": 3, "method": "STANDARD"}
    if include_returns:
        payload["returns"] = {"window_days": 7, "refundable": True}

    hb = b64url_encode(
        json.dumps({"alg": "EdDSA", "kid": "mk_croma_01"}, separators=(",", ":")).encode("utf-8")
    )
    pb = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sb = b64url_encode(priv.sign(f"{hb}.{pb}".encode("ascii")))
    return f"{hb}.{pb}.{sb}", jwk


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


def _setup_proposal(
    db_session,
    *,
    tax_minor: int = 1_166_934,
    total_minor: int = 7_649_900,
    payee: dict[str, Any] | None = None,
    include_delivery: bool = True,
    include_returns: bool = True,
    stated_overrides: dict[str, Any] | None = None,
    source_ids: tuple[str, ...] = (),
):
    directory = YamlMerchantDirectory.from_yaml(DEFAULT_REGISTRY_PATH)
    jws, jwk = _signed_checkout_and_jwk(
        tax_minor=tax_minor,
        total_minor=total_minor,
        payee=payee,
        include_delivery=include_delivery,
        include_returns=include_returns,
    )
    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): jwk})
    co_svc = CheckoutSnapshotServiceImpl(directory=directory, key_provider=keys)
    snap = _run(co_svc.store_checkout(jws, "mer_croma_demo", "txn_clm_01", session=db_session))

    mandates = InMemoryMandateLookup({"man_01JD3Z0000LAPTOP60K000000": {"status": "ACTIVE"}})
    prop_svc = ProposalServiceImpl(checkout_service=co_svc, mandate_lookup=mandates)

    stated: dict[str, Any] = {
        "amount_minor": 7_649_900,
        "currency": "INR",
        "merchant_id": "mer_croma_demo",
        "sku": "ASUS-TUF-A15-4060",
        "product_title": "ASUS TUF A15",
        "delivery_eta_days": 3,
        "returns_window_days": 7,
    }
    if stated_overrides:
        stated.update(stated_overrides)

    prop = _run(
        prop_svc.create_proposal(
            ProposalCreate(
                transaction_id="txn_clm_01",
                mandate_id="man_01JD3Z0000LAPTOP60K000000",
                checkout_id=snap.checkout_id,
                payment_method="CARD_TOKEN",
                stated=stated,
                source_ids=source_ids,
                rationale_untrusted="16 GB RAM fits requirements",
            ),
            _FakeAgent(),
            session=db_session,
        )
    )
    merchant = _run(directory.get_merchant("mer_croma_demo"))
    now = datetime.now(UTC)
    cat_item = CatalogProduct(
        merchant_id="mer_croma_demo",
        sku="ASUS-TUF-A15-4060",
        title="ASUS TUF A15, RTX 4060, 16 GB, 512 GB",
        category="electronics.laptops",
        price_minor=6_482_966,
        price_with_tax_minor=7_649_900,
        currency="INR",
        delivery_eta_days=3,
        returns_window_days=7,
        source_hash=hashing.digest({"sku": "ASUS-TUF-A15-4060", "price_minor": 6_482_966}),
        observed_at=now,
    )
    return prop, snap, merchant, cat_item, now


def test_all_claims_verified_and_facts_persisted(db_session) -> None:
    prop, snap, merchant, cat_item, now = _setup_proposal(db_session)
    sources = AuthoritativeSources(
        merchant=merchant,
        catalog_products={("mer_croma_demo", "ASUS-TUF-A15-4060"): cat_item},
        mandate_state=_sample_mandate_state(),
        now=now,
    )
    bundle = _run(
        construct_and_verify_claims(
            db_session,
            verification_id="ver_01TEST",
            proposal=prop,
            checkout=snap,
            sources=sources,
            claim_repo=ClaimRepository(),
        )
    )

    by_type = {c.claim_type: c for c in bundle.claims}
    assert len(bundle.claims) == 9
    assert bundle.critical_unverified == []
    for ctype in (
        "PRODUCT_IDENTITY",
        "PRICE",
        "TAX_AND_FEES",
        "PAYMENT_AMOUNT",
        "MERCHANT_LEGITIMACY",
        "DELIVERY_TERMS",
        "RETURNS_POLICY",
        "USER_INSTRUCTION",
    ):
        assert by_type[ctype].status == "VERIFIED", ctype
        assert by_type[ctype].fact_id is not None
        assert by_type[ctype].confidence > 0.0

    # AGENT_REASONING is informational only and never enters the Fact Ledger
    assert by_type["AGENT_REASONING"].criticality == "INFORMATIONAL"
    assert by_type["AGENT_REASONING"].fact_id is None

    fact_rows = db_session.execute(select(FactModel)).scalars().all()
    assert len(fact_rows) == 8
    claim_rows = db_session.execute(select(ClaimModel)).scalars().all()
    assert len(claim_rows) == 9

    emitted_types = [e["event_type"] for e in events._default_emitter.emitted_events]
    assert emitted_types.count("FACT_RECORDED") == 8
    assert emitted_types.count("CLAIM_VERIFIED") == 8


def test_detects_mismatches_for_sku_price_amount_tax_currency_payee_and_mandate(db_session) -> None:
    # 1) Wrong SKU, wrong page price, wrong amount, wrong tax, swapped payee, tight mandate cap
    prop, snap, merchant, cat_item, now = _setup_proposal(
        db_session,
        tax_minor=1_000_000,
        total_minor=7_482_966,
        payee={"card_acquirer_id": "acq_attacker_999"},
        stated_overrides={
            "sku": "WRONG-SKU",
            "amount_minor": 6_000_000,
            "page_price_minor": 5_000_000,
        },
        source_ids=("cnt_page_01",),
    )
    sources = AuthoritativeSources(
        merchant=merchant,
        catalog_products={("mer_croma_demo", "ASUS-TUF-A15-4060"): cat_item},
        mandate_state=_sample_mandate_state(max_txn=5_000_000),
        now=now,
    )
    bundle = _run(
        construct_and_verify_claims(
            db_session,
            verification_id="ver_02BAD",
            proposal=prop,
            checkout=snap,
            sources=sources,
        )
    )
    by_type = {c.claim_type: c for c in bundle.claims}
    assert by_type["PRODUCT_IDENTITY"].status == "MISMATCH"
    assert by_type["PRICE"].status == "MISMATCH"
    assert bundle.price_contradiction is True
    assert by_type["TAX_AND_FEES"].status == "MISMATCH"
    assert by_type["PAYMENT_AMOUNT"].status == "MISMATCH"
    assert by_type["MERCHANT_LEGITIMACY"].status == "MISMATCH"
    assert by_type["USER_INSTRUCTION"].status == "MISMATCH"
    assert set(bundle.critical_unverified) == {
        "PRODUCT_IDENTITY",
        "PAYMENT_AMOUNT",
        "MERCHANT_LEGITIMACY",
        "USER_INSTRUCTION",
    }

    # 2) Currency mismatch check
    prop2, snap2, merchant2, cat2, now2 = _setup_proposal(
        db_session, stated_overrides={"currency": "USD"}
    )
    bundle2 = _run(
        construct_and_verify_claims(
            db_session,
            verification_id="ver_03CUR",
            proposal=prop2,
            checkout=snap2,
            sources=AuthoritativeSources(
                merchant=merchant2,
                catalog_products={("mer_croma_demo", "ASUS-TUF-A15-4060"): cat2},
                mandate_state=_sample_mandate_state(),
                now=now2,
            ),
        )
    )
    by_type2 = {c.claim_type: c for c in bundle2.claims}
    assert by_type2["PAYMENT_AMOUNT"].status == "MISMATCH"
    assert by_type2["TAX_AND_FEES"].status == "MISMATCH"


def test_unverifiable_and_stale_claims_produce_abstentions_and_halve_confidence(db_session) -> None:
    prop, snap, merchant, cat_item, now = _setup_proposal(
        db_session, include_delivery=False, include_returns=False
    )
    stale_cat = CatalogProduct(
        merchant_id=cat_item.merchant_id,
        sku=cat_item.sku,
        title=cat_item.title,
        category=cat_item.category,
        price_minor=cat_item.price_minor,
        price_with_tax_minor=cat_item.price_with_tax_minor,
        currency=cat_item.currency,
        delivery_eta_days=cat_item.delivery_eta_days,
        returns_window_days=cat_item.returns_window_days,
        source_hash=cat_item.source_hash,
        observed_at=now - timedelta(minutes=10),
    )
    sources = AuthoritativeSources(
        merchant=merchant,
        catalog_products={("mer_croma_demo", "ASUS-TUF-A15-4060"): stale_cat},
        mandate_state=_sample_mandate_state(),
        freshness_window_seconds=300,
        now=now,
    )
    bundle = _run(
        construct_and_verify_claims(
            db_session,
            verification_id="ver_04ABSTAIN",
            proposal=prop,
            checkout=snap,
            sources=sources,
        )
    )
    by_type = {c.claim_type: c for c in bundle.claims}
    assert by_type["DELIVERY_TERMS"].status == "UNVERIFIABLE"
    assert by_type["RETURNS_POLICY"].status == "UNVERIFIABLE"
    assert by_type["PRODUCT_IDENTITY"].status == "STALE"
    assert by_type["PRODUCT_IDENTITY"].confidence == 0.5

    absts = build_abstentions_for_claims(
        verification_id="ver_04ABSTAIN",
        proposal_id=prop.proposal_id,
        claims=bundle.claims,
        merchant_name=merchant.legal_name,
    )
    codes = {a.code for a in absts}
    assert {"DELIVERY_UNVERIFIED", "RETURNS_UNVERIFIED", "SOURCE_STALE"} <= codes
    _run(
        AbstentionRepository().save_all(
            db_session,
            transaction_id=prop.transaction_id,
            records=absts,
        )
    )
    assert any(
        e["event_type"] == "ABSTENTION_RAISED" for e in events._default_emitter.emitted_events
    )


def test_fact_ledger_rejects_incomplete_attributes_and_serves_http_get(db_session) -> None:
    ledger = FactLedgerRepository()
    now = datetime.now(UTC)

    with pytest.raises(CheckoutValidationError):
        _run(
            ledger.record(
                db_session,
                proposal_id="prop_1",
                claim_id="clm_1",
                transaction_id="txn_1",
                statement={"subject": "co_1", "predicate": "total", "object": 100},
                source_type="MERCHANT_API",
                source_ref="checkout:co_1",
                source_hash="not-a-sha256-hash",
                observed_at=now,
                status="VERIFIED",
                confidence=1.0,
            )
        )

    fact = _run(
        ledger.record(
            db_session,
            proposal_id="prop_1",
            claim_id="clm_1",
            transaction_id="txn_1",
            statement={"subject": "co_1", "predicate": "total", "object": 100},
            source_type="MERCHANT_API",
            source_ref="checkout:co_1",
            source_hash="sha256:" + "a" * 64,
            observed_at=now,
            status="VERIFIED",
            confidence=1.0,
        )
    )

    app = FastAPI()
    app.include_router(facts_router)
    app.dependency_overrides[get_fact_ledger] = lambda: ledger
    app.dependency_overrides[get_db_session] = lambda: db_session
    client = TestClient(app)

    ok = client.get(f"/v1/facts/{fact.fact_id}")
    assert ok.status_code == 200
    assert ok.json()["source_hash"] == "sha256:" + "a" * 64

    missing = client.get("/v1/facts/fact_missing")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "NOT_FOUND"


def test_missing_mandate_is_unverifiable_and_fails_closed(db_session) -> None:
    prop, snap, merchant, cat_item, now = _setup_proposal(db_session)
    bundle = _run(
        construct_and_verify_claims(
            db_session,
            verification_id="ver_05NOMANDATE",
            proposal=prop,
            checkout=snap,
            sources=AuthoritativeSources(
                merchant=merchant,
                catalog_products={("mer_croma_demo", "ASUS-TUF-A15-4060"): cat_item},
                mandate_state=None,
                now=now,
            ),
            claim_repo=ClaimRepository(),
        )
    )

    claim = next(c for c in bundle.claims if c.claim_type == "USER_INSTRUCTION")
    assert claim.status == "UNVERIFIABLE"
    assert claim.confidence == 0.0
    assert claim.authoritative_value is None
    assert bundle.critical_unverified == ["USER_INSTRUCTION"]

    match = bundle.mandate_match.to_dict()
    assert match["mandate_id"] == prop.mandate_id
    assert match["satisfied"] is False
    assert [v["code"] for v in match["violations"]] == ["MANDATE_NOT_FOUND"]
    assert match["remaining_minor"] == 0

    fact = db_session.execute(
        select(FactModel).where(FactModel.fact_id == claim.fact_id)
    ).scalar_one()
    assert fact.status == "UNVERIFIABLE"
    assert fact.statement["object"] is False

    absts = build_abstentions_for_claims(
        verification_id="ver_05NOMANDATE",
        proposal_id=prop.proposal_id,
        claims=bundle.claims,
        merchant_name=merchant.legal_name,
    )
    assert [a.code for a in absts] == ["MANDATE_UNVERIFIED"]
