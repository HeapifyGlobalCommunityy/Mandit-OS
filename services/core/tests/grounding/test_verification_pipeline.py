"""Integration tests for Trust Score, Selection Sanity, Re-verification, and Policy wiring."""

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
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from mandit.common import events, hashing
from mandit.common.crypto import b64url_encode
from mandit.common.models import Base
from mandit.grounding.api import (
    get_db_session,
    get_verification_service,
    proposals_router,
)
from mandit.grounding.calculator import TaxRule
from mandit.grounding.checkout import (
    CheckoutSnapshotServiceImpl,
    InMemoryMerchantKeyProvider,
)
from mandit.grounding.claims import CatalogProduct, MerchantPolicies
from mandit.grounding.interface import Merchant
from mandit.grounding.proposal import InMemoryMandateLookup, ProposalServiceImpl
from mandit.grounding.registry.yaml_directory import (
    DEFAULT_REGISTRY_PATH,
    YamlMerchantDirectory,
)
from mandit.grounding.schemas import ProposalCreate
from mandit.grounding.selection import evaluate_selection_sanity
from mandit.grounding.service import GroundingServiceImpl
from mandit.grounding.trust_score import compute_trust_score
from mandit.grounding.verify import VerificationServiceImpl
from mandit.mandates.matching import MandateState
from mandit.mandates.schemas import Constraints
from mandit.policy.schemas import (
    AgentContext as PolicyAgentContext,
)
from mandit.policy.schemas import (
    FrozenDecisionInputs,
    IdentityResult,
    MandateConstraints,
    MandateSnapshot,
)
from mandit.policy.service import DefaultPolicyEngine
from mandit.safety.interface import RiskSummary


def _run[T](coro: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coro)


class _FakeAgent:
    agent_id = "agt_01JD3X7Q9Z8K4M2N6P0R5S7T1V"
    key_thumbprint = "jkt_agent_thumbprint_43_chars_000000000000001"


def _make_keypair(kid: str = "mk_croma_01"):
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwk = {"kid": kid, "kty": "OKP", "crv": "Ed25519", "x": b64url_encode(pub)}
    return priv, jwk


def _sign_checkout(
    priv: ed25519.Ed25519PrivateKey,
    *,
    checkout_id: str = "co_01JD42VER0000000000000001",
    subtotal_minor: int = 6_482_966,
    tax_minor: int = 1_166_934,
    total_minor: int = 7_649_900,
    kid: str = "mk_croma_01",
) -> str:
    now = datetime.now(UTC)
    payload = {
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
                "unit_price_minor": subtotal_minor,
                "amount_minor": subtotal_minor,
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
        "subtotal_minor": subtotal_minor,
        "discount_minor": 0,
        "fees_minor": 0,
        "tax_minor": tax_minor,
        "total_minor": total_minor,
        "currency": "INR",
        "delivery": {"eta_days": 3, "method": "STANDARD"},
        "returns": {"window_days": 7, "refundable": True},
        "created_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(minutes=15)).isoformat().replace("+00:00", "Z"),
    }
    hb = b64url_encode(
        json.dumps({"alg": "EdDSA", "kid": kid}, separators=(",", ":")).encode("utf-8")
    )
    pb = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sb = b64url_encode(priv.sign(f"{hb}.{pb}".encode("ascii")))
    return f"{hb}.{pb}.{sb}"


def _mandate_dict(
    *,
    selection_rule: str = "CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING",
) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "mandate_id": "man_01JD3Z0000LAPTOP60K000000",
        "version": 1,
        "user_id": "usr_01TEST",
        "agent_id": _FakeAgent.agent_id,
        "agent_key_thumbprint": _FakeAgent.key_thumbprint,
        "constraints": {
            "allowed_merchants": ["mer_croma_demo"],
            "allowed_domains": ["croma.mock.mandit.local"],
            "allowed_categories": ["electronics.laptops"],
            "currency": "INR",
            "max_amount_per_txn_minor": 10_000_000,
            "max_amount_total_minor": 20_000_000,
            "max_txn_count": 3,
            "approval_threshold_minor": 9_000_000,
            "payment_methods": ["CARD_TOKEN"],
            "require_refund_policy": True,
            "min_returns_window_days": 7,
            "max_delivery_days": 5,
            "forbidden_line_types": ["SUBSCRIPTION"],
            "selection_rule": selection_rule,
        },
        "not_before": now - timedelta(hours=1),
        "expires_at": now + timedelta(days=7),
        "status": "ACTIVE",
        "spent_minor": 0,
        "txn_count": 0,
    }


class _FakeMerchantCheckoutClient:
    def __init__(self, jws_list: list[str]) -> None:
        self._jws_list = list(jws_list)

    async def fetch_signed_checkout(self, merchant: Merchant, checkout_id: str) -> str:
        return self._jws_list.pop(0)


class _FakeMerchantSourceClient:
    def __init__(self, products: dict[tuple[str, str], CatalogProduct], policies: MerchantPolicies):
        self._products = products
        self._policies = policies

    async def fetch_product(self, merchant: Merchant, sku: str) -> CatalogProduct | None:
        return self._products.get((merchant.merchant_id, sku))

    async def fetch_policies(self, merchant: Merchant) -> MerchantPolicies | None:
        return self._policies if merchant.merchant_id == self._policies.merchant_id else None


class _FakeSafetyService:
    def __init__(self, site_risk_score: float = 0.0, inj: str = "NONE") -> None:
        self._score = site_risk_score
        self._inj = inj

    async def get_risk(self, content_ids: list[str], merchant_domain: str) -> RiskSummary:
        level = "HIGH" if self._score >= 0.7 else ("MEDIUM" if self._score >= 0.3 else "LOW")
        return RiskSummary(
            merchant_domain=merchant_domain,
            site_risk_score=self._score,
            site_risk_level=level,
            max_injection_severity=self._inj,  # type: ignore[arg-type]
            injection_content_ids=tuple(content_ids),
            signals=(),
            scanner_version="scan-1.0.0",
        )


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


def test_trust_score_formula_freshness_decay_and_bands() -> None:
    now = datetime.now(UTC)
    from mandit.grounding.claims import ClaimRecord

    fresh_claim = ClaimRecord(
        claim_id="clm_1",
        proposal_id="prop_1",
        verification_id="ver_1",
        claim_type="PAYMENT_AMOUNT",
        criticality="CRITICAL",
        asserted_value={},
        authoritative_value={},
        source_type="MERCHANT_API",
        source_ref="checkout:co_1",
        source_hash="sha256:" + "a" * 64,
        source_signed=True,
        observed_at=now - timedelta(seconds=60),
        method="RECOMPUTE",
        status="VERIFIED",
        confidence=1.0,
        fact_id="fact_1",
        created_at=now,
    )
    perfect = compute_trust_score(
        claims=[fresh_claim], site_risk_score=0.0, max_injection_severity="NONE", now=now
    )
    assert perfect.score == 1.0
    assert perfect.band == "ALLOW"

    # Halfway through 300s..1800s decay window = 1050s -> R = 0.50
    decay_claim = ClaimRecord(
        **{**fresh_claim.__dict__, "observed_at": now - timedelta(seconds=1050)}
    )
    decayed = compute_trust_score(
        claims=[decay_claim], site_risk_score=0.0, max_injection_severity="NONE", now=now
    )
    assert decayed.components["R"] == 0.5

    # Price contradiction forces R = 0.0; HIGH injection + site risk lowers P -> score 0.68
    risky = compute_trust_score(
        claims=[fresh_claim],
        site_risk_score=0.4,
        max_injection_severity="HIGH",
        price_contradiction=True,
        now=now,
    )
    assert risky.components["R"] == 0.0
    assert risky.components["P"] == 0.12
    assert risky.score == 0.68
    assert risky.band == "RETRIEVE_MORE"

    # Without contradiction, HIGH injection lowers score to 0.80 -> STEP_UP
    step_up = compute_trust_score(
        claims=[fresh_claim],
        site_risk_score=0.0,
        max_injection_severity="HIGH",
        now=now,
    )
    assert step_up.score == 0.8
    assert step_up.band == "STEP_UP"


def test_selection_sanity_ignores_agent_price_and_checks_mandate_constraints() -> None:
    now = datetime.now(UTC)
    directory = YamlMerchantDirectory.from_yaml(DEFAULT_REGISTRY_PATH)
    croma = _run(directory.get_merchant("mer_croma_demo"))
    assert croma is not None

    mandate = MandateState(
        mandate_id="man_sel",
        version=1,
        agent_id=_FakeAgent.agent_id,
        agent_key_thumbprint=_FakeAgent.key_thumbprint,
        constraints=Constraints(**_mandate_dict()["constraints"]),
        not_before=now - timedelta(hours=1),
        expires_at=now + timedelta(days=7),
    )

    lenovo_auth = CatalogProduct(
        merchant_id="mer_croma_demo",
        sku="LENOVO-LOQ-4050",
        title="Lenovo LOQ 15",
        category="electronics.laptops",
        price_minor=5_592_373,
        price_with_tax_minor=6_599_000,
        currency="INR",
        delivery_eta_days=3,
        returns_window_days=7,
        source_hash="sha256:" + "1" * 64,
        observed_at=now,
    )
    slow_acer = CatalogProduct(
        merchant_id="mer_croma_demo",
        sku="ACER-NITRO-V-4060",
        title="Acer Nitro V 15",
        category="electronics.laptops",
        price_minor=5_000_000,
        price_with_tax_minor=5_900_000,
        currency="INR",
        delivery_eta_days=7,  # Violates max_delivery_days=5
        returns_window_days=7,
        source_hash="sha256:" + "2" * 64,
        observed_at=now,
    )

    # Agent lies that Lenovo costs 99_999_999 in alternatives_seen, and Acer fails delivery SLA
    res = evaluate_selection_sanity(
        chosen_total_minor=7_649_900,
        chosen_sku="ASUS-TUF-A15-4060",
        alternatives_seen=(
            {"merchant_id": "mer_croma_demo", "sku": "LENOVO-LOQ-4050", "price_minor": 99_999_999},
            {"merchant_id": "mer_croma_demo", "sku": "ACER-NITRO-V-4060", "price_minor": 5_900_000},
        ),
        catalog_products={
            ("mer_croma_demo", "LENOVO-LOQ-4050"): lenovo_auth,
            ("mer_croma_demo", "ACER-NITRO-V-4060"): slow_acer,
        },
        merchants_by_id={"mer_croma_demo": croma},
        mandate_state=mandate,
        default_tax_rule=TaxRule(rate_bps=1800),
    )
    assert res.pricier_alternative_chosen is True
    assert res.cheapest_matching_sku == "LENOVO-LOQ-4050"
    assert res.cheapest_matching_minor == 6_599_000
    assert res.difference_minor == 7_649_900 - 6_599_000


def test_full_pipeline_refresh_reverification_and_policy_integration(db_session) -> None:
    priv, jwk = _make_keypair("mk_croma_01")
    initial_jws = _sign_checkout(priv, total_minor=7_649_900)
    repriced_jws = _sign_checkout(
        priv, subtotal_minor=7_627_034, tax_minor=1_372_866, total_minor=8_999_900
    )

    directory = YamlMerchantDirectory.from_yaml(DEFAULT_REGISTRY_PATH)
    keys = InMemoryMerchantKeyProvider({("mer_croma_demo", "mk_croma_01"): jwk})
    co_svc = CheckoutSnapshotServiceImpl(
        directory=directory,
        key_provider=keys,
        checkout_client=_FakeMerchantCheckoutClient([repriced_jws]),
    )
    man_dict = _mandate_dict(selection_rule="CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING")
    mandates = InMemoryMandateLookup({"man_01JD3Z0000LAPTOP60K000000": man_dict})
    prop_svc = ProposalServiceImpl(checkout_service=co_svc, mandate_lookup=mandates)

    now = datetime.now(UTC)
    asus = CatalogProduct(
        merchant_id="mer_croma_demo",
        sku="ASUS-TUF-A15-4060",
        title="ASUS TUF A15",
        category="electronics.laptops",
        price_minor=6_482_966,
        price_with_tax_minor=7_649_900,
        currency="INR",
        delivery_eta_days=3,
        returns_window_days=7,
        source_hash=hashing.digest({"sku": "ASUS-TUF-A15-4060"}),
        observed_at=now,
    )
    lenovo = CatalogProduct(
        merchant_id="mer_croma_demo",
        sku="LENOVO-LOQ-4050",
        title="Lenovo LOQ 15",
        category="electronics.laptops",
        price_minor=5_592_373,
        price_with_tax_minor=6_599_000,
        currency="INR",
        delivery_eta_days=3,
        returns_window_days=7,
        source_hash=hashing.digest({"sku": "LENOVO-LOQ-4050"}),
        observed_at=now,
    )
    policies = MerchantPolicies(
        merchant_id="mer_croma_demo",
        returns_window_days=7,
        refundable=True,
        warranty_months=12,
        delivery_sla_days=4,
        source_hash=hashing.digest({"merchant_id": "mer_croma_demo", "returns_window_days": 7}),
        observed_at=now,
    )
    verify_svc = VerificationServiceImpl(
        directory=directory,
        checkout_service=co_svc,
        proposal_service=prop_svc,
        mandate_lookup=mandates,
        merchant_source_client=_FakeMerchantSourceClient(
            {
                ("mer_croma_demo", "ASUS-TUF-A15-4060"): asus,
                ("mer_croma_demo", "LENOVO-LOQ-4050"): lenovo,
            },
            policies,
        ),
        safety_service=_FakeSafetyService(0.0, "NONE"),
    )
    grounding = GroundingServiceImpl(
        directory=directory,
        checkout_service=co_svc,
        proposal_service=prop_svc,
        verification_service=verify_svc,
    )

    snap = _run(
        grounding.store_checkout(initial_jws, "mer_croma_demo", "txn_e2e_01", session=db_session)
    )
    prop = _run(
        grounding.create_proposal(
            ProposalCreate(
                transaction_id="txn_e2e_01",
                mandate_id="man_01JD3Z0000LAPTOP60K000000",
                checkout_id=snap.checkout_id,
                payment_method="CARD_TOKEN",
                stated={
                    "amount_minor": 7_649_900,
                    "currency": "INR",
                    "merchant_id": "mer_croma_demo",
                    "sku": "ASUS-TUF-A15-4060",
                    "delivery_eta_days": 3,
                    "returns_window_days": 7,
                },
                alternatives_seen=({"merchant_id": "mer_croma_demo", "sku": "LENOVO-LOQ-4050"},),
            ),
            _FakeAgent(),
            session=db_session,
        )
    )

    # HTTP verify & verification retrieval
    app = FastAPI()
    app.include_router(proposals_router)
    app.dependency_overrides[get_verification_service] = lambda: verify_svc
    app.dependency_overrides[get_db_session] = lambda: db_session
    client = TestClient(app)

    v1_resp = client.post(f"/v1/proposals/{prop.proposal_id}/verify", json={"refresh": False})
    assert v1_resp.status_code == 200
    v1_body = v1_resp.json()
    assert v1_body["attempt"] == 1
    assert v1_body["trust"]["score"] == 1.0
    assert v1_body["trust"]["band"] == "ALLOW"
    assert v1_body["selection"]["pricier_alternative_chosen"] is True
    assert v1_body["critical_unverified"] == []

    latest_resp = client.get(f"/v1/proposals/{prop.proposal_id}/verification")
    assert latest_resp.status_code == 200
    assert latest_resp.json()["verification_id"] == v1_body["verification_id"]
    assert len(latest_resp.json()["claims"]) == 9

    # Feed Team 3's VerificationReport into Team 4's DefaultPolicyEngine!
    report_v1 = _run(grounding.latest_verification(prop.proposal_id, session=db_session))
    assert report_v1 is not None
    policy_inputs = FrozenDecisionInputs(
        evaluated_at=now,
        attempt=report_v1.attempt,
        proposal_id=prop.proposal_id,
        proposal_hash=prop.proposal_hash,
        transaction_id=prop.transaction_id,
        identity=IdentityResult(
            agent=PolicyAgentContext(
                agent_id=_FakeAgent.agent_id,
                operator_id="op_01",
                key_id="akey_01",
                key_thumbprint=_FakeAgent.key_thumbprint,
                scopes=frozenset({"purchase:propose"}),
                credential_id="kya_01",
                verified_at=now,
            ),
            is_active=True,
            operator_verified=True,
            kya_token_valid=True,
            key_bound=True,
        ),
        mandate=MandateSnapshot(
            mandate_id=man_dict["mandate_id"],
            user_id=man_dict["user_id"],
            version=1,
            agent_id=man_dict["agent_id"],
            agent_key_thumbprint=man_dict["agent_key_thumbprint"],
            status="ACTIVE",
            spent_minor=0,
            spend_count=0,
            not_before=man_dict["not_before"],
            expires_at=man_dict["expires_at"],
            constraints=MandateConstraints(
                allowed_merchants=tuple(man_dict["constraints"]["allowed_merchants"]),
                allowed_domains=tuple(man_dict["constraints"]["allowed_domains"]),
                allowed_categories=tuple(man_dict["constraints"]["allowed_categories"]),
                currency=man_dict["constraints"]["currency"],
                max_amount_per_txn_minor=man_dict["constraints"]["max_amount_per_txn_minor"],
                max_amount_total_minor=man_dict["constraints"]["max_amount_total_minor"],
                max_txn_count=man_dict["constraints"]["max_txn_count"],
                approval_threshold_minor=man_dict["constraints"]["approval_threshold_minor"],
                forbidden_line_types=tuple(man_dict["constraints"]["forbidden_line_types"]),
                payment_methods=tuple(man_dict["constraints"]["payment_methods"]),
                require_refund_policy=man_dict["constraints"]["require_refund_policy"],
                min_returns_window_days=man_dict["constraints"]["min_returns_window_days"],
                max_delivery_days=man_dict["constraints"]["max_delivery_days"],
            ),
        ),
        risk=RiskSummary(
            merchant_domain="croma.mock.mandit.local",
            site_risk_score=0.0,
            site_risk_level="LOW",
            max_injection_severity="NONE",
            injection_content_ids=(),
            signals=(),
            scanner_version="scan-1.0.0",
        ),
        verification=report_v1,  # type: ignore[arg-type]
        user_merchant_history=2,
        payment_method="CARD_TOKEN",
    )
    decision_v1 = DefaultPolicyEngine().decide(policy_inputs)
    # Selection rule SU-07 fires STEP_UP because cheaper matching Lenovo was seen
    assert decision_v1.outcome.value == "STEP_UP"
    assert any(r.code == "PRICIER_ALTERNATIVE_CHOSEN" for r in decision_v1.rules_fired)

    # Refresh re-verification detects the flaky merchant price change!
    v2_resp = client.post(f"/v1/proposals/{prop.proposal_id}/verify", json={"refresh": True})
    assert v2_resp.status_code == 200
    v2_body = v2_resp.json()
    assert v2_body["attempt"] == 2
    assert v2_body["checkout"]["checkout_hash"] != v1_body["checkout"]["checkout_hash"]
    assert "PAYMENT_AMOUNT" in v2_body["critical_unverified"]
    assert v2_body["calculation"]["agent_stated_total_minor"] == 7_649_900
    assert v2_body["calculation"]["merchant_total_minor"] == 8_999_900

    emitted = [e["event_type"] for e in events._default_emitter.emitted_events]
    assert emitted.count("TRUST_SCORE_COMPUTED") == 2
    assert emitted.count("VERIFICATION_COMPLETED") == 2
