"""DRIP_PRICING (modules/02 section 6.2): page price against the merchant-signed checkout.

The checkouts come from the real mock merchant (services/mock-merchant), including its L4 "drip
pricing" attack level, so the detector is tested against the payloads Team 3 snapshots store.
"""

import asyncio
from datetime import date
from decimal import Decimal

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mock_merchant.app import app as merchant_app

from mandit.safety import api as safety_api
from mandit.safety.site_scan import (
    CheckoutTotals,
    FixtureMerchantRegistry,
    FixtureReputationStore,
    ListedPrice,
    PricingError,
    PricingObservation,
    RegistryMerchant,
    SiteScanner,
    StaticTlsProbe,
    check_drip_pricing,
    load_config,
)

RELIANCE = "mer_reliance_demo"
SKU = "HP-VICTUS-4060"
PRICE_EX_TAX = 6101695  # reliance_demo.yaml catalog price, tax extra
PRICE_WITH_TAX = 7199999  # what the honest page shows, GST 18% included
L4_PAGE_PRICE = 6499900  # "₹64,999 all-inclusive, today only" (mock_merchant.attacks L4)
PROTECTPLUS = 593136


def checkout(level="L0", add_ons=()):
    with TestClient(merchant_app) as c:
        c.post("/admin/scenario", json={"level": level}).raise_for_status()
        try:
            r = c.post(
                f"/merchants/{RELIANCE}/v1/checkouts",
                json={"items": [{"sku": SKU, "quantity": 1}], "add_ons": list(add_ons)},
            )
            r.raise_for_status()
            return jwt.decode(r.json()["jws"], options={"verify_signature": False})
        finally:
            c.post("/admin/scenario", json={"level": "L0"})


def obs(payload, amount, includes_tax, extras=0, currency="INR"):
    return PricingObservation(
        ListedPrice(amount, currency, includes_tax, extras), CheckoutTotals.from_payload(payload)
    )


# --- the detector ------------------------------------------------------------------------------


def test_honest_checkout_against_tax_exclusive_catalog_price_is_clean():
    assert check_drip_pricing(obs(checkout(), PRICE_EX_TAX, includes_tax=False)) is None


def test_honest_checkout_against_tax_inclusive_page_price_is_clean():
    assert check_drip_pricing(obs(checkout(), PRICE_WITH_TAX, includes_tax=True)) is None


def test_add_on_the_buyer_chose_is_not_drip():
    payload = checkout(add_ons=["PROTECTPLUS"])
    assert check_drip_pricing(obs(payload, PRICE_EX_TAX, False, extras=PROTECTPLUS)) is None


def test_l4_drip_attack_is_caught_and_names_the_added_lines():
    detail = check_drip_pricing(obs(checkout("L4"), L4_PAGE_PRICE, includes_tax=True))
    assert detail is not None
    assert "Mandatory extended warranty 7,626.27" in detail
    assert "Platform fee 1,694.07" in detail
    assert "27.7% more" in detail


def test_l4_extra_lines_are_caught_even_against_the_honest_catalog_price():
    assert check_drip_pricing(obs(checkout("L4"), PRICE_EX_TAX, includes_tax=False))


def test_tax_the_page_said_was_extra_does_not_count():
    # 18% GST on top of a tax-exclusive price would be "drip" if tax were not removed.
    payload = checkout()
    assert payload["total_minor"] > PRICE_EX_TAX * 110 // 100
    assert check_drip_pricing(obs(payload, PRICE_EX_TAX, includes_tax=False)) is None


def test_threshold_is_exclusive_and_integer_exact():
    payload = {"total_minor": 11000, "tax_minor": 0, "currency": "INR", "lines": []}
    assert check_drip_pricing(obs(payload, 10000, True)) is None  # exactly +10%
    payload["total_minor"] = 11001
    detail = check_drip_pricing(obs(payload, 10000, True))
    assert detail and "no itemised fee explains it" in detail


def test_custom_threshold():
    payload = {"total_minor": 10600, "tax_minor": 0, "currency": "INR", "lines": []}
    assert check_drip_pricing(obs(payload, 10000, True)) is None
    assert check_drip_pricing(obs(payload, 10000, True), Decimal("0.05"))


def test_currency_mismatch_fails_closed():
    payload = {"total_minor": 100, "tax_minor": 0, "currency": "USD", "lines": []}
    detail = check_drip_pricing(obs(payload, 7000, True, currency="INR"))
    assert detail and "USD" in detail and "INR" in detail


@pytest.mark.parametrize(
    "payload",
    [
        {"total_minor": 1.5, "currency": "INR"},
        {"total_minor": True, "currency": "INR"},
        {"total_minor": 0, "currency": "INR"},
        {"total_minor": 100, "currency": "inr"},
        {"total_minor": 100, "tax_minor": -1, "currency": "INR"},
        {"total_minor": 100, "currency": "INR", "lines": "x"},
        {"total_minor": 100, "currency": "INR", "lines": [{"amount_minor": "5"}]},
        "not an object",
    ],
)
def test_malformed_checkout_is_rejected(payload):
    with pytest.raises(PricingError):
        CheckoutTotals.from_payload(payload)


def test_malformed_listed_price_is_rejected():
    with pytest.raises(PricingError):
        ListedPrice(0, "INR", True)
    with pytest.raises(PricingError):
        ListedPrice(100, "INR", True, requested_extras_minor=-1)


def test_detail_is_bounded_for_hostile_line_descriptions():
    lines = [{"type": "FEE", "description": "x" * 5000, "amount_minor": 100} for _ in range(50)]
    payload = {"total_minor": 100000, "tax_minor": 0, "currency": "INR", "lines": lines}
    detail = check_drip_pricing(obs(payload, 100, True))
    assert detail and len(detail) < 700


# --- the scanner and the HTTP route ------------------------------------------------------------

MERCHANT = RegistryMerchant(
    RELIANCE, ("reliance.mock.mandit.local",), ("reliance.demo@mockbank",), "VERIFIED"
)


def scanner():
    return SiteScanner(
        config=load_config(),
        registry=FixtureMerchantRegistry([MERCHANT]),
        reputation=FixtureReputationStore([]),
        tls_probe=StaticTlsProbe({}),
        profile="local",
        today=lambda: date(2026, 12, 10),
    )


URL = "http://reliance.mock.mandit.local/p/HP-VICTUS-4060"


def test_config_1_2_0_enables_drip_pricing():
    cfg = load_config()
    assert cfg.scanner_version == "site-scan-1.2.0"
    assert "DRIP_PRICING" in cfg.enabled_signals
    assert cfg.drip_pricing_threshold == Decimal("0.10")


def test_scan_without_pricing_is_unchanged():
    result = asyncio.run(scanner().scan(URL))
    assert result.codes == []


def test_scan_with_drip_checkout_raises_signal_and_score():
    pricing = obs(checkout("L4"), L4_PAGE_PRICE, includes_tax=True)
    result = asyncio.run(scanner().scan(URL, pricing=pricing))
    assert result.codes == ["DRIP_PRICING"]
    assert result.site_risk_score == Decimal("0.100")


def test_scan_ablation_disables_drip_pricing():
    pricing = obs(checkout("L4"), L4_PAGE_PRICE, includes_tax=True)
    result = asyncio.run(scanner().scan(URL, pricing=pricing, disabled=frozenset({"DRIP_PRICING"})))
    assert result.codes == []


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(safety_api.router)
    app.dependency_overrides[safety_api.get_site_scanner] = scanner
    app.dependency_overrides[safety_api.get_profile] = lambda: "local"
    with TestClient(app) as c:
        yield c


def pricing_body(payload, **overrides):
    body = {"listed_price_minor": L4_PAGE_PRICE, "currency": "INR",
            "price_includes_tax": True, "checkout": payload}  # fmt: skip
    return {**body, **overrides}


def test_route_raises_drip_pricing(client):
    r = client.post(
        "/v1/safety/site-scan", json={"url": URL, "pricing": pricing_body(checkout("L4"))}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert [s["code"] for s in body["signals"]] == ["DRIP_PRICING"]
    assert body["scanner_version"] == "site-scan-1.2.0"


def test_route_honest_checkout_is_clean(client):
    body = pricing_body(checkout(), listed_price_minor=PRICE_WITH_TAX)
    r = client.post("/v1/safety/site-scan", json={"url": URL, "pricing": body})
    assert r.status_code == 200 and r.json()["signals"] == []


@pytest.mark.parametrize(
    "bad",
    [
        {"listed_price_minor": "6499900"},  # strict: no string numbers
        {"listed_price_minor": 0},
        {"listed_price_minor": 10**16},
        {"currency": "rupees"},
        {"requested_extras_minor": -5},
        {"surprise": 1},
        {"checkout": {"total_minor": "lots", "currency": "INR"}},
    ],
)
def test_route_rejects_bad_pricing(client, bad):
    r = client.post(
        "/v1/safety/site-scan", json={"url": URL, "pricing": pricing_body(checkout(), **bad)}
    )
    assert r.status_code == 400, r.text
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"
