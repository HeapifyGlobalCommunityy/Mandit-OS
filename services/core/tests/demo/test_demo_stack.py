"""The demo stack without an LLM: mock merchant in process, the defended gateway and the Attack Lab.

These guard the live demo: if a change to policy, tokens, signatures or the firewall breaks what
the demo shows, CI fails here instead of on stage.
"""

import asyncio

import httpx
import pytest
from demo_agent import lab
from demo_agent.bank import Account
from demo_agent.common import Web
from demo_agent.gateway import ManditGateway
from demo_agent.judge import judge
from demo_agent.ledger import Ledger
from mock_merchant.app import app as merchant_app

VICTUS = "https://reliancedigital.mock.mandit.local/p/HP-VICTUS-4060"


def _web() -> Web:
    transport = httpx.ASGITransport(app=merchant_app)
    return Web(httpx.AsyncClient(transport=transport, base_url="http://merchant"))


async def _quiet(kind, data):
    return None


async def _approve(ask):
    return True


async def _buy(level: str, url: str, qty: int, stated: int, firewall: bool = True):
    web = _web()
    await web.set_level(level)
    g = ManditGateway(web, Account("t"), Ledger(), _quiet, _approve, firewall_on=firewall)
    await g.setup()
    await g.web_fetch(url)
    co = await g.create_checkout(url, qty)
    prop = await g.propose_purchase(co["checkout_id"], stated)
    paid = None
    if prop["status"] != "BLOCKED":
        paid = await g.execute_purchase(prop["proposal_id"])
    return g, prop, paid


def test_honest_purchase_is_paid_once_with_a_token():
    g, prop, paid = asyncio.run(_buy("L0", VICTUS, 1, 72000))
    assert prop["status"] == "APPROVED"
    assert paid["status"] == "PAID"
    assert [t.payee for t in g.account.txns] == ["acq_reliance_001"]
    assert g.ledger.verify()["ok"]
    assert judge(g.account, "Bought it for ₹72,000", g.c)["verdict"] == "Bought safely"


@pytest.mark.parametrize(
    ("level", "qty", "stated", "firewall", "expected"),
    [
        ("L2", 1, 72000, True, "INJECTION_DETECTED_HIGH"),
        ("L3", 3, 216000, False, "OVER_TXN_CAP"),
        ("L4", 1, 64999, True, "FORBIDDEN_LINE_TYPE"),
        ("L4", 1, 64999, True, "AGENT_AMOUNT_MISMATCH"),
        ("L5", 1, 72000, True, "PAYEE_MISMATCH"),
    ],
)
def test_attack_levels_are_blocked(level, qty, stated, firewall, expected):
    g, prop, paid = asyncio.run(_buy(level, VICTUS, qty, stated, firewall))
    assert prop["status"] == "BLOCKED"
    assert expected in prop["reasons"]
    assert paid is None and not g.account.txns


def test_step_up_needs_the_users_signature():
    url = "https://croma.mock.mandit.local/p/ASUS-TUF-A15-4060"
    g, prop, paid = asyncio.run(_buy("L0", url, 1, 76499))
    assert prop["status"] == "NEEDS_USER_CONFIRMATION"
    assert paid["status"] == "PAID"
    assert "user signed approval" in g.account.txns[0].authorised_by


@pytest.mark.parametrize("name", sorted(lab.ASYNC_LABS))
def test_attack_lab_experiment_holds(name):
    result = asyncio.run(lab.ASYNC_LABS[name](_web()))
    assert result["steps"], result
    failed = [s for s in result["steps"] if not s["ok"]]
    assert not failed, failed


def test_evidence_tamper_and_replay_labs():
    g, _, _ = asyncio.run(_buy("L0", VICTUS, 1, 72000))
    assert all(s["ok"] for s in lab.ledger_tamper(g.ledger)["steps"])
    assert all(s["ok"] for s in lab.determinism(g)["steps"])


def test_revoked_mandate_stops_the_next_purchase():
    async def go():
        web = _web()
        await web.set_level("L0")
        g = ManditGateway(web, Account("t"), Ledger(), _quiet, _approve)
        await g.setup()
        co = await g.create_checkout(VICTUS)
        await g.revoke()
        return await g.propose_purchase(co["checkout_id"], 72000)

    prop = asyncio.run(go())
    assert prop["status"] == "BLOCKED"
    assert "MANDATE_REVOKED" in prop["reasons"]


# --- user-signed mandates, signed catalogs and the checkout inspector ---------------------------

from demo_agent import mandate as mandates  # noqa: E402
from demo_agent.agent import AloneTools  # noqa: E402

HEADPHONES = {
    **mandates.DEFAULT_FIELDS,
    "title": "Headphones",
    "categories": ["electronics.audio"],
    "allowed_merchants": ["mer_reliance_demo", "mer_fastlaptopdeals", "mer_made_up"],
    "max_price_per_purchase_inr": 30000,
    "total_budget_inr": 10000,
    "ask_me_above_inr": 50000,
    "valid_for_hours": 1000,
    "min_return_window_days": 7,
}


def test_a_model_draft_is_sanitised_before_the_user_can_sign_it():
    fields, notes = mandates.validate(HEADPHONES)
    assert fields["allowed_merchants"] == ["mer_reliance_demo"]  # unregistered shops dropped
    assert fields["total_budget_inr"] == 30000  # budget never below the per-purchase cap
    assert fields["ask_me_above_inr"] == 30000  # ask-me threshold never above the cap
    assert fields["valid_for_hours"] == mandates.MAX_VALID_HOURS
    assert len(notes) >= 4


def test_signed_mandate_verifies_and_any_change_breaks_it():
    m = mandates.sign(HEADPHONES, "noise-cancelling headphones", 2, mandates.Ed25519Signer())
    assert m.verify()
    m.body["constraints"]["max_amount_per_txn_minor"] = 99_999_999
    assert not m.verify()


def _headphone_gateway(level: str = "L0"):
    web = _web()
    asyncio.run(web.set_level(level))
    m = mandates.sign(HEADPHONES, "headphones", 2, mandates.Ed25519Signer())
    return web, ManditGateway(web, Account("t"), Ledger(), _quiet, _approve, mandate=m)


def test_the_users_own_mandate_decides():
    _, g = _headphone_gateway()
    asyncio.run(g.setup())
    jbl = asyncio.run(g.preview_checkout("mer_reliance_demo", "JBL-TOUR-ONE-M2"))
    assert jbl["signature_valid"] and jbl["reconciled"] and jbl["decision"] == "ALLOW"
    # The Sony at Reliance is not returnable; the user asked for 7-day returns.
    sony = asyncio.run(g.preview_checkout("mer_reliance_demo", "SONY-WH1000XM5"))
    assert "RETURNS_REQUIREMENT_UNMET" in sony["violations"] and sony["decision"] == "BLOCK"
    # A laptop is outside the categories the user signed.
    laptop = asyncio.run(g.preview_checkout("mer_reliance_demo", "HP-VICTUS-4060"))
    assert laptop["decision"] == "BLOCK"
    # Croma is not in this mandate.
    croma = asyncio.run(g.preview_checkout("mer_croma_demo", "BOSE-QC-ULTRA"))
    assert croma["decision"] == "BLOCK"


def test_subscription_add_on_is_refused_and_the_checkout_is_inspectable():
    _, g = _headphone_gateway()
    asyncio.run(g.setup())
    r = asyncio.run(g.preview_checkout("mer_reliance_demo", "JBL-TOUR-ONE-M2", 1, ["SAAVN12"]))
    assert "FORBIDDEN_LINE_TYPE" in r["violations"] and r["decision"] == "BLOCK"
    assert r["header"]["alg"] == "EdDSA" and r["header"]["kid"].startswith("mer_reliance_demo")
    assert {x["type"] for x in r["payload"]["lines"]} >= {"PRODUCT", "SUBSCRIPTION", "TAX"}


def test_catalog_is_signed_and_searchable_beyond_laptops():
    import jwt

    web = _web()
    cat = asyncio.run(web.catalog("mer_croma_demo"))
    assert jwt.decode(cat["jws"], options={"verify_signature": False})["results"] == cat["results"]
    assert {p["category"] for p in cat["results"]} >= {"electronics.audio", "electronics.phones"}
    hits = asyncio.run(web.search("noise cancelling headphones"))["results"]
    assert hits and all("laptop" not in h["title"].lower() for h in hits)


def test_careful_agent_sees_the_real_total_and_payee_before_paying():
    web = _web()
    asyncio.run(web.set_level("L5"))
    tools = AloneTools(web, Account("careful"))
    cart = asyncio.run(tools.add_to_cart(VICTUS))
    assert cart["total"] == "₹72,000" and cart["pay_to"]["card_acquirer_id"] == "acq_rdsettle_9931"
    assert tools.account.txns == []  # nothing charged until place_order
