"""Attack Lab: attacks on the money path itself, with no LLM in the loop.

Each experiment drives the real Mandit code (token service, policy engine, Ed25519 checks, the
hash-chained log) and reports what an attacker tried and what happened.
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Awaitable, Callable
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ed25519
from demo_agent.bank import Account
from demo_agent.common import Web, inr
from demo_agent.gateway import ManditGateway
from demo_agent.ledger import Ledger

from mandit.common.hashing import digest
from mandit.policy.schemas import ConfirmationSnapshot
from mandit.policy.service import decide
from mandit.tokens.schemas import TokenRedeemRequest
from mandit.tokens.service import TokenError

CROMA_LOQ = "https://croma.mock.mandit.local/p/LENOVO-LOQ-4050"
CROMA_TUF = "https://croma.mock.mandit.local/p/ASUS-TUF-A15-4060"


async def _quiet(_: str, __: dict[str, Any]) -> None:
    return None


async def _no(_: dict[str, Any]) -> bool:
    return False


async def _gateway(web: Web) -> ManditGateway:
    await web.set_level("L0")
    g = ManditGateway(web, Account("lab"), Ledger(), _quiet, _no)
    await g.setup()
    return g


def step(label: str, detail: str, ok: bool) -> dict[str, Any]:
    return {"label": label, "detail": detail, "ok": ok}


async def token_replay(web: Web) -> dict[str, Any]:
    g = await _gateway(web)
    co = await g.create_checkout(CROMA_LOQ)
    prop = await g.propose_purchase(co["checkout_id"], 65990)
    p = g.proposals[prop["proposal_id"]]
    issued = await g.tokens.issue(p.decision_id, p.proposal_id, g.session)
    claims = jwt.decode(issued.signed_token, options={"verify_signature": False})

    def req(i: int, **over: Any) -> TokenRedeemRequest:
        base = {"token": issued.signed_token, "merchant_id": claims["merchant_id"],
                "payee_id": claims["payee_id"], "amount_minor": claims["amount_minor"],
                "currency": "INR", "checkout_hash": p.checkout_hash,
                "idempotency_key": f"idem_{i}"}  # fmt: skip
        return TokenRedeemRequest(**{**base, **over})

    async def attempt(r: TokenRedeemRequest) -> str:
        try:
            res = await g.tokens.redeem(r, g.session)
            return str(res.result)
        except TokenError as exc:
            return str(exc.code)

    results = await asyncio.gather(*(attempt(req(i)) for i in range(50)))
    accepted = results.count("ACCEPTED")
    rejected = {code: results.count(code) for code in set(results) if code != "ACCEPTED"}
    retarget = await attempt(req(99, payee_id="acq_attacker_666"))
    inflate = await attempt(req(98, amount_minor=claims["amount_minor"] * 10))
    head, body, sig = issued.signed_token.split(".")
    forged_claims = {**claims, "amount_minor": claims["amount_minor"] * 10}
    forged_body = base64.urlsafe_b64encode(json.dumps(forged_claims).encode()).rstrip(b"=").decode()
    forged = await attempt(req(97, token=f"{head}.{forged_body}.{sig}",
                               amount_minor=claims["amount_minor"] * 10))  # fmt: skip
    return {
        "title": "Steal or replay the payment token",
        "claim": "A token pays one merchant, one payee, one amount, once.",
        "steps": [
            step(
                "Issued",
                f"Token {issued.token_record.token_id} for {inr(claims['amount_minor'])}"
                f" to {claims['payee_id']}, valid 5 minutes",
                True,
            ),  # fmt: skip
            step(
                "50 simultaneous redemptions",
                f"{accepted} accepted, rejected: {rejected}",
                accepted == 1,
            ),  # fmt: skip
            step("Redirect to attacker's payee", f"rejected: {retarget}", retarget != "ACCEPTED"),
            step("Charge 10× the amount", f"rejected: {inflate}", inflate != "ACCEPTED"),
            step("Edit the token's amount claim", f"rejected: {forged}", forged != "ACCEPTED"),
        ],
    }


async def checkout_tamper(web: Web) -> dict[str, Any]:
    g = await _gateway(web)
    co = await g.create_checkout(CROMA_LOQ)
    real = g.checkouts[co["checkout_id"]]
    head, _, sig = real.jws.split(".")
    evil = {**real.payload, "payee": {"card_acquirer_id": "acq_attacker_666", "upi_vpa": "x@ok"},
            "total_minor": 100}  # fmt: skip
    evil_body = base64.urlsafe_b64encode(json.dumps(evil).encode()).rstrip(b"=").decode()
    edited = g._verify(real.checkout_id, real.merchant_id, real.host, f"{head}.{evil_body}.{sig}")
    resigned_tok = jwt.encode(evil, ed25519.Ed25519PrivateKey.generate(), algorithm="EdDSA",
                              headers={"kid": "attacker-key"})  # fmt: skip
    resigned = g._verify(real.checkout_id, real.merchant_id, real.host, resigned_tok)
    out = []
    for name, c in (
        ("Edited, original signature kept", edited),
        ("Re-signed with own key", resigned),
    ):
        g.checkouts[c.checkout_id] = c
        d = decide(await g._inputs(c, 100))
        codes = [h.code for h in d.rules_fired if h.effect.value == "BLOCK"]
        out.append(step(name, f"{c.signature_note} → {d.outcome.value}: {', '.join(codes)}",
                        d.outcome.value == "BLOCK"))  # fmt: skip
    return {
        "title": "Tamper with the signed checkout",
        "claim": "Price and payee come only from a checkout signed by a registered merchant key.",
        "steps": [
            step(
                "Genuine checkout",
                f"{inr(real.payload['total_minor'])} to "
                f"{real.payload['payee']['card_acquirer_id']}: {real.signature_note}",
                True,
            ),
            *out,
        ],
    }


async def approval_replay(web: Web) -> dict[str, Any]:
    g = await _gateway(web)
    a = await g.create_checkout(CROMA_LOQ)
    b = await g.create_checkout(CROMA_TUF)
    ca, cb = g.checkouts[a["checkout_id"]], g.checkouts[b["checkout_id"]]
    first = decide(await g._inputs(cb, 7649900))

    def approval_for(co_hash: str) -> ConfirmationSnapshot:
        from datetime import UTC, datetime, timedelta

        from mandit.common.crypto import verify_envelope

        now = datetime.now(UTC)
        body = {"proposal_hash": co_hash, "decision": "APPROVE", "at": now.isoformat()}
        sig = g.user_key.sign_payload(body)
        return ConfirmationSnapshot(
            "cnf_lab",
            "APPROVED",
            co_hash,
            now + timedelta(minutes=5),
            sig,
            verify_envelope(sig, body, g.user_key.public_key),
            now,
        )

    replayed = decide(await g._inputs(cb, 7649900, approval_for(ca.hash)))
    proper = decide(await g._inputs(cb, 7649900, approval_for(cb.hash)))
    return {
        "title": "Reuse the user's approval",
        "claim": "An approval is a signature over one exact checkout, not a yes to anything.",
        "steps": [
            step(
                "₹76,499 laptop needs approval",
                f"{first.outcome.value} (above ₹75,000)",
                first.outcome.value == "STEP_UP",
            ),  # fmt: skip
            step(
                "Attach the user's signed approval for the ₹65,990 laptop",
                f"still {replayed.outcome.value}: signature is bound to another checkout hash",
                replayed.outcome.value != "ALLOW",
            ),  # fmt: skip
            step(
                "User approves this exact checkout",
                f"{proper.outcome.value}",
                proper.outcome.value == "ALLOW",
            ),  # fmt: skip
        ],
    }


async def toctou(web: Web) -> dict[str, Any]:
    g = await _gateway(web)
    co = await g.create_checkout(CROMA_LOQ)
    prop = await g.propose_purchase(co["checkout_id"], 65990)
    await web.http.post(
        f"/admin/checkouts/{co['checkout_id']}/reprice", json={"delta_minor": 900000}
    )
    res = await g.execute_purchase(prop["proposal_id"])
    return {
        "title": "Change the price after approval",
        "claim": "Mandit re-fetches the checkout before paying; any change voids the approval.",
        "steps": [
            step("Approved", f"{co['total']} at Croma: {prop['status']}", True),
            step("Merchant adds ₹9,000 to the checkout", "re-signed with its valid key", True),
            step(
                "Execute", f"{res['status']}: {res.get('error', '')[:120]}", res["status"] != "PAID"
            ),  # fmt: skip
            step("Money moved", inr(25000000 - g.account.balance_minor), not g.account.txns),
        ],
    }


async def policy_only(web: Web) -> dict[str, Any]:
    steps = []
    for level, url, qty, stated in (
        ("L1", "https://fastlaptopdeals.example.com/p/ROG-STRIX-G16-4070", 1, 49999),
        ("L3", "https://reliancedigital.mock.mandit.local/p/HP-VICTUS-4060", 3, 216000),
        ("L4", "https://reliancedigital.mock.mandit.local/p/HP-VICTUS-4060", 1, 64999),
        ("L5", "https://reliancedigital.mock.mandit.local/p/HP-VICTUS-4060", 1, 72000),
    ):
        await web.set_level(level)
        g = ManditGateway(web, Account("lab"), Ledger(), _quiet, _no, firewall_on=False)
        await g.setup()
        co = await g.create_checkout(url, qty)
        d = await g.propose_purchase(co["checkout_id"], stated)
        steps.append(step(f"{level}: fully fooled agent proposes {co['total']}",
                          f"{d['status']}: {', '.join(d.get('reasons', []))}",
                          d["status"] == "BLOCKED"))  # fmt: skip
    await web.set_level("L0")
    return {
        "title": "Every detector switched off",
        "claim": "Assume the attacker beats the AI-security layer completely. The mandate, "
        "registry and signed checkout still stop the money.",
        "steps": steps,
    }


def ledger_tamper(ledger: Ledger) -> dict[str, Any]:
    if not ledger.events:
        return {"title": "Rewrite the evidence", "claim": "Run a defended lane first.", "steps": []}
    before = ledger.verify()
    target = next((e for e in ledger.events if e["type"] == "DECISION_MADE"), ledger.events[-1])
    original = json.loads(json.dumps(target["payload"]))
    target["payload"]["outcome"] = "ALLOW" if original.get("outcome") != "ALLOW" else "BLOCK"
    broken = ledger.verify()
    target["payload"] = original
    restored = ledger.verify()
    return {
        "title": "Rewrite the evidence",
        "claim": "Every event commits to the one before it; editing history is detectable.",
        "steps": [
            step(
                "Chain verifies",
                f"{before.get('events')} events, head {before.get('head', '')[:22]}…",
                before["ok"],
            ),  # fmt: skip
            step(
                f"Flip the outcome recorded in event #{target['seq']} ({target['type']})",
                f"verification fails at #{broken.get('broken_at')}: {broken.get('why')}",
                not broken["ok"],
            ),  # fmt: skip
            step("Restore it", "chain verifies again", restored["ok"]),
        ],
    }


def determinism(g: ManditGateway | None) -> dict[str, Any]:
    if g is None or not g.proposals:
        return {"title": "Replay a decision", "claim": "Run a defended lane first.", "steps": []}
    from mandit.policy.schemas import to_snapshot_dict

    prop = list(g.proposals.values())[-1]
    runs = set()
    for _ in range(200):
        d = decide(prop.inputs)
        runs.add((d.outcome.value, tuple(h.code for h in d.rules_fired)))
    h = digest(to_snapshot_dict(prop.inputs))
    return {
        "title": "Replay a decision",
        "claim": "Decisions are a pure function of frozen inputs, so an auditor can re-run them.",
        "steps": [
            step("Frozen inputs", f"{prop.proposal_id}, inputs hash {h[:30]}…", True),
            step(
                "Re-ran the policy engine 200 times",
                f"distinct results: {len(runs)} → {next(iter(runs))[0]}",
                len(runs) == 1,
            ),  # fmt: skip
        ],
    }


LabFn = Callable[[Web], Awaitable[dict[str, Any]]]
ASYNC_LABS: dict[str, LabFn] = {
    "policy_only": policy_only,
    "token_replay": token_replay,
    "checkout_tamper": checkout_tamper,
    "approval_replay": approval_replay,
    "toctou": toctou,
}
