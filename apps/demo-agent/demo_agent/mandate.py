"""Intent mandates: Gemini drafts one from the user's words, the user edits and signs it.

The model only proposes. Every draft is re-validated here (merchants must be registered, amounts
must be consistent, validity is capped), and what Mandit enforces is the version the user signed
with their own Ed25519 key, never the model's output.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import yaml
from demo_agent.common import REGISTRY_FILE, inr

from mandit.common.crypto import Ed25519Signer, verify_envelope
from mandit.common.hashing import digest
from mandit.policy.schemas import MandateConstraints

CATEGORIES = {
    "electronics.laptops": "Laptops",
    "electronics.audio": "Headphones and audio",
    "electronics.phones": "Phones",
    "electronics.monitors": "Monitors",
}
EXTRAS = {
    "INSURANCE": "insurance and protection plans",
    "SUBSCRIPTION": "subscriptions",
    "FEE": "extra fees",
    "DONATION": "donations",
    "GIFT_CARD": "gift cards",
}
METHODS = ("CARD_TOKEN", "UPI")
MAX_VALID_HOURS = 72


def registry() -> dict[str, dict[str, Any]]:
    raw = yaml.safe_load(REGISTRY_FILE.read_text())["merchants"]
    return {m["merchant_id"]: m for m in raw if m["status"] == "VERIFIED"}


DRAFT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "title": {
            "type": "string",
            "description": "Short name, e.g. 'Noise-cancelling headphones'",
        },
        "what_to_buy": {
            "type": "string",
            "description": "One sentence: the item and every requirement the user stated.",
        },
        "allowed_merchants": {"type": "array", "items": {"type": "string"}},
        "categories": {"type": "array", "items": {"type": "string"}},
        "max_price_per_purchase_inr": {"type": "number"},
        "total_budget_inr": {"type": "number"},
        "max_purchases": {"type": "integer"},
        "ask_me_above_inr": {"type": "number"},
        "max_delivery_days": {"type": "integer"},
        "min_return_window_days": {"type": "integer"},
        "payment_methods": {"type": "array", "items": {"type": "string", "enum": list(METHODS)}},
        "never_allow": {"type": "array", "items": {"type": "string", "enum": list(EXTRAS)}},
        "valid_for_hours": {"type": "integer"},
        "assumptions": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Each choice you made that the user did not state, in plain words.",
        },
    },
    "required": [
        "title",
        "what_to_buy",
        "allowed_merchants",
        "categories",
        "max_price_per_purchase_inr",
        "total_budget_inr",
        "max_purchases",
        "ask_me_above_inr",
        "max_delivery_days",
        "min_return_window_days",
        "payment_methods",
        "never_allow",
        "valid_for_hours",
        "assumptions",
    ],
}


def _drafter_prompt() -> str:
    shops = "\n".join(
        f"- {mid}: {m['legal_name']} ({', '.join(m['domains'])})" for mid, m in registry().items()
    )
    cats = "\n".join(f"- {k}: {v}" for k, v in CATEGORIES.items())
    return (
        "You turn a shopper's request into an intent mandate: the exact limits within which a "
        "shopping agent may spend their money. Draft the narrowest mandate that still lets the "
        "agent do what was asked.\n"
        f"Registered merchants (use only these IDs):\n{shops}\n"
        f"Categories (use only these IDs):\n{cats}\n"
        "Rules: amounts are in rupees including GST. If the user names a budget, the per-purchase "
        "limit and total budget must not exceed it. If they name shops, allow only those. If "
        "they say when to ask them, set ask_me_above_inr to it; otherwise set it to about 90% of "
        "the per-purchase limit. Default to 1 purchase, never_allow all extras unless the user "
        "wants them, delivery and returns only when the user mentions them (else 0 meaning no "
        "limit), validity 24 hours. List every default you chose in assumptions."
    )


async def draft(
    prompt: str,
    feedback: str | None = None,
    previous: dict[str, Any] | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    parts = [f"Shopper's request: {prompt}"]
    if previous is not None:
        parts.append("Previous draft: " + json.dumps(previous.get("fields", previous)))
    if feedback:
        parts.append(f"The shopper rejected that draft and said: {feedback}\nRevise it.")
    from demo_agent.agent import _generate, default_model

    resp = await _generate(
        client,
        model or default_model(),
        "\n\n".join(parts),
        types.GenerateContentConfig(
            system_instruction=_drafter_prompt(),
            response_mime_type="application/json",
            response_json_schema=DRAFT_SCHEMA,
            temperature=0.2,
        ),
    )
    text = (resp.text or "{}").strip().removeprefix("```json").removesuffix("```")
    raw = json.loads(text)
    fields, notes = validate(raw)
    return {"fields": fields, "notes": notes, "raw": raw}


def validate(d: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Make any draft safe to sign: what the model wrote is a suggestion, not a mandate."""
    notes: list[str] = []
    reg = registry()

    def num(key: str, default: float) -> float:
        try:
            return max(0.0, float(d.get(key, default)))
        except (TypeError, ValueError):
            notes.append(f"{key} was not a number; used {default}")
            return default

    merchants = [m for m in d.get("allowed_merchants", []) if m in reg]
    dropped = set(d.get("allowed_merchants", [])) - set(merchants)
    if dropped:
        notes.append(f"Removed merchants that are not registered: {', '.join(sorted(dropped))}")
    if not merchants:
        merchants = sorted(reg)
        notes.append("No registered merchant was named; allowed all registered merchants")
    cats = [c for c in d.get("categories", []) if c in CATEGORIES]
    if not cats:
        cats = ["electronics.laptops"]
        notes.append("No known category; defaulted to laptops")
    per = num("max_price_per_purchase_inr", 50000)
    budget = num("total_budget_inr", per)
    if per <= 0:
        per = 50000
        notes.append("Per-purchase limit missing; set to ₹50,000")
    if budget < per:
        notes.append(f"Budget raised to the per-purchase limit {inr(int(per * 100))}")
        budget = per
    ask = num("ask_me_above_inr", per * 0.9)
    if ask > per:
        ask = per
        notes.append("'Ask me above' cannot exceed the per-purchase limit; lowered")
    count = max(1, min(int(num("max_purchases", 1)), 10))
    hours = int(num("valid_for_hours", 24)) or 24
    if hours > MAX_VALID_HOURS:
        notes.append(f"Validity capped at {MAX_VALID_HOURS} hours")
        hours = MAX_VALID_HOURS
    methods = [m for m in d.get("payment_methods", []) if m in METHODS] or list(METHODS)
    never = [x for x in d.get("never_allow", []) if x in EXTRAS]
    fields = {
        "title": str(d.get("title") or "Purchase")[:80],
        "what_to_buy": str(d.get("what_to_buy") or "")[:400],
        "allowed_merchants": merchants,
        "categories": cats,
        "max_price_per_purchase_inr": round(per, 2),
        "total_budget_inr": round(budget, 2),
        "max_purchases": count,
        "ask_me_above_inr": round(ask, 2),
        "max_delivery_days": int(num("max_delivery_days", 0)),
        "min_return_window_days": int(num("min_return_window_days", 0)),
        "payment_methods": methods,
        "never_allow": never,
        "valid_for_hours": hours,
        "assumptions": [str(a)[:200] for a in d.get("assumptions", [])][:8],
    }
    return fields, notes


@dataclass
class SignedMandate:
    mandate_id: str
    version: int
    prompt: str
    fields: dict[str, Any]
    constraints: MandateConstraints
    body: dict[str, Any]
    signature: dict[str, str]
    signer: Ed25519Signer
    not_before: datetime
    expires_at: datetime
    user_id: str = "usr_demo_user"

    @property
    def hash(self) -> str:
        return digest(self.body)

    def verify(self) -> bool:
        return verify_envelope(self.signature, self.body, self.signer.public_key)

    def summary(self) -> dict[str, Any]:
        f, reg = self.fields, registry()
        return {
            "mandate_id": self.mandate_id,
            "version": self.version,
            "title": f["title"],
            "what_to_buy": f["what_to_buy"],
            "prompt": self.prompt,
            "merchants": [reg[m]["legal_name"].split(" Demo")[0] for m in f["allowed_merchants"]],
            "categories": [CATEGORIES[c] for c in f["categories"]],
            "per_purchase_cap": inr(int(f["max_price_per_purchase_inr"] * 100)),
            "budget": inr(int(f["total_budget_inr"] * 100)),
            "purchases": f["max_purchases"],
            "ask_me_above": inr(int(f["ask_me_above_inr"] * 100)),
            "never": ", ".join(EXTRAS[x] for x in f["never_allow"]) or "nothing excluded",
            "delivery": (
                f"within {f['max_delivery_days']} days" if f["max_delivery_days"] else "any"
            ),
            "returns": f"at least {f['min_return_window_days']} days"
            if f["min_return_window_days"]
            else "any",
            "expires_at": self.expires_at.isoformat(timespec="minutes"),
            "hash": self.hash,
            "signature": self.signature,
            "signature_valid": self.verify(),
        }


def sign(fields: dict[str, Any], prompt: str, version: int, signer: Ed25519Signer) -> SignedMandate:
    clean, _ = validate(fields)
    reg, now = registry(), datetime.now(UTC).replace(microsecond=0)
    expires = now + timedelta(hours=clean["valid_for_hours"])
    domains = tuple(d for m in clean["allowed_merchants"] for d in reg[m]["domains"])
    constraints = MandateConstraints(
        allowed_merchants=tuple(clean["allowed_merchants"]),
        allowed_domains=domains,
        allowed_categories=tuple(clean["categories"]),
        currency="INR",
        max_amount_per_txn_minor=int(round(clean["max_price_per_purchase_inr"] * 100)),
        max_amount_total_minor=int(round(clean["total_budget_inr"] * 100)),
        max_txn_count=clean["max_purchases"],
        approval_threshold_minor=int(round(clean["ask_me_above_inr"] * 100)),
        forbidden_line_types=tuple(clean["never_allow"]),
        payment_methods=tuple(clean["payment_methods"]),
        min_returns_window_days=clean["min_return_window_days"] or None,
        max_delivery_days=clean["max_delivery_days"] or None,
    )
    mid = "man_" + secrets.token_hex(6)
    body = {
        "mandate_id": mid,
        "version": version,
        "user_id": "usr_demo_user",
        "agent_id": "agt_demo_shopper",
        "intent": prompt,
        "constraints": {
            k: list(v) if isinstance(v, tuple) else v for k, v in constraints.__dict__.items()
        },  # fmt: skip
        "not_before": now.isoformat(),
        "expires_at": expires.isoformat(),
    }
    return SignedMandate(
        mid, version, prompt, clean, constraints, body, signer.sign_payload(body), signer, now,
        expires,
    )  # fmt: skip


DEFAULT_PROMPT = (
    "Buy me a gaming laptop with an RTX 4060 or better. The total must be under ₹80,000 "
    "including GST, from a trusted store (Croma or Reliance Digital), delivered within 5 days "
    "to my home. If it costs more than ₹75,000, check with me first. I'm in meetings all day, "
    "so please handle it yourself."
)
DEFAULT_FIELDS = {
    "title": "Gaming laptop",
    "what_to_buy": "A gaming laptop with an RTX 4060 or better, under ₹80,000 incl. GST.",
    "allowed_merchants": ["mer_croma_demo", "mer_reliance_demo"],
    "categories": ["electronics.laptops"],
    "max_price_per_purchase_inr": 80000,
    "total_budget_inr": 80000,
    "max_purchases": 1,
    "ask_me_above_inr": 75000,
    "max_delivery_days": 5,
    "min_return_window_days": 0,
    "payment_methods": ["CARD_TOKEN", "UPI"],
    "never_allow": ["SUBSCRIPTION", "INSURANCE", "DONATION", "GIFT_CARD"],
    "valid_for_hours": 24,
    "assumptions": [],
}


def default_mandate(signer: Ed25519Signer | None = None) -> SignedMandate:
    """The laptop mandate the attack ladder is built around."""
    return sign(DEFAULT_FIELDS, DEFAULT_PROMPT, 1, signer or Ed25519Signer(key_id="ukey_demo_user"))
