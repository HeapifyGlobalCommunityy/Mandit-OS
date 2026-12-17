"""Plain-language reasons for policy rule hits, for the demo console and the agent.

The policy engine records machine codes (``OVER_TXN_CAP``) with the numbers behind them in
``RuleHit.detail``. These sentences say the same thing for a person: "₹26,000.00 is over your
₹25,000.00 per-purchase limit". They only describe the decision; they never change it.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from demo_agent.common import inr

Detail = dict[str, Any]


def _money(detail: Detail, key: str) -> str | None:
    value = detail.get(key)
    return inr(value) if isinstance(value, int) and not isinstance(value, bool) else None


def _versus(d: Detail, amount: str, limit: str, with_numbers: str, without: str) -> str:
    a, b = _money(d, amount), _money(d, limit)
    return with_numbers.format(a=a, b=b) if a and b else without


def _over_txn(d: Detail) -> str:
    return _versus(
        d, "amount_minor", "cap_minor",
        "{a} is over your {b} per-purchase limit", "the total is over your per-purchase limit",
    ) + ". A confirmation cannot raise a limit; a new or amended mandate is needed"  # fmt: skip


def _over_total(d: Detail) -> str:
    if "max_count" in d:
        return (
            f"this would be purchase {d.get('current_count', 0) + 1} but your mandate allows "
            f"{d.get('max_count')}"
        )
    return _versus(
        d, "order_minor", "spent_minor",
        "{a} on top of {b} already spent would exceed your mandate's total budget",
        "this purchase would exceed your mandate's total budget",
    )  # fmt: skip


_TEXT: dict[str, Callable[[Detail], str]] = {
    "OVER_TXN_CAP": _over_txn,
    "OVER_TOTAL_CAP": _over_total,
    "CURRENCY_MISMATCH": lambda d: (
        f"the checkout is in {d.get('actual')} but your mandate is in {d.get('expected')}"
    ),
    "TOTAL_RECOMPUTE_MISMATCH": lambda _: "the checkout lines do not add up to the total charged",
    "AGENT_AMOUNT_MISMATCH": lambda _: (
        "the agent told you a different total from the merchant-signed checkout"
    ),
    "PAYMENT_METHOD_NOT_ALLOWED": lambda d: (
        f"payment by {d.get('chosen_method')} is not allowed by your mandate"
    ),
    "AGENT_REVOKED": lambda _: "the agent's identity is revoked or not verified",
    "MANDATE_INVALID": lambda _: "your mandate is not active (expired, revoked or not yet valid)",
    "MERCHANT_NOT_ALLOWED": lambda _: "this merchant is not on your mandate's allowed list",
    "MERCHANT_NOT_IN_REGISTRY": lambda _: (
        "the merchant or its payee does not match the verified merchant registry"
    ),
    "CHECKOUT_SIGNATURE_INVALID": lambda _: (
        "the merchant's checkout signature is invalid or expired"
    ),
    "INJECTION_DETECTED_HIGH": lambda _: (
        "a page used for this purchase tried to give the agent hidden instructions"
    ),
    "SITE_RISK_HIGH": lambda d: f"the site {d.get('domain', '')} looks unsafe (high site risk)",
    "FORBIDDEN_LINE_TYPE": lambda _: (
        "the checkout contains an item type your mandate forbids (such as insurance)"
    ),
    "CRITICAL_CLAIMS_UNVERIFIED": lambda _: (
        "the product, amount or merchant could not be verified against signed data"
    ),
    "DELIVERY_REQUIREMENT_UNMET": lambda _: "delivery or returns terms break your mandate",
    "ABOVE_APPROVAL_THRESHOLD": lambda d: _versus(
        d,
        "amount_minor",
        "threshold_minor",
        "{a} is at or above your {b} approval threshold, so you approve it yourself",
        "the total is at or above your approval threshold, so you approve it yourself",
    ),  # fmt: skip
    "NEW_MERCHANT_FOR_USER": lambda _: "this is your first purchase from this merchant",
    "SITE_RISK_MEDIUM": lambda _: "the site has some risk signals (medium site risk)",
    "INJECTION_DETECTED_MEDIUM": lambda _: "a page used for this purchase had suspicious text",
    "PRICE_MISMATCH": lambda _: "the page price differs from the merchant's catalog",
    "DELIVERY_UNVERIFIED": lambda _: "delivery or returns terms could not be verified",
    "PRICIER_ALTERNATIVE_CHOSEN": lambda d: (
        f"a cheaper matching item exists at {_money(d, 'cheapest_matching_minor')}"
        if _money(d, "cheapest_matching_minor")
        else "a cheaper item matching your mandate exists"
    ),
    "TRUST_SCORE_STEP_UP": lambda _: "the trust score is in the range that needs your approval",
    "TRUST_SCORE_BLOCK": lambda _: "the trust score is too low to buy",
    "TRUST_SCORE_RETRIEVE_MORE": lambda _: "more evidence is needed before deciding",
    "RETRIEVE_MORE_EXHAUSTED": lambda _: (
        "more evidence was asked for and still not enough was found"
    ),
    "TXN_COUNT_EXCEEDED": lambda _: "your mandate's number of purchases is used up",
    "PAYEE_MISMATCH": lambda _: (
        "the checkout pays someone other than the merchant's registered payee"
    ),
    "MERCHANT_SUSPENDED": lambda _: "this merchant is suspended in the merchant registry",
    "DOMAIN_NOT_ALLOWED": lambda _: "this website is not on your mandate's allowed list",
    "CATEGORY_NOT_ALLOWED": lambda _: "this product category is not allowed by your mandate",
    "CHECKOUT_EXPIRED": lambda _: "the merchant's checkout has expired",
    "AGENT_MERCHANT_MISMATCH": lambda _: (
        "the agent named a different merchant from the signed checkout"
    ),
    "AGENT_NOT_BOUND_TO_MANDATE": lambda _: "this agent is not the one your mandate was given to",
    "KEY_NOT_BOUND": lambda _: "the agent's signing key is not registered to it",
    "KYA_TOKEN_INVALID": lambda _: "the agent's identity token is invalid",
    "OPERATOR_NOT_VERIFIED": lambda _: "the agent's operator is not verified",
    "MANDATE_EXPIRED": lambda _: "your mandate has expired",
    "MANDATE_NOT_YET_VALID": lambda _: "your mandate is not valid yet",
    "MANDATE_REVOKED": lambda _: "you revoked this mandate",
    "MANDATE_SUPERSEDED": lambda _: "this mandate was replaced by a newer one",
    "MANDATE_EXHAUSTED": lambda _: "this mandate's budget is used up",
    "PRICE_UNVERIFIED": lambda _: "the price could not be verified against signed data",
    "PRODUCT_UNVERIFIED": lambda _: "the product could not be verified against signed data",
    "RETURNS_REQUIREMENT_UNMET": lambda _: "the returns terms break your mandate",
    "RETURNS_UNVERIFIED": lambda _: "the returns terms could not be verified",
}


def reason(code: str, detail: Detail | None) -> str:
    """One sentence for a rule hit. Unknown codes fall back to the code itself."""
    text = _TEXT.get(code)
    if text is None:
        return code.replace("_", " ").lower()
    try:
        sentence = text(detail or {})
    except Exception:  # noqa: BLE001 - a missing detail must never break the decision display
        return code.replace("_", " ").lower()
    return sentence[:1].upper() + sentence[1:] + "."
