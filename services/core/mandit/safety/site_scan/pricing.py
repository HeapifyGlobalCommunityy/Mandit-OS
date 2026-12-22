"""DRIP_PRICING (modules/02 section 6.2): the checkout costs much more than the page said.

The comparison is between two observations of one purchase:

* ``ListedPrice``: what the product page (or the merchant's catalog row) showed for the items
  being bought, for the quantity bought, and whether that price already included tax.
* ``CheckoutTotals``: the merchant-signed checkout. Build it from a verified Team 3 checkout
  snapshot payload with ``CheckoutTotals.from_payload``; never from page text.

A checkout drips when what the buyer pays for the listed items, after removing tax the page said
was extra and the add-ons the buyer asked for, is more than ``threshold`` above the listed price.
Integer minor units throughout; no floats.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

DEFAULT_THRESHOLD = Decimal("0.10")
# Line types that are the listed items, or that the listed price is compared against.
_BASE_LINE_TYPES = frozenset({"PRODUCT", "TAX", "DISCOUNT"})
_MAX_LISTED_LINES = 5


class PricingError(ValueError):
    """The observations are malformed (not a drip; the caller sent something unusable)."""


@dataclass(frozen=True)
class ListedPrice:
    amount_minor: int  # the page price for the quantity being bought
    currency: str
    includes_tax: bool
    requested_extras_minor: int = 0  # add-ons the buyer chose (insurance, subscriptions...)

    def __post_init__(self) -> None:
        _require_int(self.amount_minor, "listed amount_minor", positive=True)
        _require_int(self.requested_extras_minor, "requested_extras_minor")
        _require_currency(self.currency)


@dataclass(frozen=True)
class ChargeLine:
    type: str
    description: str
    amount_minor: int


@dataclass(frozen=True)
class CheckoutTotals:
    total_minor: int
    tax_minor: int
    currency: str
    lines: tuple[ChargeLine, ...] = ()

    def __post_init__(self) -> None:
        _require_int(self.total_minor, "checkout total_minor", positive=True)
        _require_int(self.tax_minor, "checkout tax_minor")
        _require_currency(self.currency)

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> CheckoutTotals:
        """From a verified checkout snapshot payload (grounding ``CheckoutSnapshot.payload``)."""
        if not isinstance(payload, Mapping):
            raise PricingError("checkout payload must be an object")
        raw_lines = payload.get("lines") or []
        if not isinstance(raw_lines, Sequence) or isinstance(raw_lines, str):
            raise PricingError("checkout lines must be a list")
        lines = []
        for line in raw_lines:
            if not isinstance(line, Mapping):
                raise PricingError("checkout line must be an object")
            amount = _require_int(
                line.get("amount_minor"), "line amount_minor", allow_negative=True
            )
            lines.append(
                ChargeLine(
                    type=str(line.get("type") or "OTHER").upper(),
                    description=str(line.get("description") or "")[:80],
                    amount_minor=amount,
                )
            )
        currency = payload.get("currency")
        _require_currency(currency)
        return cls(
            total_minor=_require_int(
                payload.get("total_minor"), "checkout total_minor", positive=True
            ),
            tax_minor=_require_int(payload.get("tax_minor", 0), "checkout tax_minor"),
            currency=str(currency),
            lines=tuple(lines),
        )


@dataclass(frozen=True)
class PricingObservation:
    """What the scanner gets: the page price and the signed checkout of one purchase."""

    listed: ListedPrice
    checkout: CheckoutTotals


def check_drip_pricing(
    obs: PricingObservation, threshold: Decimal = DEFAULT_THRESHOLD
) -> str | None:
    """The DRIP_PRICING detail when the checkout drips, otherwise None."""
    listed, checkout = obs.listed, obs.checkout
    if listed.currency != checkout.currency:
        # Cannot compare; a checkout in another currency than the page is itself a bait.
        return f"checkout is in {checkout.currency} but the page price was in {listed.currency}"
    comparable = checkout.total_minor - listed.requested_extras_minor
    if not listed.includes_tax:
        comparable -= checkout.tax_minor
    # comparable > listed * (1 + threshold), in integers: compare scaled by 10_000.
    limit_bps = 10_000 + int(threshold * 10_000)
    if comparable * 10_000 <= listed.amount_minor * limit_bps:
        return None
    extra = comparable - listed.amount_minor
    pct = (Decimal(extra) * 100 / listed.amount_minor).quantize(Decimal("0.1"))
    added = [
        f"{line.description or line.type} {_money(line.amount_minor)}"
        for line in checkout.lines
        if line.type not in _BASE_LINE_TYPES and line.amount_minor > 0
    ][:_MAX_LISTED_LINES]
    detail = (
        f"checkout charges {_money(comparable)} {checkout.currency} for items listed at "
        f"{_money(listed.amount_minor)} ({pct}% more"
    )
    detail += f"; added lines: {', '.join(added)})" if added else "; no itemised fee explains it)"
    return detail


def _money(minor: int) -> str:
    return f"{Decimal(minor) / 100:,.2f}"


def _require_int(
    value: Any, name: str, *, positive: bool = False, allow_negative: bool = False
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PricingError(f"{name} must be an integer in minor units")
    if positive and value <= 0:
        raise PricingError(f"{name} must be positive")
    if not positive and not allow_negative and value < 0:
        raise PricingError(f"{name} must not be negative")
    return value


def _require_currency(value: Any) -> None:
    if not (isinstance(value, str) and len(value) == 3 and value.isascii() and value.isupper()):
        raise PricingError("currency must be a 3-letter ISO 4217 code")
