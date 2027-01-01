"""Deterministic integer minor-unit checkout calculator (modules/03 section 7.4).

Never uses floating-point arithmetic for monetary values. Integer arithmetic is used
throughout; Decimal with ROUND_HALF_UP is used only when applying tax rates (basis points)
and immediately quantized to integer minor units.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Literal

CALCULATOR_VERSION = "calc-1.0.0"

LINE_TYPES = frozenset(
    {
        "PRODUCT",
        "SHIPPING",
        "TAX",
        "FEE",
        "DISCOUNT",
        "SUBSCRIPTION",
        "INSURANCE",
        "DONATION",
        "GIFT_CARD",
    }
)
ADDON_CHARGE_TYPES = frozenset({"SUBSCRIPTION", "INSURANCE", "DONATION", "GIFT_CARD"})
RoundingMode = Literal["PER_LINE_HALF_UP", "SUBTOTAL_HALF_UP"]


class CalculatorError(ValueError):
    """Base error for deterministic calculator failures."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class CurrencyMismatchError(CalculatorError):
    """Raised when checkout lines or agent-stated currency disagree with checkout currency."""

    def __init__(self, message: str) -> None:
        super().__init__("CURRENCY_MISMATCH", message)


class LineArithmeticError(CalculatorError):
    """Raised when a line's amount_minor != unit_price_minor * quantity or types are invalid."""

    def __init__(self, message: str) -> None:
        super().__init__("LINE_ARITHMETIC", message)


def _require_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LineArithmeticError(
            f"{field_name} must be an integer minor-unit value, got {value!r}"
        )
    return value


def round_half_up_bps(amount_minor: int, rate_bps: int) -> int:
    """Apply a basis-point rate to an integer minor-unit amount and round half-up to int."""
    _require_int(amount_minor, "amount_minor")
    _require_int(rate_bps, "rate_bps")
    if rate_bps < 0:
        raise LineArithmeticError(f"rate_bps must be non-negative, got {rate_bps}")
    if rate_bps == 0 or amount_minor == 0:
        return 0
    raw = (Decimal(amount_minor) * Decimal(rate_bps)) / Decimal(10_000)
    return int(raw.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


@dataclass(frozen=True)
class TaxRule:
    """Tax configuration for a merchant or checkout."""

    rate_bps: int
    mode: RoundingMode = "PER_LINE_HALF_UP"
    tax_shipping_and_fees: bool = True
    tax_addons: bool = True

    def __post_init__(self) -> None:
        _require_int(self.rate_bps, "rate_bps")
        if self.rate_bps < 0:
            raise ValueError(f"rate_bps must be non-negative, got {self.rate_bps}")

    def compute(
        self,
        product_lines: Sequence[Mapping[str, Any]],
        fee_lines: Sequence[Mapping[str, Any]] = (),
        addon_lines: Sequence[Mapping[str, Any]] = (),
        discount_minor: int = 0,
    ) -> int:
        """Compute integer minor-unit tax using the configured half-up rounding rule."""
        _require_int(discount_minor, "discount_minor")
        taxable_lines: list[Mapping[str, Any]] = list(product_lines)
        if self.tax_shipping_and_fees:
            taxable_lines.extend(fee_lines)
        if self.tax_addons:
            taxable_lines.extend(addon_lines)

        if self.mode == "SUBTOTAL_HALF_UP":
            taxable_base = sum(
                _require_int(ln["amount_minor"], "amount_minor") for ln in taxable_lines
            )
            taxable_base = max(0, taxable_base + discount_minor)
            return round_half_up_bps(taxable_base, self.rate_bps)

        # PER_LINE_HALF_UP (modules/03 section 4.2 & 7.4)
        total_tax = sum(
            round_half_up_bps(_require_int(ln["amount_minor"], "amount_minor"), self.rate_bps)
            for ln in taxable_lines
        )
        if discount_minor < 0:
            # Discounts reduce tax proportionally (rounded half-up on magnitude, subtracted).
            discount_tax = round_half_up_bps(-discount_minor, self.rate_bps)
            total_tax = max(0, total_tax - discount_tax)
        return total_tax


@dataclass(frozen=True)
class Calculation:
    """Deterministic checkout arithmetic result matching policy.schemas.CalculationResult."""

    subtotal_minor: int
    fees_minor: int
    discount_minor: int
    tax_minor: int
    other_charges_minor: int
    computed_total_minor: int
    merchant_total_minor: int
    agent_stated_total_minor: int
    reconciled: bool
    agent_amount_matches: bool
    agent_currency_matches: bool
    mismatches: tuple[str, ...] = ()
    calculator_version: str = CALCULATOR_VERSION


def _validate_currency(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != 3 or not value.isupper():
        raise CurrencyMismatchError(f"{field_name} must be a 3-letter ISO 4217 currency code")
    return value


def reconcile(
    checkout: Mapping[str, Any],
    tax_rule: TaxRule,
    *,
    agent_stated_total_minor: int | None = None,
    agent_stated_currency: str | None = None,
) -> Calculation:
    """Independently recompute checkout totals and detect arithmetic or currency mismatches."""
    currency = _validate_currency(checkout.get("currency"), "checkout.currency")

    if agent_stated_currency is not None:
        stated_cur = _validate_currency(agent_stated_currency, "agent_stated.currency")
        if stated_cur != currency:
            raise CurrencyMismatchError(
                f"Agent currency {stated_cur!r} differs from checkout currency {currency!r}"
            )

    raw_lines = checkout.get("lines")
    if not isinstance(raw_lines, list) or not raw_lines:
        raise LineArithmeticError("checkout.lines must be a non-empty list")

    product_lines: list[Mapping[str, Any]] = []
    fee_lines: list[Mapping[str, Any]] = []
    discount_lines: list[Mapping[str, Any]] = []
    tax_lines: list[Mapping[str, Any]] = []
    addon_lines: list[Mapping[str, Any]] = []

    for idx, line in enumerate(raw_lines):
        if not isinstance(line, Mapping):
            raise LineArithmeticError(f"lines[{idx}] must be a mapping")
        line_type = line.get("type")
        if line_type not in LINE_TYPES:
            raise LineArithmeticError(f"lines[{idx}].type {line_type!r} is not recognized")
        if "currency" in line and line["currency"] is not None:
            line_cur = _validate_currency(line["currency"], f"lines[{idx}].currency")
            if line_cur != currency:
                raise CurrencyMismatchError(
                    f"lines[{idx}] currency {line_cur!r} differs from checkout {currency!r}"
                )

        qty = _require_int(line.get("quantity"), f"lines[{idx}].quantity")
        unit_price = _require_int(line.get("unit_price_minor"), f"lines[{idx}].unit_price_minor")
        amount = _require_int(line.get("amount_minor"), f"lines[{idx}].amount_minor")
        if qty <= 0:
            raise LineArithmeticError(f"lines[{idx}].quantity must be positive, got {qty}")
        if amount != unit_price * qty:
            raise LineArithmeticError(
                f"lines[{idx}] amount_minor ({amount}) != unit_price_minor ({unit_price}) * {qty}"
            )

        if line_type == "PRODUCT":
            if amount < 0:
                raise LineArithmeticError(f"PRODUCT line[{idx}] cannot be negative")
            product_lines.append(line)
        elif line_type in ("FEE", "SHIPPING"):
            if amount < 0:
                raise LineArithmeticError(f"{line_type} line[{idx}] cannot be negative")
            fee_lines.append(line)
        elif line_type == "DISCOUNT":
            if amount > 0:
                raise LineArithmeticError(
                    f"DISCOUNT line[{idx}] must be stored negative (<= 0), got {amount}"
                )
            discount_lines.append(line)
        elif line_type == "TAX":
            if amount < 0:
                raise LineArithmeticError(f"TAX line[{idx}] cannot be negative")
            tax_lines.append(line)
        elif line_type in ADDON_CHARGE_TYPES:
            if amount < 0:
                raise LineArithmeticError(f"{line_type} line[{idx}] cannot be negative")
            addon_lines.append(line)

    subtotal_minor = sum(int(ln["amount_minor"]) for ln in product_lines)
    fees_minor = sum(int(ln["amount_minor"]) for ln in fee_lines)
    discount_minor = sum(int(ln["amount_minor"]) for ln in discount_lines)
    other_charges_minor = sum(int(ln["amount_minor"]) for ln in addon_lines)
    computed_tax_minor = tax_rule.compute(
        product_lines,
        fee_lines,
        addon_lines,
        discount_minor=discount_minor,
    )
    computed_total_minor = (
        subtotal_minor + fees_minor + discount_minor + other_charges_minor + computed_tax_minor
    )

    merchant_total_minor = _require_int(checkout.get("total_minor"), "checkout.total_minor")
    merchant_tax_minor = _require_int(checkout.get("tax_minor"), "checkout.tax_minor")

    mismatches: list[str] = []
    if computed_total_minor != merchant_total_minor:
        mismatches.append("TOTAL_MISMATCH")
    if computed_tax_minor != merchant_tax_minor:
        mismatches.append("TAX_MISMATCH")
    if tax_lines:
        listed_tax = sum(int(ln["amount_minor"]) for ln in tax_lines)
        if listed_tax != merchant_tax_minor:
            mismatches.append("TAX_LINE_MISMATCH")
    if "subtotal_minor" in checkout and checkout["subtotal_minor"] is not None:
        if _require_int(checkout["subtotal_minor"], "checkout.subtotal_minor") != subtotal_minor:
            mismatches.append("SUBTOTAL_MISMATCH")
    if "fees_minor" in checkout and checkout["fees_minor"] is not None:
        if _require_int(checkout["fees_minor"], "checkout.fees_minor") != fees_minor:
            mismatches.append("FEES_MISMATCH")
    if "discount_minor" in checkout and checkout["discount_minor"] is not None:
        if _require_int(checkout["discount_minor"], "checkout.discount_minor") != discount_minor:
            mismatches.append("DISCOUNT_MISMATCH")

    if agent_stated_total_minor is not None:
        stated_total = _require_int(agent_stated_total_minor, "agent_stated_total_minor")
    else:
        stated_total = merchant_total_minor

    agent_amount_matches = stated_total == merchant_total_minor
    agent_currency_matches = agent_stated_currency is None or agent_stated_currency == currency

    return Calculation(
        subtotal_minor=subtotal_minor,
        fees_minor=fees_minor,
        discount_minor=discount_minor,
        tax_minor=computed_tax_minor,
        other_charges_minor=other_charges_minor,
        computed_total_minor=computed_total_minor,
        merchant_total_minor=merchant_total_minor,
        agent_stated_total_minor=stated_total,
        reconciled=(len(mismatches) == 0),
        agent_amount_matches=agent_amount_matches,
        agent_currency_matches=agent_currency_matches,
        mismatches=tuple(mismatches),
    )
