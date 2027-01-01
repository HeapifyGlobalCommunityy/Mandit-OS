"""Unit and property-style tests for the Grounding deterministic calculator (R7)."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal
from typing import Any

import pytest

from mandit.grounding.calculator import (
    CALCULATOR_VERSION,
    CurrencyMismatchError,
    LineArithmeticError,
    TaxRule,
    reconcile,
    round_half_up_bps,
)


def _hand_tax(amount_minor: int, rate_bps: int) -> int:
    return int((Decimal(amount_minor) * rate_bps / 10_000).quantize(Decimal("1"), ROUND_HALF_UP))


def _build_fixture_case(idx: int) -> tuple[dict[str, Any], TaxRule, dict[str, int]]:
    unit_price = 10_001 + idx * 1_357
    qty = (idx % 3) + 1
    product_amount = unit_price * qty
    shipping = 0 if idx % 2 == 0 else 4_900 + (idx % 5) * 100
    fee = 0 if idx % 4 != 0 else 1_500 + idx * 25
    discount = 0 if idx % 3 != 0 else -(500 + idx * 50)
    rate_bps = (1800, 1200, 500, 2800, 0)[idx % 5]

    lines: list[dict[str, Any]] = [
        {
            "line_id": "l1",
            "type": "PRODUCT",
            "sku": f"SKU-{idx:03d}",
            "quantity": qty,
            "unit_price_minor": unit_price,
            "amount_minor": product_amount,
        }
    ]
    if shipping:
        lines.append(
            {
                "line_id": "l2",
                "type": "SHIPPING",
                "quantity": 1,
                "unit_price_minor": shipping,
                "amount_minor": shipping,
            }
        )
    if fee:
        lines.append(
            {
                "line_id": "l3",
                "type": "FEE",
                "quantity": 1,
                "unit_price_minor": fee,
                "amount_minor": fee,
            }
        )
    if discount:
        lines.append(
            {
                "line_id": "l4",
                "type": "DISCOUNT",
                "quantity": 1,
                "unit_price_minor": discount,
                "amount_minor": discount,
            }
        )

    tax = _hand_tax(product_amount, rate_bps)
    if shipping:
        tax += _hand_tax(shipping, rate_bps)
    if fee:
        tax += _hand_tax(fee, rate_bps)
    if discount < 0:
        tax = max(0, tax - _hand_tax(-discount, rate_bps))

    lines.append(
        {
            "line_id": "ltax",
            "type": "TAX",
            "quantity": 1,
            "unit_price_minor": tax,
            "amount_minor": tax,
        }
    )

    fees_total = shipping + fee
    total = product_amount + fees_total + discount + tax
    co = {
        "checkout_id": f"co_fx_{idx:03d}",
        "currency": "INR",
        "lines": lines,
        "subtotal_minor": product_amount,
        "fees_minor": fees_total,
        "discount_minor": discount,
        "tax_minor": tax,
        "total_minor": total,
    }
    expected = {
        "subtotal": product_amount,
        "fees": fees_total,
        "discount": discount,
        "tax": tax,
        "total": total,
    }
    return co, TaxRule(rate_bps=rate_bps), expected


@pytest.mark.parametrize("idx", range(50))
def test_matches_hand_computed_totals_for_50_fixtures(idx: int) -> None:
    co, rule, expected = _build_fixture_case(idx)
    calc = reconcile(
        co,
        rule,
        agent_stated_total_minor=expected["total"],
        agent_stated_currency="INR",
    )
    assert calc.reconciled is True
    assert calc.agent_amount_matches is True
    assert calc.agent_currency_matches is True
    assert calc.subtotal_minor == expected["subtotal"]
    assert calc.fees_minor == expected["fees"]
    assert calc.discount_minor == expected["discount"]
    assert calc.tax_minor == expected["tax"]
    assert calc.computed_total_minor == expected["total"]
    assert calc.merchant_total_minor == expected["total"]
    assert calc.calculator_version == CALCULATOR_VERSION


def test_half_up_rounding_edges() -> None:
    # 25 * 1000 / 10000 = 2.5 -> rounds half-up to 3
    assert round_half_up_bps(25, 1000) == 3
    # 24 * 1000 / 10000 = 2.4 -> rounds to 2
    assert round_half_up_bps(24, 1000) == 2
    # Croma ASUS TUF A15: 6482966 * 1800 / 10000 = 1166933.88 -> 1166934
    assert round_half_up_bps(6_482_966, 1800) == 1_166_934


def test_detects_merchant_total_and_tax_mismatches() -> None:
    co, rule, expected = _build_fixture_case(1)
    bad_total = {**co, "total_minor": expected["total"] + 1}
    calc = reconcile(bad_total, rule)
    assert calc.reconciled is False
    assert "TOTAL_MISMATCH" in calc.mismatches

    bad_tax = {**co, "tax_minor": expected["tax"] - 10}
    calc_tax = reconcile(bad_tax, rule)
    assert calc_tax.reconciled is False
    assert "TAX_MISMATCH" in calc_tax.mismatches


def test_detects_agent_stated_amount_mismatch() -> None:
    co, rule, expected = _build_fixture_case(2)
    calc = reconcile(co, rule, agent_stated_total_minor=expected["total"] - 500)
    assert calc.reconciled is True
    assert calc.agent_amount_matches is False
    assert calc.agent_stated_total_minor == expected["total"] - 500
    assert calc.computed_total_minor == expected["total"]


def test_rejects_currency_mismatch_line_arithmetic_and_floats() -> None:
    co, rule, _ = _build_fixture_case(0)

    with pytest.raises(CurrencyMismatchError):
        reconcile(co, rule, agent_stated_currency="USD")

    bad_line_cur = {
        **co,
        "lines": [{**co["lines"][0], "currency": "USD"}, *co["lines"][1:]],
    }
    with pytest.raises(CurrencyMismatchError):
        reconcile(bad_line_cur, rule)

    bad_arith = {
        **co,
        "lines": [
            {**co["lines"][0], "amount_minor": co["lines"][0]["amount_minor"] + 1},
            *co["lines"][1:],
        ],
    }
    with pytest.raises(LineArithmeticError):
        reconcile(bad_arith, rule)

    float_total = {**co, "total_minor": float(co["total_minor"])}
    with pytest.raises(LineArithmeticError):
        reconcile(float_total, rule)

    bool_qty = {
        **co,
        "lines": [{**co["lines"][0], "quantity": True}, *co["lines"][1:]],
    }
    with pytest.raises(LineArithmeticError):
        reconcile(bool_qty, rule)


def test_any_product_line_mutation_breaks_reconciliation() -> None:
    co, rule, _ = _build_fixture_case(7)
    mutated = {
        **co,
        "lines": [
            {
                **co["lines"][0],
                "unit_price_minor": co["lines"][0]["unit_price_minor"] + 100,
                "amount_minor": (co["lines"][0]["unit_price_minor"] + 100)
                * co["lines"][0]["quantity"],
            },
            *co["lines"][1:],
        ],
    }
    calc = reconcile(mutated, rule)
    assert calc.reconciled is False
    assert "TOTAL_MISMATCH" in calc.mismatches
