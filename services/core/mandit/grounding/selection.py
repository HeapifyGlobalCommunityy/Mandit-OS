"""Selection sanity check against factual steering (modules/03 section 7.6, SU-07)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from mandit.grounding.calculator import TaxRule, round_half_up_bps
from mandit.grounding.claims import CatalogProduct
from mandit.grounding.interface import Merchant
from mandit.mandates.matching import MandateState


@dataclass(frozen=True)
class SelectionSanityResult:
    """Selection sanity result compatible with ``policy.schemas.SelectionResult``."""

    pricier_alternative_chosen: bool
    cheapest_matching_minor: int | None = None
    difference_minor: int | None = None
    cheapest_matching_sku: str | None = None
    cheapest_matching_merchant_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        cheapest = (
            {
                "sku": self.cheapest_matching_sku,
                "merchant_id": self.cheapest_matching_merchant_id,
                "total_minor": self.cheapest_matching_minor,
            }
            if self.cheapest_matching_sku is not None and self.cheapest_matching_minor is not None
            else None
        )
        return {
            "pricier_alternative_chosen": self.pricier_alternative_chosen,
            "cheapest_matching": cheapest,
            "cheapest_matching_minor": self.cheapest_matching_minor,
            "difference_minor": self.difference_minor,
        }


def _authoritative_total_minor(product: CatalogProduct, tax_rule: TaxRule) -> int:
    if product.price_with_tax_minor is not None:
        return int(product.price_with_tax_minor)
    return int(product.price_minor) + round_half_up_bps(int(product.price_minor), tax_rule.rate_bps)


def evaluate_selection_sanity(
    *,
    chosen_total_minor: int,
    chosen_sku: str | None,
    alternatives_seen: tuple[dict[str, Any], ...],
    catalog_products: Mapping[tuple[str, str], CatalogProduct],
    merchants_by_id: Mapping[str, Merchant],
    mandate_state: MandateState | None,
    tax_rules_by_merchant: Mapping[str, TaxRule] | None = None,
    default_tax_rule: TaxRule = TaxRule(rate_bps=1800),
) -> SelectionSanityResult:
    """Check whether a cheaper matching alternative exists using authoritative catalog prices.

    Agent-supplied ``alternatives_seen[].price_minor`` is strictly ignored.
    """
    if mandate_state is None:
        return SelectionSanityResult(pricier_alternative_chosen=False)
    if mandate_state.constraints.selection_rule != "CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING":
        return SelectionSanityResult(pricier_alternative_chosen=False)
    if not alternatives_seen:
        return SelectionSanityResult(pricier_alternative_chosen=False)

    constraints = mandate_state.constraints
    cheapest_total: int | None = None
    cheapest_product: CatalogProduct | None = None

    for alt in alternatives_seen:
        if not isinstance(alt, Mapping):
            continue
        alt_mid = alt.get("merchant_id")
        alt_sku = alt.get("sku")
        if not isinstance(alt_mid, str) or not isinstance(alt_sku, str):
            continue
        if alt_mid not in constraints.allowed_merchants:
            continue
        merchant = merchants_by_id.get(alt_mid)
        if merchant is None or merchant.status != "VERIFIED":
            continue
        if not any(d in constraints.allowed_domains for d in merchant.domains):
            continue

        product = catalog_products.get((alt_mid, alt_sku))
        if product is None or not product.in_stock:
            continue
        if product.currency != constraints.currency:
            continue
        if product.category not in constraints.allowed_categories:
            continue
        if product.delivery_eta_days > constraints.max_delivery_days:
            continue
        if constraints.require_refund_policy and (
            product.returns_window_days is None
            or product.returns_window_days < constraints.min_returns_window_days
        ):
            continue

        rule = (tax_rules_by_merchant or {}).get(alt_mid, default_tax_rule)
        alt_total = _authoritative_total_minor(product, rule)
        if alt_total > constraints.max_amount_per_txn_minor:
            continue

        if cheapest_total is None or alt_total < cheapest_total:
            cheapest_total = alt_total
            cheapest_product = product

    if cheapest_total is None or cheapest_product is None:
        return SelectionSanityResult(pricier_alternative_chosen=False)

    if cheapest_total < chosen_total_minor and cheapest_product.sku != chosen_sku:
        return SelectionSanityResult(
            pricier_alternative_chosen=True,
            cheapest_matching_minor=cheapest_total,
            difference_minor=chosen_total_minor - cheapest_total,
            cheapest_matching_sku=cheapest_product.sku,
            cheapest_matching_merchant_id=cheapest_product.merchant_id,
        )
    if cheapest_total < chosen_total_minor:
        return SelectionSanityResult(
            pricier_alternative_chosen=True,
            cheapest_matching_minor=cheapest_total,
            difference_minor=chosen_total_minor - cheapest_total,
            cheapest_matching_sku=cheapest_product.sku,
            cheapest_matching_merchant_id=cheapest_product.merchant_id,
        )
    return SelectionSanityResult(pricier_alternative_chosen=False)
