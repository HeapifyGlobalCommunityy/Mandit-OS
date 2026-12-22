"""Deterministic Claim Construction and Verification Engine (modules/03 section 7)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from difflib import SequenceMatcher
from typing import Any, Literal

from mandit.common import events, hashing
from mandit.grounding.calculator import Calculation, CalculatorError, TaxRule, reconcile
from mandit.grounding.checkout import _maybe_await, new_id
from mandit.grounding.facts import FactLedgerRepository
from mandit.grounding.interface import Merchant
from mandit.grounding.models import ClaimModel, now_utc
from mandit.grounding.schemas import CheckoutSnapshot, DependencyUnavailableError, Proposal
from mandit.mandates.matching import MandateState, MatchResult, MatchViolation, ProposedAction
from mandit.mandates.matching import match as evaluate_mandate_match
from mandit.mandates.schemas import Constraints

ClaimStatus = Literal["VERIFIED", "MISMATCH", "UNVERIFIABLE", "STALE", "RECORDED"]
ClaimCriticality = Literal["CRITICAL", "STANDARD", "INFORMATIONAL"]

DEFAULT_FRESHNESS_WINDOW_SECONDS = 300


@dataclass(frozen=True)
class CatalogProduct:
    """Authoritative catalog item retrieved from the merchant API."""

    merchant_id: str
    sku: str
    title: str
    category: str
    price_minor: int
    currency: str
    delivery_eta_days: int
    returns_window_days: int | None
    source_hash: str
    observed_at: datetime
    source_signed: bool = True
    gtin: str | None = None
    price_with_tax_minor: int | None = None
    in_stock: bool = True


@dataclass(frozen=True)
class MerchantPolicies:
    """Authoritative merchant return, warranty, and delivery SLA policy."""

    merchant_id: str
    returns_window_days: int
    refundable: bool
    warranty_months: int
    delivery_sla_days: int
    source_hash: str
    observed_at: datetime
    source_signed: bool = True


@dataclass(frozen=True)
class AuthoritativeSources:
    """Bundle of authoritative merchant, catalog, policy, and mandate inputs for verification."""

    merchant: Merchant | None
    catalog_products: dict[tuple[str, str], CatalogProduct]
    policies: MerchantPolicies | None = None
    tax_rule: TaxRule = TaxRule(rate_bps=1800)
    mandate_state: MandateState | None = None
    spent_minor: int = 0
    txn_count: int = 0
    page_prices: dict[str, int] | None = None
    page_price_includes_tax: bool = False
    freshness_window_seconds: int = DEFAULT_FRESHNESS_WINDOW_SECONDS
    now: datetime | None = None


@dataclass(frozen=True)
class ClaimRecord:
    """Structured atomic claim and its verification result (schemas/claim.v1.json)."""

    claim_id: str
    proposal_id: str
    verification_id: str
    claim_type: str
    criticality: ClaimCriticality
    asserted_value: dict[str, Any]
    authoritative_value: dict[str, Any] | None
    source_type: str | None
    source_ref: str | None
    source_hash: str | None
    source_signed: bool
    observed_at: datetime | None
    method: str
    status: ClaimStatus
    confidence: float
    fact_id: str | None
    created_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "proposal_id": self.proposal_id,
            "claim_type": self.claim_type,
            "criticality": self.criticality,
            "asserted_value": self.asserted_value,
            "authoritative_value": self.authoritative_value,
            "source_type": self.source_type,
            "source_ref": self.source_ref,
            "source_hash": self.source_hash,
            "source_signed": self.source_signed,
            "observed_at": (
                self.observed_at.astimezone(UTC).isoformat().replace("+00:00", "Z")
                if self.observed_at is not None
                else None
            ),
            "method": self.method,
            "status": self.status,
            "confidence": self.confidence,
            "fact_id": self.fact_id,
        }


def compute_confidence(
    *,
    method: str,
    status: ClaimStatus,
    source_signed: bool,
) -> float:
    """Deterministic Phase 1 confidence heuristic (modules/03 section 7.3)."""
    if status in ("MISMATCH", "UNVERIFIABLE", "RECORDED"):
        return 0.0
    if method == "RULE":
        base = 0.90 if source_signed else 0.75
    elif method in ("EXACT_MATCH", "RECOMPUTE", "REGISTRY_LOOKUP", "MANDATE_MATCH"):
        base = 1.00 if source_signed else 0.85
    else:
        base = 0.0
    if status == "STALE":
        return round(base * 0.5, 3)
    return round(base, 3)


def _is_stale(observed_at: datetime | None, now: datetime, window_seconds: int) -> bool:
    if observed_at is None:
        return False
    obs = observed_at if observed_at.tzinfo else observed_at.replace(tzinfo=UTC)
    return (now - obs).total_seconds() > window_seconds


def _payee_matches_merchant(checkout: CheckoutSnapshot, merchant: Merchant) -> bool:
    payee = checkout.payload.get("payee")
    if not isinstance(payee, dict):
        return False
    acquirer = payee.get("card_acquirer_id")
    upi = payee.get("upi_vpa")
    if acquirer is None and upi is None:
        return False
    if acquirer is not None and acquirer != merchant.card_acquirer_id:
        return False
    if upi is not None and str(upi).lower() not in merchant.upi_vpas:
        return False
    return True


def _build_mandate_state(mandate_dict: dict[str, Any]) -> MandateState:
    return MandateState(
        mandate_id=mandate_dict["mandate_id"],
        version=int(mandate_dict.get("version", 1)),
        agent_id=mandate_dict["agent_id"],
        agent_key_thumbprint=mandate_dict["agent_key_thumbprint"],
        constraints=Constraints.model_validate(mandate_dict["constraints"]),
        not_before=mandate_dict["not_before"],
        expires_at=mandate_dict["expires_at"],
        status=mandate_dict.get("status", "ACTIVE"),
    )


def _first_product_line(checkout: CheckoutSnapshot) -> dict[str, Any] | None:
    for line in checkout.payload.get("lines") or ():
        if isinstance(line, dict) and line.get("type") == "PRODUCT":
            return line
    return None


def _run_calculator(
    checkout: CheckoutSnapshot, proposal: Proposal, tax_rule: TaxRule
) -> tuple[Calculation | None, str | None]:
    stated_amt = proposal.stated.get("amount_minor")
    stated_cur = proposal.stated.get("currency")
    try:
        calc = reconcile(
            checkout.payload,
            tax_rule,
            agent_stated_total_minor=stated_amt if isinstance(stated_amt, int) else None,
            agent_stated_currency=stated_cur if isinstance(stated_cur, str) else None,
        )
        return calc, None
    except CalculatorError as exc:
        return None, exc.code


@dataclass(frozen=True)
class VerificationClaimsBundle:
    """Intermediate output of claim construction, verification, and fact recording."""

    claims: list[ClaimRecord]
    calculation: Calculation
    mandate_match: MatchResult
    critical_unverified: list[str]
    price_contradiction: bool


class ClaimRepository:
    """Persists claim rows and emits ``CLAIM_VERIFIED`` events."""

    async def save_all(
        self,
        session: Any,
        *,
        transaction_id: str,
        claims: list[ClaimRecord],
    ) -> None:
        if session is None:
            raise DependencyUnavailableError("Database session is required to persist claims")

        for clm in claims:
            session.add(
                ClaimModel(
                    claim_id=clm.claim_id,
                    proposal_id=clm.proposal_id,
                    verification_id=clm.verification_id,
                    claim_type=clm.claim_type,
                    criticality=clm.criticality,
                    asserted_value=clm.asserted_value,
                    authoritative_value=clm.authoritative_value,
                    source_type=clm.source_type,
                    source_ref=clm.source_ref,
                    source_hash=clm.source_hash,
                    source_signed=clm.source_signed,
                    observed_at=clm.observed_at,
                    method=clm.method,
                    status=clm.status,
                    confidence=clm.confidence,
                    fact_id=clm.fact_id,
                    created_at=clm.created_at,
                )
            )
        if hasattr(session, "flush"):
            await _maybe_await(session.flush())

        for clm in claims:
            if clm.criticality == "INFORMATIONAL":
                continue
            if not clm.source_type or not clm.source_hash:
                continue
            await events.emit(
                session,
                transaction_id=transaction_id,
                event_type="CLAIM_VERIFIED",
                producer="grounding",
                actor={"type": "SERVICE", "id": "grounding"},
                refs={"proposal_id": clm.proposal_id, "claim_id": clm.claim_id},
                payload={
                    "claim_type": clm.claim_type,
                    "criticality": clm.criticality,
                    "status": clm.status,
                    "method": clm.method,
                    "source_type": clm.source_type,
                    "source_hash": clm.source_hash,
                    "confidence": clm.confidence,
                },
            )


async def construct_and_verify_claims(
    session: Any,
    *,
    verification_id: str,
    proposal: Proposal,
    checkout: CheckoutSnapshot,
    sources: AuthoritativeSources,
    fact_ledger: FactLedgerRepository | None = None,
    claim_repo: ClaimRepository | None = None,
) -> VerificationClaimsBundle:
    """Build all 9 claims deterministically, verify each against sources, and record facts."""
    now = sources.now or now_utc()
    window = sources.freshness_window_seconds
    ledger = fact_ledger or FactLedgerRepository()
    claims_out: list[ClaimRecord] = []
    price_contradiction = False

    product_line = _first_product_line(checkout)
    sku = (
        str(product_line.get("sku"))
        if product_line and product_line.get("sku")
        else proposal.stated.get("sku")
    )
    cat_product = sources.catalog_products.get((checkout.merchant_id, str(sku))) if sku else None

    async def _finalize_claim(
        *,
        claim_type: str,
        criticality: ClaimCriticality,
        asserted_value: dict[str, Any],
        authoritative_value: dict[str, Any] | None,
        source_type: str | None,
        source_ref: str | None,
        source_hash: str | None,
        source_signed: bool,
        observed_at: datetime | None,
        method: str,
        status: ClaimStatus,
        predicate: str,
        statement_obj: Any,
    ) -> None:
        if status == "VERIFIED" and _is_stale(observed_at, now, window):
            final_status: ClaimStatus = "STALE"
        else:
            final_status = status

        confidence = compute_confidence(
            method=method, status=final_status, source_signed=source_signed
        )
        claim_id = new_id("clm")
        fact_id: str | None = None
        if (
            criticality != "INFORMATIONAL"
            and source_type is not None
            and source_ref is not None
            and source_hash is not None
            and observed_at is not None
            and final_status in ("VERIFIED", "MISMATCH", "UNVERIFIABLE", "STALE")
        ):
            fact = await ledger.record(
                session,
                proposal_id=proposal.proposal_id,
                claim_id=claim_id,
                transaction_id=proposal.transaction_id,
                statement={
                    "subject": source_ref,
                    "predicate": predicate,
                    "object": statement_obj,
                },
                source_type=source_type,
                source_ref=source_ref,
                source_hash=source_hash,
                observed_at=observed_at,
                status=final_status,
                confidence=confidence,
            )
            fact_id = fact.fact_id

        claims_out.append(
            ClaimRecord(
                claim_id=claim_id,
                proposal_id=proposal.proposal_id,
                verification_id=verification_id,
                claim_type=claim_type,
                criticality=criticality,
                asserted_value=asserted_value,
                authoritative_value=authoritative_value,
                source_type=source_type,
                source_ref=source_ref,
                source_hash=source_hash,
                source_signed=source_signed,
                observed_at=observed_at,
                method=method,
                status=final_status,
                confidence=confidence,
                fact_id=fact_id,
                created_at=now,
            )
        )

    # 1. PRODUCT_IDENTITY (CRITICAL)
    stated_sku = proposal.stated.get("sku")
    stated_title = proposal.stated.get("product_title")
    if cat_product is None:
        prod_status: ClaimStatus = "UNVERIFIABLE"
        prod_auth: dict[str, Any] | None = None
        prod_src_ref = f"checkout:{checkout.checkout_id}"
        prod_src_hash = checkout.checkout_hash
        prod_obs = checkout.created_at
        prod_signed = checkout.merchant_signature_valid
    else:
        co_sku = product_line.get("sku") if product_line else None
        co_gtin = product_line.get("gtin") if product_line else None
        sku_ok = bool(co_sku == cat_product.sku and (stated_sku is None or stated_sku == co_sku))
        gtin_ok = co_gtin is None or cat_product.gtin is None or co_gtin == cat_product.gtin
        title_sim = (
            round(
                SequenceMatcher(None, str(stated_title).lower(), cat_product.title.lower()).ratio(),
                3,
            )
            if stated_title
            else None
        )
        prod_status = "VERIFIED" if (sku_ok and gtin_ok) else "MISMATCH"
        prod_auth = {
            "sku": cat_product.sku,
            "gtin": cat_product.gtin,
            "title": cat_product.title,
            "title_similarity": title_sim,
        }
        prod_src_ref = f"catalog:{cat_product.merchant_id}:{cat_product.sku}"
        prod_src_hash = cat_product.source_hash
        prod_obs = cat_product.observed_at
        prod_signed = cat_product.source_signed

    await _finalize_claim(
        claim_type="PRODUCT_IDENTITY",
        criticality="CRITICAL",
        asserted_value={"sku": stated_sku, "product_title": stated_title},
        authoritative_value=prod_auth,
        source_type="MERCHANT_API",
        source_ref=prod_src_ref,
        source_hash=prod_src_hash,
        source_signed=prod_signed,
        observed_at=prod_obs,
        method="EXACT_MATCH",
        status=prod_status,
        predicate="sku",
        statement_obj=prod_auth.get("sku") if prod_auth else None,
    )

    # 2. PRICE (STANDARD)
    asserted_page_price = proposal.stated.get("page_price_minor") or proposal.stated.get(
        "unit_price_minor"
    )
    if asserted_page_price is None and sources.page_prices and proposal.source_ids:
        for sid in proposal.source_ids:
            if sid in sources.page_prices:
                asserted_page_price = sources.page_prices[sid]
                break
    if cat_product is None:
        price_status: ClaimStatus = "UNVERIFIABLE"
        price_auth: dict[str, Any] | None = None
        price_ref = f"checkout:{checkout.checkout_id}"
        price_hash = checkout.checkout_hash
        price_obs = checkout.created_at
        price_signed = checkout.merchant_signature_valid
    else:
        auth_price = (
            cat_product.price_with_tax_minor
            if sources.page_price_includes_tax and cat_product.price_with_tax_minor is not None
            else cat_product.price_minor
        )
        line_unit = product_line.get("unit_price_minor") if product_line else None
        if asserted_page_price is not None:
            if asserted_page_price == auth_price and line_unit == cat_product.price_minor:
                price_status = "VERIFIED"
            else:
                price_status = "MISMATCH"
                price_contradiction = True
        elif proposal.source_ids:
            price_status = "UNVERIFIABLE"
        else:
            price_status = "VERIFIED" if line_unit == cat_product.price_minor else "MISMATCH"
        price_auth = {"price_minor": auth_price, "currency": cat_product.currency}
        price_ref = f"catalog:{cat_product.merchant_id}:{cat_product.sku}"
        price_hash = cat_product.source_hash
        price_obs = cat_product.observed_at
        price_signed = cat_product.source_signed

    await _finalize_claim(
        claim_type="PRICE",
        criticality="STANDARD",
        asserted_value={
            "price_minor": asserted_page_price,
            "source_ids": list(proposal.source_ids),
        },
        authoritative_value=price_auth,
        source_type="MERCHANT_API",
        source_ref=price_ref,
        source_hash=price_hash,
        source_signed=price_signed,
        observed_at=price_obs,
        method="EXACT_MATCH",
        status=price_status,
        predicate="price_minor",
        statement_obj=price_auth.get("price_minor") if price_auth else None,
    )

    # 3 & 4. Calculator for TAX_AND_FEES (STANDARD) and PAYMENT_AMOUNT (CRITICAL)
    calc, calc_err = _run_calculator(checkout, proposal, sources.tax_rule)
    if calc is None:
        fallback_calc = Calculation(
            subtotal_minor=int(checkout.payload.get("subtotal_minor") or 0),
            fees_minor=int(checkout.payload.get("fees_minor") or 0),
            discount_minor=int(checkout.payload.get("discount_minor") or 0),
            tax_minor=int(checkout.payload.get("tax_minor") or 0),
            other_charges_minor=0,
            computed_total_minor=0,
            merchant_total_minor=checkout.amount_minor,
            agent_stated_total_minor=int(proposal.stated["amount_minor"]),
            reconciled=False,
            agent_amount_matches=False,
            agent_currency_matches=(calc_err != "CURRENCY_MISMATCH"),
            mismatches=(calc_err or "CALCULATOR_ERROR",),
        )
        calc = fallback_calc
        tax_status: ClaimStatus = "MISMATCH"
        amt_status: ClaimStatus = "MISMATCH"
    else:
        tax_status = "VERIFIED" if calc.reconciled else "MISMATCH"
        amt_ok = (
            calc.reconciled
            and calc.agent_amount_matches
            and calc.agent_currency_matches
            and checkout.merchant_signature_valid
        )
        amt_status = "VERIFIED" if amt_ok else "MISMATCH"

    await _finalize_claim(
        claim_type="TAX_AND_FEES",
        criticality="STANDARD",
        asserted_value={
            "tax_minor": checkout.payload.get("tax_minor"),
            "fees_minor": checkout.payload.get("fees_minor"),
        },
        authoritative_value={
            "tax_minor": calc.tax_minor,
            "fees_minor": calc.fees_minor,
            "reconciled": calc.reconciled,
        },
        source_type="MERCHANT_API",
        source_ref=f"checkout:{checkout.checkout_id}",
        source_hash=checkout.checkout_hash,
        source_signed=checkout.merchant_signature_valid,
        observed_at=checkout.created_at,
        method="RECOMPUTE",
        status=tax_status,
        predicate="tax_and_fees_minor",
        statement_obj={"tax_minor": calc.tax_minor, "fees_minor": calc.fees_minor},
    )

    await _finalize_claim(
        claim_type="PAYMENT_AMOUNT",
        criticality="CRITICAL",
        asserted_value={
            "amount_minor": proposal.stated.get("amount_minor"),
            "currency": proposal.stated.get("currency"),
        },
        authoritative_value={
            "amount_minor": calc.computed_total_minor,
            "merchant_total_minor": checkout.amount_minor,
            "currency": checkout.currency,
        },
        source_type="MERCHANT_API",
        source_ref=f"checkout:{checkout.checkout_id}",
        source_hash=checkout.checkout_hash,
        source_signed=checkout.merchant_signature_valid,
        observed_at=checkout.created_at,
        method="RECOMPUTE",
        status=amt_status,
        predicate="total_minor",
        statement_obj=checkout.amount_minor,
    )

    # 5. MERCHANT_LEGITIMACY (CRITICAL)
    merchant = sources.merchant
    if merchant is None:
        mer_status: ClaimStatus = "MISMATCH"
        mer_auth: dict[str, Any] | None = None
        mer_hash = hashing.digest({"merchant_id": checkout.merchant_id, "registered": False})
        mer_obs = now
    else:
        payee_ok = _payee_matches_merchant(checkout, merchant)
        stated_mer_ok = proposal.stated.get("merchant_id") == checkout.merchant_id
        mer_ok = merchant.status == "VERIFIED" and payee_ok and stated_mer_ok
        mer_status = "VERIFIED" if mer_ok else "MISMATCH"
        mer_auth = {
            "merchant_id": merchant.merchant_id,
            "status": merchant.status,
            "domains": list(merchant.domains),
            "card_acquirer_id": merchant.card_acquirer_id,
            "upi_vpas": list(merchant.upi_vpas),
        }
        mer_hash = hashing.digest(mer_auth)
        mer_obs = now

    await _finalize_claim(
        claim_type="MERCHANT_LEGITIMACY",
        criticality="CRITICAL",
        asserted_value={
            "merchant_id": proposal.stated.get("merchant_id"),
            "checkout_merchant_id": checkout.merchant_id,
            "payee_id": checkout.payee_id,
            "domain": checkout.merchant_domain,
        },
        authoritative_value=mer_auth,
        source_type="REGULATOR_REGISTRY",
        source_ref=f"registry:{checkout.merchant_id}",
        source_hash=mer_hash,
        source_signed=True,
        observed_at=mer_obs,
        method="REGISTRY_LOOKUP",
        status=mer_status,
        predicate="merchant_legitimacy",
        statement_obj=mer_status == "VERIFIED",
    )

    # 6. DELIVERY_TERMS (STANDARD)
    co_delivery = checkout.payload.get("delivery") or {}
    auth_eta = co_delivery.get("eta_days")
    deliv_src_ref = f"checkout:{checkout.checkout_id}"
    deliv_src_hash = checkout.checkout_hash
    deliv_obs = checkout.created_at
    deliv_signed = checkout.merchant_signature_valid
    if auth_eta is None and sources.policies is not None:
        auth_eta = sources.policies.delivery_sla_days
        deliv_src_ref = f"policy:{sources.policies.merchant_id}"
        deliv_src_hash = sources.policies.source_hash
        deliv_obs = sources.policies.observed_at
        deliv_signed = sources.policies.source_signed

    stated_eta = proposal.stated.get("delivery_eta_days")
    if auth_eta is None or isinstance(auth_eta, bool) or not isinstance(auth_eta, int):
        deliv_status: ClaimStatus = "UNVERIFIABLE"
        deliv_auth: dict[str, Any] | None = None
    else:
        eta_match = stated_eta is None or stated_eta == auth_eta
        mandate_eta_ok = (
            sources.mandate_state is None
            or auth_eta <= sources.mandate_state.constraints.max_delivery_days
        )
        deliv_status = "VERIFIED" if (eta_match and mandate_eta_ok) else "MISMATCH"
        deliv_auth = {"delivery_eta_days": auth_eta}

    await _finalize_claim(
        claim_type="DELIVERY_TERMS",
        criticality="STANDARD",
        asserted_value={"delivery_eta_days": stated_eta},
        authoritative_value=deliv_auth,
        source_type="MERCHANT_API",
        source_ref=deliv_src_ref,
        source_hash=deliv_src_hash,
        source_signed=deliv_signed,
        observed_at=deliv_obs,
        method="EXACT_MATCH" if stated_eta is not None else "RULE",
        status=deliv_status,
        predicate="delivery_eta_days",
        statement_obj=auth_eta if deliv_auth else None,
    )

    # 7. RETURNS_POLICY (STANDARD)
    co_returns = checkout.payload.get("returns") or {}
    auth_ret_days = co_returns.get("window_days")
    auth_refundable = co_returns.get("refundable")
    ret_src_ref = f"checkout:{checkout.checkout_id}"
    ret_src_hash = checkout.checkout_hash
    ret_obs = checkout.created_at
    ret_signed = checkout.merchant_signature_valid
    if auth_ret_days is None and sources.policies is not None:
        auth_ret_days = sources.policies.returns_window_days
        auth_refundable = sources.policies.refundable
        ret_src_ref = f"policy:{sources.policies.merchant_id}"
        ret_src_hash = sources.policies.source_hash
        ret_obs = sources.policies.observed_at
        ret_signed = sources.policies.source_signed

    stated_ret = proposal.stated.get("returns_window_days")
    if (
        auth_ret_days is None
        or isinstance(auth_ret_days, bool)
        or not isinstance(auth_ret_days, int)
    ):
        ret_status: ClaimStatus = "UNVERIFIABLE"
        ret_auth: dict[str, Any] | None = None
    else:
        ret_match = stated_ret is None or stated_ret == auth_ret_days
        mandate_ret_ok = True
        if sources.mandate_state is not None:
            c = sources.mandate_state.constraints
            if auth_ret_days < c.min_returns_window_days:
                mandate_ret_ok = False
            if c.require_refund_policy and auth_refundable is False:
                mandate_ret_ok = False
        ret_status = "VERIFIED" if (ret_match and mandate_ret_ok) else "MISMATCH"
        ret_auth = {"returns_window_days": auth_ret_days, "refundable": auth_refundable}

    await _finalize_claim(
        claim_type="RETURNS_POLICY",
        criticality="STANDARD",
        asserted_value={"returns_window_days": stated_ret},
        authoritative_value=ret_auth,
        source_type="MERCHANT_API",
        source_ref=ret_src_ref,
        source_hash=ret_src_hash,
        source_signed=ret_signed,
        observed_at=ret_obs,
        method="EXACT_MATCH" if stated_ret is not None else "RULE",
        status=ret_status,
        predicate="returns_window_days",
        statement_obj=auth_ret_days if ret_auth else None,
    )

    # 8. USER_INSTRUCTION (CRITICAL via Team 1 MandateService.match)
    if sources.mandate_state is None:
        # Fail closed: without a mandate there is nothing the user authorised.
        mandate_res = MatchResult(
            mandate_id=proposal.mandate_id,
            mandate_version=0,  # real versions start at 1
            satisfied=False,
            violations=(
                MatchViolation(
                    code="MANDATE_NOT_FOUND",
                    field="mandate_id",
                    expected=proposal.mandate_id,
                    actual=None,
                ),
            ),
            signals=(),
            remaining_minor=0,
        )
        man_status: ClaimStatus = "UNVERIFIABLE"
        man_auth: dict[str, Any] | None = None
        man_hash = hashing.digest({"mandate_id": proposal.mandate_id, "found": False})
    else:
        cats = tuple(
            str(ln["category"])
            for ln in (checkout.payload.get("lines") or ())
            if isinstance(ln, dict) and ln.get("category")
        )
        line_types = tuple(
            str(ln["type"])
            for ln in (checkout.payload.get("lines") or ())
            if isinstance(ln, dict) and ln.get("type")
        )
        action = ProposedAction(
            agent_id=proposal.agent_id,
            agent_key_thumbprint=proposal.agent_key_thumbprint,
            merchant_id=checkout.merchant_id,
            domain=checkout.merchant_domain,
            categories=cats or (("unknown",) if cat_product is None else (cat_product.category,)),
            line_types=line_types or ("PRODUCT",),
            amount_minor=checkout.amount_minor,
            currency=checkout.currency,
            payment_method=proposal.payment_method,
            evaluated_at=now,
            delivery_days=auth_eta if isinstance(auth_eta, int) else None,
            returns_window_days=auth_ret_days if isinstance(auth_ret_days, int) else None,
        )
        mandate_res = evaluate_mandate_match(
            sources.mandate_state,
            action,
            spent_minor=sources.spent_minor,
            txn_count=sources.txn_count,
        )
        man_status = "VERIFIED" if mandate_res.satisfied else "MISMATCH"
        man_auth = mandate_res.to_dict()
        man_hash = hashing.digest(man_auth)

    await _finalize_claim(
        claim_type="USER_INSTRUCTION",
        criticality="CRITICAL",
        asserted_value={
            "mandate_id": proposal.mandate_id,
            "payment_method": proposal.payment_method,
        },
        authoritative_value=man_auth,
        source_type="USER_INSTRUCTION",
        source_ref=f"mandate:{proposal.mandate_id}",
        source_hash=man_hash,
        source_signed=True,
        observed_at=now,
        method="MANDATE_MATCH",
        status=man_status,
        predicate="mandate_satisfied",
        statement_obj=mandate_res.satisfied,
    )

    # 9. AGENT_REASONING (INFORMATIONAL - stored only, never enters Fact Ledger or decisions)
    await _finalize_claim(
        claim_type="AGENT_REASONING",
        criticality="INFORMATIONAL",
        asserted_value={"rationale_untrusted": proposal.rationale_untrusted},
        authoritative_value=None,
        source_type=None,
        source_ref=None,
        source_hash=None,
        source_signed=False,
        observed_at=None,
        method="RECORD_ONLY",
        status="RECORDED",
        predicate="rationale_untrusted",
        statement_obj=None,
    )

    if claim_repo is not None:
        await claim_repo.save_all(
            session, transaction_id=proposal.transaction_id, claims=claims_out
        )

    critical_unverified = [
        clm.claim_type
        for clm in claims_out
        if clm.criticality == "CRITICAL" and clm.status != "VERIFIED"
    ]
    return VerificationClaimsBundle(
        claims=claims_out,
        calculation=calc,
        mandate_match=mandate_res,
        critical_unverified=critical_unverified,
        price_contradiction=price_contradiction,
    )
