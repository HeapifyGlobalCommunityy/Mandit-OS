"""Proposal verification orchestration, persistence, and fresh re-verification (R9-R12)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import desc, select

from mandit.common import events, hashing
from mandit.grounding.abstentions import AbstentionRepository, build_abstentions_for_claims
from mandit.grounding.calculator import CALCULATOR_VERSION, TaxRule
from mandit.grounding.checkout import _maybe_await, new_id
from mandit.grounding.claims import (
    AuthoritativeSources,
    CatalogProduct,
    ClaimRepository,
    MerchantPolicies,
    _build_mandate_state,
    _first_product_line,
    construct_and_verify_claims,
)
from mandit.grounding.facts import FactLedgerRepository
from mandit.grounding.interface import (
    CheckoutSnapshotService,
    MandateLookup,
    Merchant,
    MerchantDirectory,
    ProposalService,
)
from mandit.grounding.models import ClaimModel, VerificationModel, ensure_tz, now_utc
from mandit.grounding.schemas import (
    CheckoutNotFoundError,
    CheckoutSnapshot,
    DependencyUnavailableError,
    Proposal,
    ProposalNotFoundError,
)
from mandit.grounding.selection import SelectionSanityResult, evaluate_selection_sanity
from mandit.grounding.trust_score import (
    TrustScoreResult,
    compute_trust_score,
    emit_trust_score_event,
)

VERIFIER_VERSION = "verify-1.0.0"


@dataclass(frozen=True)
class CalculationSummary:
    """Calculation block matching ``mandit.policy.schemas.CalculationResult``."""

    computed_total_minor: int
    merchant_total_minor: int
    agent_stated_total_minor: int
    reconciled: bool
    calculator_version: str
    subtotal_minor: int = 0
    fees_minor: int | None = None
    discount_minor: int = 0
    tax_minor: int | None = None
    agent_stated_merchant_id: str | None = None
    agent_stated_currency: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "subtotal_minor": self.subtotal_minor,
            "fees_minor": self.fees_minor,
            "discount_minor": self.discount_minor,
            "tax_minor": self.tax_minor,
            "computed_total_minor": self.computed_total_minor,
            "merchant_total_minor": self.merchant_total_minor,
            "agent_stated_total_minor": self.agent_stated_total_minor,
            "reconciled": self.reconciled,
            "calculator_version": self.calculator_version,
            "agent_stated_merchant_id": self.agent_stated_merchant_id,
            "agent_stated_currency": self.agent_stated_currency,
        }


@dataclass(frozen=True)
class MandateMatchSummary:
    """Mandate match block matching ``mandit.policy.schemas.MandateMatchResult``."""

    satisfied: bool
    violations: tuple[str, ...] = ()
    signals: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "satisfied": self.satisfied,
            "violations": list(self.violations),
            "signals": list(self.signals),
        }


@dataclass(frozen=True)
class VerificationReport:
    """Complete verification report matching ``mandit.policy.schemas.VerificationReport``."""

    verification_id: str
    proposal_id: str
    proposal_hash: str
    attempt: int
    checkout: CheckoutSnapshot
    calculation: CalculationSummary
    mandate_match: MandateMatchSummary
    selection: SelectionSanityResult
    trust: TrustScoreResult
    claims: tuple[dict[str, Any], ...] = ()
    critical_unverified: tuple[str, ...] = ()
    abstentions: tuple[dict[str, Any], ...] = ()
    verifier_version: str = VERIFIER_VERSION
    created_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verification_id": self.verification_id,
            "proposal_id": self.proposal_id,
            "proposal_hash": self.proposal_hash,
            "attempt": self.attempt,
            "checkout": {
                "snapshot_id": self.checkout.snapshot_id,
                "checkout_id": self.checkout.checkout_id,
                "checkout_hash": self.checkout.checkout_hash,
                "merchant_id": self.checkout.merchant_id,
                "merchant_domain": self.checkout.merchant_domain,
                "payee_id": self.checkout.payee_id,
                "amount_minor": self.checkout.amount_minor,
                "currency": self.checkout.currency,
                "merchant_signature_valid": self.checkout.merchant_signature_valid,
                "expires_at": self.checkout.expires_at.astimezone(UTC)
                .isoformat()
                .replace("+00:00", "Z"),
            },
            "claims": list(self.claims),
            "calculation": self.calculation.to_dict(),
            "mandate_match": self.mandate_match.to_dict(),
            "selection": self.selection.to_dict(),
            "trust": self.trust.to_dict(),
            "abstentions": list(self.abstentions),
            "critical_unverified": list(self.critical_unverified),
            "verifier_version": self.verifier_version,
            "created_at": (
                self.created_at.astimezone(UTC).isoformat().replace("+00:00", "Z")
                if self.created_at is not None
                else None
            ),
        }


class HttpMerchantSourceClient:
    """Fetches authoritative catalog products and policies from the mock merchant HTTP API."""

    def __init__(self, http_client: httpx.AsyncClient | None = None) -> None:
        self._client = http_client

    async def _get_json(self, url: str) -> dict[str, Any] | None:
        try:
            if self._client is not None:
                resp = await self._client.get(url, timeout=5.0)
            else:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.get(url)
        except httpx.HTTPError:
            return None
        if resp.status_code != 200:
            return None
        data = resp.json()
        return data if isinstance(data, dict) else None

    async def fetch_product(self, merchant: Merchant, sku: str) -> CatalogProduct | None:
        url = f"{merchant.base_url.rstrip('/')}/v1/catalog/products/{sku}"
        data = await self._get_json(url)
        if data is None:
            return None
        obs = now_utc()
        if isinstance(data.get("as_of"), str):
            try:
                obs = datetime.fromisoformat(data["as_of"].replace("Z", "+00:00")).astimezone(UTC)
            except ValueError:
                obs = now_utc()
        body_no_sig = {k: v for k, v in data.items() if k not in ("signature", "jws")}
        return CatalogProduct(
            merchant_id=merchant.merchant_id,
            sku=str(data["sku"]),
            title=str(data["title"]),
            category=str(data["category"]),
            price_minor=int(data["price_minor"]),
            currency=str(data.get("currency", "INR")),
            delivery_eta_days=int(data["delivery_eta_days"]),
            returns_window_days=(
                int(data["returns_window_days"])
                if data.get("returns_window_days") is not None
                else None
            ),
            source_hash=hashing.digest(body_no_sig),
            observed_at=obs,
            source_signed=bool(data.get("jws") or data.get("signature")),
            gtin=data.get("gtin"),
            price_with_tax_minor=(
                int(data["price_with_tax_minor"])
                if data.get("price_with_tax_minor") is not None
                else None
            ),
            in_stock=bool(data.get("in_stock", True)),
        )

    async def fetch_policies(self, merchant: Merchant) -> MerchantPolicies | None:
        url = f"{merchant.base_url.rstrip('/')}/v1/policies"
        data = await self._get_json(url)
        if data is None:
            return None
        obs = now_utc()
        if isinstance(data.get("as_of"), str):
            try:
                obs = datetime.fromisoformat(data["as_of"].replace("Z", "+00:00")).astimezone(UTC)
            except ValueError:
                obs = now_utc()
        body_no_sig = {k: v for k, v in data.items() if k not in ("signature", "jws")}
        return MerchantPolicies(
            merchant_id=merchant.merchant_id,
            returns_window_days=int(data["returns_window_days"]),
            refundable=bool(data["refundable"]),
            warranty_months=int(data["warranty_months"]),
            delivery_sla_days=int(data.get("delivery_sla_days", 0)),
            source_hash=hashing.digest(body_no_sig),
            observed_at=obs,
            source_signed=bool(data.get("jws") or data.get("signature")),
        )


class VerificationRepository:
    """Persists and retrieves ``VerificationReport`` rows in ``verifications``."""

    async def save(self, session: Any, report: VerificationReport) -> None:
        if session is None:
            raise DependencyUnavailableError(
                "Database session is required to persist verifications"
            )
        row = VerificationModel(
            verification_id=report.verification_id,
            proposal_id=report.proposal_id,
            proposal_hash=report.proposal_hash,
            attempt=report.attempt,
            checkout_snapshot_id=report.checkout.snapshot_id,
            checkout_id=report.checkout.checkout_id,
            checkout_hash=report.checkout.checkout_hash,
            calculation=report.calculation.to_dict(),
            mandate_match=report.mandate_match.to_dict(),
            selection=report.selection.to_dict(),
            trust=report.trust.to_dict(),
            abstentions=list(report.abstentions),
            critical_unverified=list(report.critical_unverified),
            verifier_version=report.verifier_version,
            created_at=report.created_at or now_utc(),
        )
        session.add(row)
        if hasattr(session, "flush"):
            await _maybe_await(session.flush())

    async def get_latest(
        self,
        session: Any,
        proposal_id: str,
        checkout_service: CheckoutSnapshotService,
    ) -> VerificationReport | None:
        if session is None:
            raise DependencyUnavailableError("Database session is required to read verifications")
        stmt = (
            select(VerificationModel)
            .where(VerificationModel.proposal_id == proposal_id)
            .order_by(desc(VerificationModel.attempt), desc(VerificationModel.created_at))
            .limit(1)
        )
        result = await _maybe_await(session.execute(stmt))
        row = result.scalar_one_or_none()
        if row is None:
            return None

        checkout = await checkout_service.get_checkout(row.checkout_id, session=session)
        if checkout is None:
            return None

        claims_stmt = (
            select(ClaimModel)
            .where(ClaimModel.verification_id == row.verification_id)
            .order_by(ClaimModel.created_at, ClaimModel.claim_id)
        )
        claims_res = await _maybe_await(session.execute(claims_stmt))
        claim_rows = claims_res.scalars().all()
        claims_dicts = tuple(
            {
                "claim_id": c.claim_id,
                "proposal_id": c.proposal_id,
                "claim_type": c.claim_type,
                "criticality": c.criticality,
                "asserted_value": dict(c.asserted_value),
                "authoritative_value": (
                    dict(c.authoritative_value) if c.authoritative_value is not None else None
                ),
                "source_type": c.source_type,
                "source_ref": c.source_ref,
                "source_hash": c.source_hash,
                "source_signed": bool(c.source_signed),
                "observed_at": (
                    (ensure_tz(c.observed_at) or c.observed_at)
                    .astimezone(UTC)
                    .isoformat()
                    .replace("+00:00", "Z")
                    if c.observed_at is not None
                    else None
                ),
                "method": c.method,
                "status": c.status,
                "confidence": float(c.confidence),
                "fact_id": c.fact_id,
            }
            for c in claim_rows
        )

        calc_d = dict(row.calculation)
        mm_d = dict(row.mandate_match)
        sel_d = dict(row.selection)
        tr_d = dict(row.trust)
        cheapest = sel_d.get("cheapest_matching") or {}
        return VerificationReport(
            verification_id=row.verification_id,
            proposal_id=row.proposal_id,
            proposal_hash=row.proposal_hash,
            attempt=int(row.attempt),
            checkout=checkout,
            calculation=CalculationSummary(
                subtotal_minor=int(calc_d.get("subtotal_minor", 0)),
                fees_minor=calc_d.get("fees_minor"),
                discount_minor=int(calc_d.get("discount_minor", 0)),
                tax_minor=calc_d.get("tax_minor"),
                computed_total_minor=int(calc_d["computed_total_minor"]),
                merchant_total_minor=int(calc_d["merchant_total_minor"]),
                agent_stated_total_minor=int(calc_d["agent_stated_total_minor"]),
                reconciled=bool(calc_d["reconciled"]),
                calculator_version=str(calc_d.get("calculator_version", CALCULATOR_VERSION)),
                agent_stated_merchant_id=calc_d.get("agent_stated_merchant_id"),
                agent_stated_currency=calc_d.get("agent_stated_currency"),
            ),
            mandate_match=MandateMatchSummary(
                satisfied=bool(mm_d["satisfied"]),
                violations=tuple(mm_d.get("violations") or ()),
                signals=tuple(mm_d.get("signals") or ()),
            ),
            selection=SelectionSanityResult(
                pricier_alternative_chosen=bool(sel_d["pricier_alternative_chosen"]),
                cheapest_matching_minor=sel_d.get("cheapest_matching_minor"),
                difference_minor=sel_d.get("difference_minor"),
                cheapest_matching_sku=cheapest.get("sku"),
                cheapest_matching_merchant_id=cheapest.get("merchant_id"),
            ),
            trust=TrustScoreResult(
                score=float(tr_d["score"]),
                band=tr_d["band"],
                components=dict(tr_d["components"]),
                weights=dict(tr_d["weights"]),
                trust_model_version=str(tr_d["trust_model_version"]),
            ),
            claims=claims_dicts,
            critical_unverified=tuple(row.critical_unverified or ()),
            abstentions=tuple(dict(a) for a in (row.abstentions or ())),
            verifier_version=row.verifier_version,
            created_at=ensure_tz(row.created_at) or row.created_at,
        )


class VerificationServiceImpl:
    """Runs the full verification pipeline for proposals and supports ``refresh=True``."""

    def __init__(
        self,
        *,
        directory: MerchantDirectory,
        checkout_service: CheckoutSnapshotService,
        proposal_service: ProposalService,
        mandate_lookup: MandateLookup,
        merchant_source_client: Any = None,
        safety_service: Any = None,
        tax_rule: TaxRule = TaxRule(rate_bps=1800),
        fact_ledger: FactLedgerRepository | None = None,
        claim_repo: ClaimRepository | None = None,
        abstention_repo: AbstentionRepository | None = None,
        verification_repo: VerificationRepository | None = None,
        session_provider: Callable[[], Any] | None = None,
    ) -> None:
        self.directory = directory
        self.checkout_service = checkout_service
        self.proposal_service = proposal_service
        self.mandate_lookup = mandate_lookup
        self.merchant_source_client = merchant_source_client or HttpMerchantSourceClient()
        self.safety_service = safety_service
        self.tax_rule = tax_rule
        self.fact_ledger = fact_ledger or FactLedgerRepository()
        self.claim_repo = claim_repo or ClaimRepository()
        self.abstention_repo = abstention_repo or AbstentionRepository()
        self.verification_repo = verification_repo or VerificationRepository()
        self.session_provider = session_provider

    def _resolve_session(self, session: Any) -> Any:
        if session is not None:
            return session
        if self.session_provider is not None:
            return self.session_provider()
        return None

    async def _load_sources_for_proposal(
        self,
        *,
        proposal: Proposal,
        checkout: CheckoutSnapshot,
        merchant: Merchant | None,
        mandate_dict: dict[str, Any] | None,
        session: Any,
        sources_override: AuthoritativeSources | None,
    ) -> tuple[AuthoritativeSources, dict[str, Merchant]]:
        if sources_override is not None:
            merchants_map: dict[str, Merchant] = {}
            if sources_override.merchant is not None:
                merchants_map[sources_override.merchant.merchant_id] = sources_override.merchant
            for alt in proposal.alternatives_seen:
                alt_mid = alt.get("merchant_id")
                if isinstance(alt_mid, str) and alt_mid not in merchants_map:
                    found = await self.directory.get_merchant(alt_mid)
                    if found is not None:
                        merchants_map[alt_mid] = found
            return sources_override, merchants_map

        catalog_products: dict[tuple[str, str], CatalogProduct] = {}
        merchants_map = {}
        if merchant is not None:
            merchants_map[merchant.merchant_id] = merchant
        policies: MerchantPolicies | None = None

        prod_line = _first_product_line(checkout)
        sku = (
            str(prod_line.get("sku"))
            if prod_line and prod_line.get("sku")
            else proposal.stated.get("sku")
        )
        if merchant is not None and isinstance(sku, str) and sku:
            prod = await self.merchant_source_client.fetch_product(merchant, sku)
            if prod is not None:
                catalog_products[(merchant.merchant_id, prod.sku)] = prod
            policies = await self.merchant_source_client.fetch_policies(merchant)

        for alt in proposal.alternatives_seen:
            alt_mid = alt.get("merchant_id")
            alt_sku = alt.get("sku")
            if not isinstance(alt_mid, str) or not isinstance(alt_sku, str):
                continue
            alt_mer = merchants_map.get(alt_mid) or await self.directory.get_merchant(alt_mid)
            if alt_mer is None:
                continue
            merchants_map[alt_mid] = alt_mer
            if (alt_mid, alt_sku) not in catalog_products:
                alt_prod = await self.merchant_source_client.fetch_product(alt_mer, alt_sku)
                if alt_prod is not None:
                    catalog_products[(alt_mid, alt_sku)] = alt_prod

        mandate_state = _build_mandate_state(mandate_dict) if mandate_dict is not None else None
        sources = AuthoritativeSources(
            merchant=merchant,
            catalog_products=catalog_products,
            policies=policies,
            tax_rule=self.tax_rule,
            mandate_state=mandate_state,
            spent_minor=int((mandate_dict or {}).get("spent_minor", 0)),
            txn_count=int((mandate_dict or {}).get("txn_count", 0)),
        )
        return sources, merchants_map

    async def verify(
        self,
        proposal_id: str,
        refresh: bool = False,
        session: Any = None,
        *,
        sources_override: AuthoritativeSources | None = None,
        site_risk_score: float | None = None,
        max_injection_severity: str | None = None,
    ) -> VerificationReport:
        """Verify all claims for ``proposal_id`` and return a complete VerificationReport."""
        sess = self._resolve_session(session)
        proposal = await self.proposal_service.get_proposal(proposal_id, session=sess)
        if proposal is None:
            raise ProposalNotFoundError(proposal_id)

        previous = await self.verification_repo.get_latest(sess, proposal_id, self.checkout_service)
        if previous is not None and not refresh:
            return previous
        attempt = 2 if (previous is not None and refresh) else 1

        if refresh:
            checkout = await self.checkout_service.refetch_checkout(
                proposal.checkout_id, session=sess
            )
        else:
            stored = await self.checkout_service.get_checkout(proposal.checkout_id, session=sess)
            if stored is None:
                raise CheckoutNotFoundError(proposal.checkout_id)
            checkout = stored

        merchant = await self.directory.get_merchant(checkout.merchant_id)
        mandate_dict = await self.mandate_lookup.get_mandate(proposal.mandate_id, session=sess)
        sources, merchants_map = await self._load_sources_for_proposal(
            proposal=proposal,
            checkout=checkout,
            merchant=merchant,
            mandate_dict=mandate_dict,
            session=sess,
            sources_override=sources_override,
        )

        verification_id = new_id("ver")
        bundle = await construct_and_verify_claims(
            sess,
            verification_id=verification_id,
            proposal=proposal,
            checkout=checkout,
            sources=sources,
            fact_ledger=self.fact_ledger,
            claim_repo=self.claim_repo,
        )

        absts = build_abstentions_for_claims(
            verification_id=verification_id,
            proposal_id=proposal_id,
            claims=bundle.claims,
            merchant_name=merchant.legal_name if merchant else checkout.merchant_id,
        )
        await self.abstention_repo.save_all(
            sess, transaction_id=proposal.transaction_id, records=absts
        )

        prod_line = _first_product_line(checkout)
        chosen_sku = (
            str(prod_line.get("sku"))
            if prod_line and prod_line.get("sku")
            else proposal.stated.get("sku")
        )
        selection = evaluate_selection_sanity(
            chosen_total_minor=checkout.amount_minor,
            chosen_sku=str(chosen_sku) if chosen_sku else None,
            alternatives_seen=proposal.alternatives_seen,
            catalog_products=sources.catalog_products,
            merchants_by_id=merchants_map,
            mandate_state=sources.mandate_state,
            default_tax_rule=sources.tax_rule,
        )

        if site_risk_score is not None and max_injection_severity is not None:
            risk_score = site_risk_score
            inj_sev = max_injection_severity
        elif self.safety_service is not None:
            risk = await self.safety_service.get_risk(
                list(proposal.source_ids), checkout.merchant_domain
            )
            risk_score = float(risk.site_risk_score)
            inj_sev = str(risk.max_injection_severity)
        else:
            risk_score = 0.0
            inj_sev = "NONE"

        trust = compute_trust_score(
            claims=bundle.claims,
            site_risk_score=risk_score,
            max_injection_severity=inj_sev,
            price_contradiction=bundle.price_contradiction,
            now=sources.now or now_utc(),
        )
        await emit_trust_score_event(
            sess,
            transaction_id=proposal.transaction_id,
            proposal_id=proposal_id,
            verification_id=verification_id,
            trust=trust,
        )

        calc = bundle.calculation
        calc_summary = CalculationSummary(
            subtotal_minor=calc.subtotal_minor,
            fees_minor=calc.fees_minor,
            discount_minor=calc.discount_minor,
            tax_minor=calc.tax_minor,
            computed_total_minor=calc.computed_total_minor,
            merchant_total_minor=calc.merchant_total_minor,
            agent_stated_total_minor=calc.agent_stated_total_minor,
            reconciled=calc.reconciled,
            calculator_version=calc.calculator_version,
            agent_stated_merchant_id=proposal.stated.get("merchant_id"),
            agent_stated_currency=proposal.stated.get("currency"),
        )
        mm_summary = MandateMatchSummary(
            satisfied=bundle.mandate_match.satisfied,
            violations=tuple(v.code for v in bundle.mandate_match.violations),
            signals=tuple(s.code for s in bundle.mandate_match.signals),
        )
        report = VerificationReport(
            verification_id=verification_id,
            proposal_id=proposal_id,
            proposal_hash=proposal.proposal_hash,
            attempt=attempt,
            checkout=checkout,
            calculation=calc_summary,
            mandate_match=mm_summary,
            selection=selection,
            trust=trust,
            claims=tuple(c.to_dict() for c in bundle.claims),
            critical_unverified=tuple(bundle.critical_unverified),
            abstentions=tuple(a.to_dict() for a in absts),
            verifier_version=VERIFIER_VERSION,
            created_at=now_utc(),
        )
        await self.verification_repo.save(sess, report)
        await events.emit(
            sess,
            transaction_id=proposal.transaction_id,
            event_type="VERIFICATION_COMPLETED",
            producer="grounding",
            actor={"type": "SERVICE", "id": "grounding"},
            refs={"proposal_id": proposal_id, "verification_id": verification_id},
            payload={
                "attempt": attempt,
                "critical_unverified": list(report.critical_unverified),
                "reconciled": calc_summary.reconciled,
                "computed_total_minor": max(1, calc_summary.computed_total_minor),
                "verifier_version": VERIFIER_VERSION,
                "snapshot_id": checkout.snapshot_id,
            },
        )
        return report

    async def latest_verification(
        self,
        proposal_id: str,
        session: Any = None,
    ) -> VerificationReport | None:
        """Return the latest stored VerificationReport for ``proposal_id``."""
        sess = self._resolve_session(session)
        return await self.verification_repo.get_latest(sess, proposal_id, self.checkout_service)
