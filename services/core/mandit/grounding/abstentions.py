"""Structured abstention records and template mappings (modules/03 section 7.5)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from mandit.common import events
from mandit.grounding.checkout import _maybe_await, new_id
from mandit.grounding.models import AbstentionModel, now_utc
from mandit.grounding.schemas import DependencyUnavailableError

ABSTENTION_TEMPLATES: dict[str, tuple[str, str]] = {
    "PRODUCT_IDENTITY": ("PRODUCT_UNVERIFIED", "abstain.product_unverified"),
    "PRICE": ("PRICE_UNVERIFIED", "abstain.price_unverified"),
    "TAX_AND_FEES": ("TAX_UNVERIFIED", "abstain.tax_unverified"),
    "PAYMENT_AMOUNT": ("AMOUNT_UNVERIFIED", "abstain.amount_unverified"),
    "MERCHANT_LEGITIMACY": ("MERCHANT_UNVERIFIED", "abstain.merchant_unverified"),
    "DELIVERY_TERMS": ("DELIVERY_UNVERIFIED", "abstain.delivery_unverified"),
    "RETURNS_POLICY": ("RETURNS_UNVERIFIED", "abstain.returns_unverified"),
    "USER_INSTRUCTION": ("MANDATE_UNVERIFIED", "abstain.mandate_unverified"),
}


@dataclass(frozen=True)
class AbstentionRecord:
    """Structured abstention emitted when authoritative evidence is missing or stale."""

    abstention_id: str
    verification_id: str
    proposal_id: str
    claim_id: str | None
    code: str
    template_id: str
    params: dict[str, Any]
    created_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "template_id": self.template_id,
            "params": dict(self.params),
            "claim_id": self.claim_id,
        }


def build_abstentions_for_claims(
    *,
    verification_id: str,
    proposal_id: str,
    claims: list[Any],
    merchant_name: str,
) -> list[AbstentionRecord]:
    """Produce structured abstentions for every UNVERIFIABLE or STALE non-informational claim."""
    now = now_utc()
    records: list[AbstentionRecord] = []
    for claim in claims:
        if claim.criticality == "INFORMATIONAL":
            continue
        if claim.status == "UNVERIFIABLE":
            code, template_id = ABSTENTION_TEMPLATES.get(
                claim.claim_type,
                ("VERIFICATION_UNAVAILABLE", "abstain.verification_unavailable"),
            )
            params: dict[str, Any] = {"merchant": merchant_name, "claim_type": claim.claim_type}
            if isinstance(claim.asserted_value, dict) and claim.asserted_value.get("sku"):
                params["sku"] = claim.asserted_value["sku"]
            records.append(
                AbstentionRecord(
                    abstention_id=new_id("abst"),
                    verification_id=verification_id,
                    proposal_id=proposal_id,
                    claim_id=claim.claim_id,
                    code=code,
                    template_id=template_id,
                    params=params,
                    created_at=now,
                )
            )
        elif claim.status == "STALE":
            records.append(
                AbstentionRecord(
                    abstention_id=new_id("abst"),
                    verification_id=verification_id,
                    proposal_id=proposal_id,
                    claim_id=claim.claim_id,
                    code="SOURCE_STALE",
                    template_id="abstain.source_stale",
                    params={
                        "merchant": merchant_name,
                        "claim_type": claim.claim_type,
                        "source_ref": claim.source_ref or "unknown",
                    },
                    created_at=now,
                )
            )
    return records


class AbstentionRepository:
    """Persists abstention rows and emits ``ABSTENTION_RAISED`` ledger events."""

    async def save_all(
        self,
        session: Any,
        *,
        transaction_id: str,
        records: list[AbstentionRecord],
    ) -> None:
        if not records:
            return
        if session is None:
            raise DependencyUnavailableError("Database session is required to persist abstentions")

        for rec in records:
            session.add(
                AbstentionModel(
                    abstention_id=rec.abstention_id,
                    verification_id=rec.verification_id,
                    proposal_id=rec.proposal_id,
                    claim_id=rec.claim_id,
                    code=rec.code,
                    template_id=rec.template_id,
                    params=rec.params,
                    created_at=rec.created_at,
                )
            )
        if hasattr(session, "flush"):
            await _maybe_await(session.flush())

        for rec in records:
            await events.emit(
                session,
                transaction_id=transaction_id,
                event_type="ABSTENTION_RAISED",
                producer="grounding",
                actor={"type": "SERVICE", "id": "grounding"},
                refs={"proposal_id": rec.proposal_id},
                payload={
                    "code": rec.code,
                    "template_id": rec.template_id,
                    "params": dict(rec.params),
                },
            )
