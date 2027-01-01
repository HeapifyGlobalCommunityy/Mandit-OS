"""SQLAlchemy 2 models for the grounding module.

Matches migrations 0003_grounding.py (merchant_keys, facts), 0006_checkouts.py (checkouts),
and 0009_grounding_pipeline.py (proposals, claims, verifications, abstentions).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, Integer, Numeric, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from mandit.common.models import Base
from mandit.grounding.schemas import CheckoutSnapshot, Proposal


def now_utc() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def ensure_tz(dt: Any) -> datetime | None:
    """Attach UTC timezone to naive datetimes read from SQLite in tests."""
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt
    return None


class MerchantKeyModel(Base):
    """SQLAlchemy mapping for the ``merchant_keys`` table (migration 0003)."""

    __tablename__ = "merchant_keys"

    kid: Mapped[str] = mapped_column(Text, primary_key=True)
    merchant_id: Mapped[str] = mapped_column(Text, nullable=False)
    jwk: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)


class CheckoutSnapshotModel(Base):
    """Append-only record of a verified merchant-signed checkout snapshot."""

    __tablename__ = "checkouts"

    snapshot_id: Mapped[str] = mapped_column(Text, primary_key=True)
    checkout_id: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    transaction_id: Mapped[str] = mapped_column(Text, nullable=False)
    merchant_id: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    merchant_domain: Mapped[str] = mapped_column(Text, nullable=False)
    payee_id: Mapped[str] = mapped_column(Text, nullable=False)
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    checkout_hash: Mapped[str] = mapped_column(Text, nullable=False)
    kid: Mapped[str] = mapped_column(Text, nullable=False)
    merchant_signature_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    signed_jws: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )

    def to_schema(self) -> CheckoutSnapshot:
        """Convert ORM row into the canonical CheckoutSnapshot dataclass."""
        expires_at = ensure_tz(self.expires_at) or self.expires_at
        created_at = ensure_tz(self.created_at) or self.created_at
        return CheckoutSnapshot(
            snapshot_id=self.snapshot_id,
            checkout_id=self.checkout_id,
            transaction_id=self.transaction_id,
            merchant_id=self.merchant_id,
            merchant_domain=self.merchant_domain,
            payee_id=self.payee_id,
            amount_minor=int(self.amount_minor),
            currency=self.currency,
            checkout_hash=self.checkout_hash,
            kid=self.kid,
            merchant_signature_valid=bool(self.merchant_signature_valid),
            signed_jws=self.signed_jws,
            payload=dict(self.payload),
            expires_at=expires_at,
            created_at=created_at,
        )


class ProposalModel(Base):
    """SQLAlchemy mapping for the ``proposals`` table (migration 0009)."""

    __tablename__ = "proposals"

    proposal_id: Mapped[str] = mapped_column(Text, primary_key=True)
    transaction_id: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    mandate_id: Mapped[str] = mapped_column(Text, nullable=False)
    agent_id: Mapped[str] = mapped_column(Text, nullable=False)
    agent_key_thumbprint: Mapped[str] = mapped_column(Text, nullable=False)
    checkout_id: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    checkout_hash: Mapped[str] = mapped_column(Text, nullable=False)
    payment_method: Mapped[str] = mapped_column(Text, nullable=False)
    stated: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    source_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    alternatives_seen: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    rationale_untrusted: Mapped[str | None] = mapped_column(Text, nullable=True)
    proposal_hash: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="SUBMITTED")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )

    def to_schema(self) -> Proposal:
        created_at = ensure_tz(self.created_at) or self.created_at
        return Proposal(
            proposal_id=self.proposal_id,
            transaction_id=self.transaction_id,
            mandate_id=self.mandate_id,
            agent_id=self.agent_id,
            agent_key_thumbprint=self.agent_key_thumbprint,
            checkout_id=self.checkout_id,
            checkout_hash=self.checkout_hash,
            payment_method=self.payment_method,
            stated=dict(self.stated),
            source_ids=tuple(self.source_ids or ()),
            alternatives_seen=tuple(dict(a) for a in (self.alternatives_seen or ())),
            rationale_untrusted=self.rationale_untrusted,
            proposal_hash=self.proposal_hash,
            status=self.status,
            created_at=created_at,
        )


class FactModel(Base):
    """Append-only Grounded Fact Ledger mapping for ``facts`` (migration 0003)."""

    __tablename__ = "facts"

    fact_id: Mapped[str] = mapped_column(Text, primary_key=True)
    proposal_id: Mapped[str] = mapped_column(Text, nullable=False)
    claim_id: Mapped[str] = mapped_column(Text, nullable=False)
    statement: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    source_type: Mapped[str] = mapped_column(Text, nullable=False)
    source_ref: Mapped[str] = mapped_column(Text, nullable=False)
    source_hash: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(Numeric(4, 3), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )


class ClaimModel(Base):
    """SQLAlchemy mapping for the ``claims`` table (migration 0009)."""

    __tablename__ = "claims"

    claim_id: Mapped[str] = mapped_column(Text, primary_key=True)
    proposal_id: Mapped[str] = mapped_column(Text, nullable=False)
    verification_id: Mapped[str] = mapped_column(Text, nullable=False)
    claim_type: Mapped[str] = mapped_column(Text, nullable=False)
    criticality: Mapped[str] = mapped_column(Text, nullable=False)
    asserted_value: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    authoritative_value: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    source_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_signed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    method: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(Numeric(4, 3), nullable=False)
    fact_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )


class VerificationModel(Base):
    """SQLAlchemy mapping for the ``verifications`` table (migration 0009)."""

    __tablename__ = "verifications"

    verification_id: Mapped[str] = mapped_column(Text, primary_key=True)
    proposal_id: Mapped[str] = mapped_column(Text, nullable=False)
    proposal_hash: Mapped[str] = mapped_column(Text, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    checkout_snapshot_id: Mapped[str] = mapped_column(Text, nullable=False)
    checkout_id: Mapped[str] = mapped_column(Text, nullable=False)
    checkout_hash: Mapped[str] = mapped_column(Text, nullable=False)
    calculation: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    mandate_match: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    selection: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    trust: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    abstentions: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    critical_unverified: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    verifier_version: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )


class AbstentionModel(Base):
    """SQLAlchemy mapping for the ``abstentions`` table (migration 0009)."""

    __tablename__ = "abstentions"

    abstention_id: Mapped[str] = mapped_column(Text, primary_key=True)
    verification_id: Mapped[str] = mapped_column(Text, nullable=False)
    proposal_id: Mapped[str] = mapped_column(Text, nullable=False)
    claim_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    code: Mapped[str] = mapped_column(Text, nullable=False)
    template_id: Mapped[str] = mapped_column(Text, nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )
