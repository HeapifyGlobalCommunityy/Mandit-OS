"""SQLAlchemy 2 models for the grounding module.

Matches migrations 0003_grounding.py (merchant_keys) and 0006_checkouts.py (checkouts).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from mandit.common.models import Base
from mandit.grounding.schemas import CheckoutSnapshot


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
