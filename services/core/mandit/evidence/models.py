"""SQLAlchemy mappings of the Team 5 tables created by migration 0005_evidence_ledger.py.

Migration 0005 is the source of truth for the database schema; these ORM classes
map onto it and re-export EventOutboxModel from mandit.common.events.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, Boolean, CheckConstraint, DateTime, Integer, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from mandit.common.events import EventOutboxModel
from mandit.common.models import Base

__all__ = [
    "EventOutboxModel",
    "LedgerEventModel",
    "LedgerPayloadModel",
    "ReplayModel",
    "SnapshotModel",
    "TransactionModel",
    "ensure_tz",
    "now_utc",
]

JSON_TYPE = JSON().with_variant(JSONB(), "postgresql")


def now_utc() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def ensure_tz(dt: Any) -> datetime | None:
    """Attach UTC timezone to naive datetimes read from SQLite in tests."""
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    return None


class TransactionModel(Base):
    """SQLAlchemy model for the transactions correlation root table."""

    __tablename__ = "transactions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('OPEN','PAID','BLOCKED','ABANDONED','FAILED')",
            name="ck_transactions_status",
        ),
    )

    transaction_id: Mapped[str] = mapped_column(Text, primary_key=True)
    mandate_id: Mapped[str] = mapped_column(Text, nullable=False)
    agent_id: Mapped[str] = mapped_column(Text, nullable=False)
    user_id: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    final_outcome: Mapped[str | None] = mapped_column(Text, nullable=True)
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class LedgerEventModel(Base):
    """SQLAlchemy model for the append-only, hash-chained ledger_events table."""

    __tablename__ = "ledger_events"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    event_id: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    transaction_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False)
    producer: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[dict[str, str]] = mapped_column(JSON_TYPE, nullable=False)
    refs: Mapped[dict[str, str]] = mapped_column(JSON_TYPE, nullable=False)
    payload_hash: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[str] = mapped_column(Text, nullable=False)
    event_hash: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    signer_key_id: Mapped[str] = mapped_column(Text, nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class LedgerPayloadModel(Base):
    """SQLAlchemy model for content-addressed ledger event payloads."""

    __tablename__ = "ledger_payloads"

    payload_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON_TYPE, nullable=False)


class SnapshotModel(Base):
    """SQLAlchemy model for immutable frozen input snapshots."""

    __tablename__ = "snapshots"

    snapshot_id: Mapped[str] = mapped_column(Text, primary_key=True)
    transaction_id: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    digest: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[dict[str, Any]] = mapped_column(JSON_TYPE, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )


class ReplayModel(Base):
    """SQLAlchemy model for deterministic decision replay audit records."""

    __tablename__ = "replays"

    replay_id: Mapped[str] = mapped_column(Text, primary_key=True)
    transaction_id: Mapped[str] = mapped_column(Text, nullable=False)
    decision_id: Mapped[str] = mapped_column(Text, nullable=False)
    policy_version: Mapped[str] = mapped_column(Text, nullable=False)
    original_outcome: Mapped[str] = mapped_column(Text, nullable=False)
    replayed_outcome: Mapped[str] = mapped_column(Text, nullable=False)
    match: Mapped[bool] = mapped_column(Boolean, nullable=False)
    diff: Mapped[dict[str, Any] | None] = mapped_column(JSON_TYPE, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc
    )
