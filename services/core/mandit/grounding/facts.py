"""Append-only Grounded Fact Ledger (modules/03 section 9, INV-04)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from mandit.common import events
from mandit.grounding.checkout import _maybe_await, new_id
from mandit.grounding.models import FactModel, ensure_tz, now_utc
from mandit.grounding.schemas import CheckoutValidationError, DependencyUnavailableError

VALID_SOURCE_TYPES = frozenset(
    {"MERCHANT_API", "PSP_API", "BANK_API", "REGULATOR_REGISTRY", "USER_INSTRUCTION"}
)
VALID_FACT_STATUSES = frozenset({"VERIFIED", "MISMATCH", "UNVERIFIABLE", "STALE"})


@dataclass(frozen=True)
class GroundedFact:
    """Immutable Grounded Fact Ledger entry carrying all six mandatory attributes."""

    fact_id: str
    proposal_id: str
    claim_id: str
    statement: dict[str, Any]
    source_type: str
    source_ref: str
    source_hash: str
    observed_at: datetime
    status: str
    confidence: float
    created_at: datetime

    def __post_init__(self) -> None:
        if self.source_type not in VALID_SOURCE_TYPES:
            raise CheckoutValidationError(f"Invalid fact source_type {self.source_type!r}")
        if not isinstance(self.source_ref, str) or not self.source_ref:
            raise CheckoutValidationError("Fact missing mandatory source_ref")
        if not isinstance(self.source_hash, str) or not self.source_hash.startswith("sha256:"):
            raise CheckoutValidationError("Fact missing mandatory sha256 source_hash")
        if not isinstance(self.observed_at, datetime) or self.observed_at.tzinfo is None:
            raise CheckoutValidationError("Fact observed_at must be timezone-aware UTC datetime")
        if self.status not in VALID_FACT_STATUSES:
            raise CheckoutValidationError(f"Invalid fact status {self.status!r}")
        if (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, (int, float))
            or not (0.0 <= float(self.confidence) <= 1.0)
        ):
            raise CheckoutValidationError(f"Fact confidence out of [0, 1]: {self.confidence!r}")


def _rfc3339(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


class FactLedgerRepository:
    """Append-only persistence interface for the ``facts`` table (INSERT and SELECT only)."""

    async def record(
        self,
        session: Any,
        *,
        proposal_id: str,
        claim_id: str,
        transaction_id: str,
        statement: dict[str, Any],
        source_type: str,
        source_ref: str,
        source_hash: str,
        observed_at: datetime,
        status: str,
        confidence: float,
    ) -> GroundedFact:
        """Validate all six mandatory attributes, insert append-only row, emit FACT_RECORDED."""
        if session is None:
            raise DependencyUnavailableError("Database session is required to record facts")

        now = now_utc()
        fact = GroundedFact(
            fact_id=new_id("fact"),
            proposal_id=proposal_id,
            claim_id=claim_id,
            statement=dict(statement),
            source_type=source_type,
            source_ref=source_ref,
            source_hash=source_hash,
            observed_at=observed_at.astimezone(UTC),
            status=status,
            confidence=round(float(confidence), 3),
            created_at=now,
        )
        row = FactModel(
            fact_id=fact.fact_id,
            proposal_id=fact.proposal_id,
            claim_id=fact.claim_id,
            statement=fact.statement,
            source_type=fact.source_type,
            source_ref=fact.source_ref,
            source_hash=fact.source_hash,
            observed_at=fact.observed_at,
            status=fact.status,
            confidence=fact.confidence,
            created_at=fact.created_at,
        )
        session.add(row)
        if hasattr(session, "flush"):
            await _maybe_await(session.flush())

        await events.emit(
            session,
            transaction_id=transaction_id,
            event_type="FACT_RECORDED",
            producer="grounding",
            actor={"type": "SERVICE", "id": "grounding"},
            refs={
                "proposal_id": proposal_id,
                "fact_id": fact.fact_id,
                "claim_id": claim_id,
            },
            payload={
                "source_type": fact.source_type,
                "source_ref": fact.source_ref,
                "source_hash": fact.source_hash,
                "observed_at": _rfc3339(fact.observed_at),
                "status": fact.status,
                "confidence": fact.confidence,
            },
        )
        return fact

    async def get(self, session: Any, fact_id: str) -> GroundedFact | None:
        """Retrieve a previously recorded fact by ``fact_id``."""
        if session is None:
            raise DependencyUnavailableError("Database session is required to read facts")
        stmt = select(FactModel).where(FactModel.fact_id == fact_id)
        result = await _maybe_await(session.execute(stmt))
        row = result.scalar_one_or_none()
        if row is None:
            return None
        return GroundedFact(
            fact_id=row.fact_id,
            proposal_id=row.proposal_id,
            claim_id=row.claim_id,
            statement=dict(row.statement),
            source_type=row.source_type,
            source_ref=row.source_ref,
            source_hash=row.source_hash,
            observed_at=ensure_tz(row.observed_at) or row.observed_at,
            status=row.status,
            confidence=float(row.confidence),
            created_at=ensure_tz(row.created_at) or row.created_at,
        )

    async def list_for_proposal(self, session: Any, proposal_id: str) -> list[GroundedFact]:
        """List all recorded facts for ``proposal_id`` in insertion order."""
        if session is None:
            raise DependencyUnavailableError("Database session is required to read facts")
        stmt = (
            select(FactModel)
            .where(FactModel.proposal_id == proposal_id)
            .order_by(FactModel.created_at, FactModel.fact_id)
        )
        result = await _maybe_await(session.execute(stmt))
        rows = result.scalars().all()
        return [
            GroundedFact(
                fact_id=row.fact_id,
                proposal_id=row.proposal_id,
                claim_id=row.claim_id,
                statement=dict(row.statement),
                source_type=row.source_type,
                source_ref=row.source_ref,
                source_hash=row.source_hash,
                observed_at=ensure_tz(row.observed_at) or row.observed_at,
                status=row.status,
                confidence=float(row.confidence),
                created_at=ensure_tz(row.created_at) or row.created_at,
            )
            for row in rows
        ]
