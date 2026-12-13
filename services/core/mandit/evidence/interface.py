"""Published service interface for Team 5 (Evidence and Experience)."""

from typing import Any, Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from mandit.evidence.schemas import (
    ChainVerification,
    Explanation,
    LedgerEventEnvelope,
    ReplayResult,
    SnapshotRecord,
    TransactionRecord,
)
from mandit.identity.schemas import AgentContext


class EvidenceService(Protocol):
    """Evidence Service protocol per docs/modules/05-evidence-and-experience.md §3."""

    async def open_transaction(self, mandate_id: str, agent: AgentContext) -> TransactionRecord:
        """Create and record a new transaction correlation root."""
        ...

    async def snapshot(
        self,
        session: AsyncSession,
        *,
        transaction_id: str,
        kind: str,
        obj: dict[str, Any],
    ) -> SnapshotRecord:
        """Persist an immutable frozen input snapshot inside the caller's transaction."""
        ...

    async def load_snapshot(self, snapshot_id: str) -> SnapshotRecord:
        """Load a previously persisted snapshot by ID."""
        ...

    async def chain(self, transaction_id: str) -> list[LedgerEventEnvelope]:
        """Return all ledger events for a transaction ordered by global seq."""
        ...

    async def verify(
        self,
        transaction_id: str | None = None,
        seq_range: tuple[int, int] | None = None,
    ) -> ChainVerification:
        """Verify hash-chain integrity globally, per transaction, or over a seq range."""
        ...

    async def replay(self, transaction_id: str) -> ReplayResult:
        """Re-evaluate stored policy decisions from frozen inputs (INV-11)."""
        ...

    async def explain(self, transaction_id: str) -> Explanation:
        """Generate a template-based explanation from stored decision records (INV-10)."""
        ...
