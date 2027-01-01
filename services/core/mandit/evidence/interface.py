"""Published service interface for Team 5 (Evidence and Experience)."""

from collections.abc import Mapping
from datetime import datetime
from typing import Any, Protocol

from mandit.evidence.schemas import (
    ChainVerification,
    Explanation,
    LedgerEventEnvelope,
    ReplayResult,
    SnapshotRecord,
    TransactionRecord,
    TransactionStatus,
)
from mandit.identity.schemas import AgentContext


class EvidenceService(Protocol):
    """Evidence Service protocol matching `LedgerService` per docs/modules/05 §3."""

    async def open_transaction(
        self,
        session: Any,
        mandate_id: str,
        agent: AgentContext,
        *,
        user_id: str,
        transaction_id: str | None = None,
        opened_at: datetime | None = None,
    ) -> TransactionRecord:
        """Create and record a new transaction correlation root."""
        ...

    async def close_transaction(
        self,
        session: Any,
        transaction_id: str,
        status: TransactionStatus,
        *,
        final_outcome: str | None = None,
        actor: dict[str, str] | None = None,
        closed_at: datetime | None = None,
    ) -> TransactionRecord:
        """Transition an open transaction to a terminal state."""
        ...

    async def snapshot(
        self,
        session: Any,
        *,
        transaction_id: str,
        kind: str,
        obj: dict[str, Any],
        snapshot_id: str | None = None,
        created_at: datetime | None = None,
    ) -> SnapshotRecord:
        """Persist an immutable frozen input snapshot inside the caller's transaction."""
        ...

    async def load_snapshot(self, session: Any, snapshot_id: str) -> SnapshotRecord:
        """Load a previously persisted snapshot by ID."""
        ...

    async def append_event(
        self,
        session: Any,
        *,
        event_id: str | None = None,
        transaction_id: str | None = None,
        event_type: str,
        schema_version: int = 1,
        producer: str,
        actor: dict[str, str],
        refs: dict[str, str],
        payload: dict[str, Any],
        occurred_at: datetime | None = None,
    ) -> LedgerEventEnvelope:
        """Append a signed, hash-chained event to the evidence ledger."""
        ...

    async def chain(
        self,
        session: Any,
        transaction_id: str,
        *,
        event_type: str | None = None,
        seq_range: tuple[int, int] | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[LedgerEventEnvelope]:
        """Return all ledger events for a transaction ordered strictly by global seq."""
        ...

    async def verify(
        self,
        session: Any,
        transaction_id: str | None = None,
        seq_range: tuple[int, int] | None = None,
    ) -> ChainVerification:
        """Verify hash-chain integrity globally, per transaction, or over a seq range."""
        ...

    async def replay(
        self,
        session: Any,
        transaction_id: str,
        *,
        decision_id: str | None = None,
        evaluator: Any = None,
        policy_registry: Mapping[str, Any] | None = None,
        actor: dict[str, str] | None = None,
        emit_events: bool = True,
    ) -> ReplayResult:
        """Re-evaluate stored policy decisions from frozen inputs (INV-11)."""
        ...

    async def explain(
        self,
        session: Any,
        transaction_id: str,
        *,
        template_version: str = "explain-1.0.0",
        emit_event: bool = True,
        actor: dict[str, str] | None = None,
    ) -> Explanation:
        """Generate a template-based explanation from stored decision records (INV-10)."""
        ...

    def export_public_keys_b64(self) -> dict[str, str]:
        """Export trusted ledger verification public keys as unpadded base64url."""
        ...
