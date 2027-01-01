"""Pydantic v2 DTOs for the Team 5 Evidence Ledger and Experience service."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TransactionStatus = Literal["OPEN", "PAID", "BLOCKED", "ABANDONED", "FAILED"]
ChainStatus = Literal["VERIFIED", "TAMPERED"]
TamperCode = Literal[
    "LEDGER_SEQ_GAP",
    "LEDGER_CHAIN_BROKEN",
    "LEDGER_PAYLOAD_MISMATCH",
    "LEDGER_HASH_MISMATCH",
    "LEDGER_SIGNATURE_INVALID",
]


class LedgerEventEnvelope(BaseModel):
    """Canonical event envelope stored in and read from the evidence ledger."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    event_id: str
    seq: int
    transaction_id: str | None = None
    event_type: str
    schema_version: int = 1
    producer: str
    actor: dict[str, str]
    refs: dict[str, str]
    payload: dict[str, Any]
    payload_hash: str
    prev_hash: str
    event_hash: str
    signer_key_id: str
    signature: str
    occurred_at: datetime


class ChainFailure(BaseModel):
    """Single integrity violation detected during ledger chain verification."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    seq: int
    code: TamperCode
    expected: str | None = None
    actual: str | None = None
    event_id: str | None = None
    detail: str | None = None


class ChainVerification(BaseModel):
    """Result of verifying the global chain or a transaction/range slice."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    transaction_id: str | None = None
    status: ChainStatus
    checked_events: int
    first_seq: int | None = None
    last_seq: int | None = None
    failures: list[ChainFailure] = Field(default_factory=list)


class TransactionRecord(BaseModel):
    """Transaction correlation root DTO."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    transaction_id: str
    mandate_id: str
    agent_id: str
    user_id: str
    status: TransactionStatus
    final_outcome: str | None = None
    opened_at: datetime
    closed_at: datetime | None = None


class SnapshotRecord(BaseModel):
    """Frozen input snapshot DTO."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    snapshot_id: str
    transaction_id: str
    kind: str
    digest: str
    body: dict[str, Any]
    created_at: datetime


class ReplayResult(BaseModel):
    """Outcome comparison produced by deterministic policy replay."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    replay_id: str
    transaction_id: str
    decision_id: str | None = None
    policy_version: str | None = None
    original_outcome: str | None = None
    replayed_outcome: str | None = None
    match: bool
    diff: dict[str, Any] | None = None
    results: list[dict[str, Any]] = Field(default_factory=list)
    note: str = "Replay re-evaluates the decision from frozen inputs. No payment is re-executed."
    created_at: datetime | None = None


class Explanation(BaseModel):
    """Human-readable explanation generated strictly from decision records."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    transaction_id: str
    outcome: str
    headline: str
    body: list[str]
    footer: str | None = None
    template_version: str
    sources: list[dict[str, str]] = Field(default_factory=list)
