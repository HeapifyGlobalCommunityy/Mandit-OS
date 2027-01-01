"""Transactional outbox drainer for the Evidence Ledger (Team 5).

Drains unpublished rows from `event_outbox` (`appended_at IS NULL`) into the
append-only, hash-chained `ledger_events` and `ledger_payloads` tables via
`append_event()`, using PostgreSQL `FOR UPDATE SKIP LOCKED` + advisory locking
for concurrent worker safety.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Awaitable, Callable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mandit.common.crypto import Ed25519Signer
from mandit.evidence.models import (
    EventOutboxModel,
    LedgerEventModel,
    ensure_tz,
    now_utc,
)
from mandit.evidence.service import (
    _dialect_name,
    _maybe_await,
    append_event,
    load_ledger_signer_from_env,
    normalize_occurred_at,
)

logger = logging.getLogger(__name__)


class DrainFailure(BaseModel):
    """Metadata describing a poison or failed outbox row."""

    model_config = ConfigDict(frozen=True)

    outbox_id: int
    event_id: str | None = None
    reason: str


class DrainResult(BaseModel):
    """Summary of a single outbox drain batch or loop run."""

    model_config = ConfigDict(frozen=True)

    drained: int = 0
    skipped_duplicates: int = 0
    failed: int = 0
    failures: list[DrainFailure] = Field(default_factory=list)


@dataclass(frozen=True)
class _ParsedDraft:
    event_id: str
    transaction_id: str | None
    event_type: str
    schema_version: int
    producer: str
    actor: dict[str, str]
    refs: dict[str, str]
    payload: dict[str, Any]
    occurred_at: datetime


PoisonCallback = Callable[[EventOutboxModel, Exception], Awaitable[None] | None]


def _require_str_dict(value: Any, field_name: str) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise ValueError(f"event_draft.{field_name} must be an object")
    out: dict[str, str] = {}
    for k, v in value.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError(f"event_draft.{field_name} must map string keys to string values")
        out[k] = v
    return out


def _parse_event_draft(row: EventOutboxModel) -> _ParsedDraft:
    """Validate and extract required ledger fields from an `event_outbox` row."""
    draft = row.event_draft
    if not isinstance(draft, Mapping):
        raise ValueError("event_draft must be a JSON object")

    event_id = draft.get("event_id")
    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("event_draft.event_id must be a non-empty string")

    event_type = draft.get("event_type")
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("event_draft.event_type must be a non-empty string")

    producer = draft.get("producer")
    if not isinstance(producer, str) or not producer.strip():
        raise ValueError("event_draft.producer must be a non-empty string")

    transaction_id = draft.get("transaction_id")
    if transaction_id is not None and (
        not isinstance(transaction_id, str) or not transaction_id.strip()
    ):
        raise ValueError("event_draft.transaction_id must be null or a non-empty string")

    schema_version = draft.get("schema_version", 1)
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version < 1
    ):
        raise ValueError("event_draft.schema_version must be a positive integer")

    actor = _require_str_dict(draft.get("actor"), "actor")
    if not actor.get("type") or not actor.get("id"):
        raise ValueError("event_draft.actor must contain non-empty 'type' and 'id'")

    refs = _require_str_dict(draft.get("refs"), "refs")

    payload = draft.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("event_draft.payload must be a JSON object")

    raw_created = draft.get("created_at")
    if raw_created is not None:
        if not isinstance(raw_created, str | datetime):
            raise ValueError("event_draft.created_at must be an ISO-8601 string or datetime")
        occurred_at = normalize_occurred_at(raw_created)
    else:
        occurred_at = ensure_tz(row.created_at) or now_utc()

    return _ParsedDraft(
        event_id=event_id,
        transaction_id=transaction_id,
        event_type=event_type,
        schema_version=schema_version,
        producer=producer,
        actor=actor,
        refs=refs,
        payload=dict(payload),
        occurred_at=occurred_at,
    )


async def _append_with_savepoint(
    session: Any,
    parsed: _ParsedDraft,
    signer: Ed25519Signer,
) -> None:
    """Append a parsed draft inside a savepoint when supported by the session."""
    kwargs: dict[str, Any] = {
        "event_id": parsed.event_id,
        "transaction_id": parsed.transaction_id,
        "event_type": parsed.event_type,
        "schema_version": parsed.schema_version,
        "producer": parsed.producer,
        "actor": parsed.actor,
        "refs": parsed.refs,
        "payload": parsed.payload,
        "occurred_at": parsed.occurred_at,
        "signer": signer,
    }
    if isinstance(session, AsyncSession):
        async with session.begin_nested():
            await append_event(session, **kwargs)
        return
    if hasattr(session, "begin_nested"):
        with session.begin_nested():
            await append_event(session, **kwargs)
        return
    await append_event(session, **kwargs)


async def _notify_poison(
    on_poison: PoisonCallback | None,
    row: EventOutboxModel,
    exc: Exception,
) -> None:
    if on_poison is None:
        return
    res = on_poison(row, exc)
    if inspect.isawaitable(res):
        await res


async def drain_batch(
    session: Any,
    *,
    batch_size: int = 100,
    signer: Ed25519Signer | None = None,
    exclude_outbox_ids: AbstractSet[int] | None = None,
    on_poison: PoisonCallback | None = None,
) -> DrainResult:
    """Drain up to `batch_size` unpublished outbox rows into `ledger_events`.

    - Selects rows where `appended_at IS NULL` ordered deterministically by
      `(created_at ASC, outbox_id ASC)`.
    - Uses `FOR UPDATE SKIP LOCKED` on PostgreSQL so concurrent drainer workers
      never contend on or double-process the same outbox rows.
    - Deduplicates already-appended `event_id`s idempotently by marking
      `appended_at` without re-appending.
    - Isolates malformed/poison drafts without marking `appended_at` and without
      blocking healthy rows in the batch.
    """
    if batch_size <= 0:
        raise ValueError("batch_size must be a positive integer")

    dialect = await _dialect_name(session)
    stmt = (
        select(EventOutboxModel)
        .where(EventOutboxModel.appended_at.is_(None))
        .order_by(EventOutboxModel.created_at.asc(), EventOutboxModel.outbox_id.asc())
        .limit(batch_size)
        .execution_options(populate_existing=True)
    )
    if exclude_outbox_ids:
        stmt = stmt.where(EventOutboxModel.outbox_id.notin_(sorted(exclude_outbox_ids)))
    if dialect == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)

    result = await _maybe_await(session.execute(stmt))
    rows = list(result.scalars().all())
    if not rows:
        return DrainResult()

    active_signer: Ed25519Signer | None = signer
    seen_event_ids: set[str] = set()
    drained = 0
    skipped_duplicates = 0
    failures: list[DrainFailure] = []

    for row in rows:
        outbox_id = int(row.outbox_id)
        try:
            parsed = _parse_event_draft(row)
        except Exception as exc:
            raw_event_id = (
                row.event_draft.get("event_id")
                if isinstance(row.event_draft, Mapping)
                and isinstance(row.event_draft.get("event_id"), str)
                else None
            )
            logger.warning(
                "Poison outbox row outbox_id=%s event_id=%s skipped without marking appended: %s",
                outbox_id,
                raw_event_id,
                exc,
            )
            failures.append(
                DrainFailure(outbox_id=outbox_id, event_id=raw_event_id, reason=str(exc))
            )
            await _notify_poison(on_poison, row, exc)
            continue

        already_in_ledger = parsed.event_id in seen_event_ids
        if not already_in_ledger:
            existing_res = await _maybe_await(
                session.execute(
                    select(LedgerEventModel.seq)
                    .where(LedgerEventModel.event_id == parsed.event_id)
                    .limit(1)
                )
            )
            already_in_ledger = existing_res.first() is not None

        if already_in_ledger:
            seen_event_ids.add(parsed.event_id)
            row.appended_at = now_utc()
            await _maybe_await(session.flush())
            skipped_duplicates += 1
            continue

        if active_signer is None:
            active_signer = load_ledger_signer_from_env()

        try:
            await _append_with_savepoint(session, parsed, active_signer)
        except Exception as exc:
            logger.warning(
                "Failed appending outbox_id=%s event_id=%s; leaving unappended: %s",
                outbox_id,
                parsed.event_id,
                exc,
            )
            failures.append(
                DrainFailure(outbox_id=outbox_id, event_id=parsed.event_id, reason=str(exc))
            )
            await _notify_poison(on_poison, row, exc)
            continue

        seen_event_ids.add(parsed.event_id)
        row.appended_at = now_utc()
        await _maybe_await(session.flush())
        drained += 1

    return DrainResult(
        drained=drained,
        skipped_duplicates=skipped_duplicates,
        failed=len(failures),
        failures=failures,
    )


async def drain_once(
    session: Any,
    *,
    batch_size: int = 100,
    signer: Ed25519Signer | None = None,
    exclude_outbox_ids: AbstractSet[int] | None = None,
    on_poison: PoisonCallback | None = None,
) -> int:
    """Drain up to `batch_size` unpublished outbox rows and return newly appended count."""
    result = await drain_batch(
        session,
        batch_size=batch_size,
        signer=signer,
        exclude_outbox_ids=exclude_outbox_ids,
        on_poison=on_poison,
    )
    return result.drained


class OutboxDrainer:
    """Stateful outbox relay worker with poison-row quarantine and clean async shutdown."""

    def __init__(
        self,
        session_factory: Callable[[], Any] | None = None,
        *,
        signer: Ed25519Signer | None = None,
        batch_size: int = 100,
        poll_interval_seconds: float = 0.25,
    ) -> None:
        if batch_size <= 0:
            raise ValueError("batch_size must be a positive integer")
        if poll_interval_seconds < 0:
            raise ValueError("poll_interval_seconds must be non-negative")
        self._session_factory = session_factory
        self._signer = signer
        self._batch_size = batch_size
        self._poll_interval_seconds = poll_interval_seconds
        self._poison_ids: set[int] = set()
        self._failures: list[DrainFailure] = []
        self._stop_event: asyncio.Event | None = None

    @property
    def poison_outbox_ids(self) -> frozenset[int]:
        """Outbox row IDs quarantined after failing draft validation or ledger append."""
        return frozenset(self._poison_ids)

    @property
    def failures(self) -> list[DrainFailure]:
        """Recorded failures observed across batches run by this drainer instance."""
        return list(self._failures)

    def request_stop(self) -> None:
        """Signal the async polling loop to stop cleanly after the current iteration."""
        if self._stop_event is not None:
            self._stop_event.set()

    async def drain_batch(
        self,
        session: Any,
        *,
        batch_size: int | None = None,
    ) -> DrainResult:
        """Drain a batch within `session`, quarantining poison rows from re-polling."""
        res = await drain_batch(
            session,
            batch_size=batch_size if batch_size is not None else self._batch_size,
            signer=self._signer,
            exclude_outbox_ids=self._poison_ids,
        )
        for failure in res.failures:
            self._poison_ids.add(failure.outbox_id)
            self._failures.append(failure)
        return res

    async def drain_once(
        self,
        session: Any,
        *,
        batch_size: int | None = None,
    ) -> int:
        """Drain a batch within `session` and return the number of newly appended events."""
        res = await self.drain_batch(session, batch_size=batch_size)
        return res.drained

    async def run(
        self,
        stop_event: asyncio.Event | None = None,
        *,
        max_iterations: int | None = None,
    ) -> DrainResult:
        """Poll `event_outbox` using `session_factory` until stopped cleanly."""
        if self._session_factory is None:
            raise ValueError("OutboxDrainer.run() requires a session_factory")

        signal = stop_event if stop_event is not None else asyncio.Event()
        self._stop_event = signal
        total_drained = 0
        total_skipped = 0
        recorded_failures: list[DrainFailure] = []
        iterations = 0

        try:
            while not signal.is_set():
                if max_iterations is not None and iterations >= max_iterations:
                    break
                iterations += 1

                async with self._session_factory() as session:
                    batch_res = await self.drain_batch(session)
                    await _maybe_await(session.commit())

                total_drained += batch_res.drained
                total_skipped += batch_res.skipped_duplicates
                recorded_failures.extend(batch_res.failures)

                # Keep draining immediately while batches are doing work; sleep only when idle.
                processed = batch_res.drained + batch_res.skipped_duplicates
                if processed == 0 and not signal.is_set():
                    if max_iterations is not None and iterations >= max_iterations:
                        break
                    try:
                        await asyncio.wait_for(signal.wait(), timeout=self._poll_interval_seconds)
                    except TimeoutError:
                        pass
        except asyncio.CancelledError:
            signal.set()
            raise

        return DrainResult(
            drained=total_drained,
            skipped_duplicates=total_skipped,
            failed=len(recorded_failures),
            failures=recorded_failures,
        )
