"""PostgreSQL content store over the migration 0002/0007 tables (modules/02 R4).

One ``put`` is one transaction: the raw blob, the content record, the scan report, its findings and
the ledger events (``CONTENT_SEEN``, ``SITE_SCANNED``, ``INJECTION_DETECTED``) written to Team 5's
``event_outbox`` through ``mandit.common.events``. Either all of it is stored or none of it, so a
scan result can never exist without its evidence, or the other way round.

- Blobs are content-addressed (``blob:sha256:<hex>``): identical bytes are stored once. A purged
  blob (``data`` NULL) is restored if the same bytes are fetched again.
- Records are append-only: a second ``put`` with the same ``content_id`` fails, like the in-memory
  store, and nothing in this module updates or deletes a record, report or finding.
- ``purge_blobs`` drops raw bytes older than a cut-off and keeps the hash (modules/02 section 9).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal, cast

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mandit.common import events as common_events

from ..interface import Classification, ContentRecord, InjectionSeverity, RiskLevel, SourceType
from ..models import ContentBlobRow, ContentRecordRow, InjectionFindingRow, ScanReportRow
from .store import PendingEvent, ScanReport

PRODUCER = "safety"
ACTOR = {"type": "SERVICE", "id": "safety"}
_SCORE = Decimal("0.001")


class ContentStoreError(RuntimeError):
    """The database refused the write (duplicate ID or a violated constraint). Nothing was stored.

    Deliberately not a ValueError: callers map ValueError to "payload too large"."""


class SqlContentStore:
    writes_events = True

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        emitter: common_events.EventEmitter | None = None,
    ) -> None:
        self._sessions = sessions
        # Durable: an event that cannot be written to the outbox fails the whole put.
        self._emitter = emitter or common_events.EventEmitter(durable_only=True)

    async def put(
        self,
        record: ContentRecord,
        report: ScanReport,
        raw: bytes,
        events: Sequence[PendingEvent] = (),
    ) -> None:
        async with self._sessions() as session, session.begin():
            await session.execute(
                insert(ContentBlobRow)
                .values(
                    blob_ref=record.blob_ref,
                    content_hash=record.content_hash,
                    size_bytes=len(raw),
                    data=raw,
                    created_at=record.fetched_at,
                    purged_at=None,
                )
                .on_conflict_do_update(
                    index_elements=[ContentBlobRow.blob_ref],
                    set_={"data": raw, "purged_at": None},
                    where=ContentBlobRow.data.is_(None),
                )
            )
            session.add(
                ContentRecordRow(
                    content_id=record.content_id,
                    transaction_id=record.transaction_id,
                    tool_call_id=record.tool_call_id,
                    source_type=record.source_type,
                    source_url=record.source_url,
                    domain=record.domain,
                    content_hash=record.content_hash,
                    blob_ref=record.blob_ref,
                    classification=record.classification,
                    trust_label=record.trust_label,
                    fetched_at=record.fetched_at,
                    scan_id=record.scan_id,
                    visible_text=record.visible_text,
                )
            )
            session.add(
                ScanReportRow(
                    scan_id=report.scan_id,
                    content_id=report.content_id,
                    site_risk_score=Decimal(str(report.site_risk_score)).quantize(_SCORE),
                    site_risk_level=report.site_risk_level,
                    site_signals=list(report.site_signals),
                    injection_detected=report.injection_detected,
                    injection_severity=report.injection_severity,
                    scanner_version=report.scanner_version,
                    detectors_enabled=list(report.detectors_enabled),
                    created_at=report.created_at,
                )
            )
            for f in report.findings:
                session.add(
                    InjectionFindingRow(
                        finding_id=f["finding_id"],
                        scan_id=report.scan_id,
                        technique=f["technique"],
                        severity=f["severity"],
                        targets=list(f["targets"]),
                        locator=f["locator"],
                        excerpt=f["excerpt"],
                        confidence=Decimal(str(f["confidence"])).quantize(_SCORE),
                        location=f.get("location"),
                        pattern=f.get("pattern"),
                    )
                )
            try:
                await session.flush()
            except IntegrityError as exc:
                raise ContentStoreError(f"content {record.content_id} was not stored") from exc
            refs = {"content_id": record.content_id, "scan_id": report.scan_id}
            if record.tool_call_id:
                refs["tool_call_id"] = record.tool_call_id
            for event in events:
                await self._emitter.emit(
                    session,
                    transaction_id=record.transaction_id,
                    event_type=event.event_type,
                    producer=PRODUCER,
                    actor=dict(ACTOR),
                    refs=refs,
                    payload=event.payload,
                )

    async def get_record(self, content_id: str) -> ContentRecord | None:
        async with self._sessions() as session:
            row = await session.get(ContentRecordRow, content_id)
            if row is None:
                return None
            return ContentRecord(
                content_id=row.content_id,
                transaction_id=row.transaction_id,
                tool_call_id=row.tool_call_id,
                source_type=cast(SourceType, row.source_type),
                source_url=row.source_url,
                domain=row.domain,
                content_hash=row.content_hash,
                blob_ref=row.blob_ref,
                classification=cast(Classification, row.classification),
                fetched_at=row.fetched_at,
                scan_id=row.scan_id or "",
                visible_text=row.visible_text,
                # ContentRecord rejects anything but UNTRUSTED, as the column CHECK does.
                trust_label=cast(Literal["UNTRUSTED"], row.trust_label),
            )

    async def get_report(self, scan_id: str) -> ScanReport | None:
        async with self._sessions() as session:
            found = (
                await session.execute(
                    select(ScanReportRow, ContentRecordRow.domain)
                    .join(ContentRecordRow, ContentRecordRow.content_id == ScanReportRow.content_id)
                    .where(ScanReportRow.scan_id == scan_id)
                )
            ).one_or_none()
            if found is None:
                return None
            row, domain = found
            findings = (
                await session.scalars(
                    select(InjectionFindingRow)
                    .where(InjectionFindingRow.scan_id == scan_id)
                    .order_by(InjectionFindingRow.finding_id)
                )
            ).all()
            return ScanReport(
                scan_id=row.scan_id,
                content_id=row.content_id,
                domain=domain,
                site_risk_score=float(row.site_risk_score),
                site_risk_level=cast(RiskLevel, row.site_risk_level),
                site_signals=tuple(row.site_signals),
                injection_detected=row.injection_detected,
                injection_severity=cast(InjectionSeverity, row.injection_severity),
                findings=tuple(_finding(f) for f in findings),
                scanner_version=row.scanner_version,
                detectors_enabled=tuple(row.detectors_enabled),
                created_at=row.created_at,
            )

    async def get_blob(self, blob_ref: str) -> bytes | None:
        """Raw bytes, or None when unknown or purged."""
        async with self._sessions() as session:
            row = await session.get(ContentBlobRow, blob_ref)
            return None if row is None else row.data

    async def purge_blobs(self, older_than: datetime, now: datetime) -> int:
        """Drop raw bytes created before ``older_than``; hashes and records stay."""
        async with self._sessions() as session, session.begin():
            result = await session.execute(
                update(ContentBlobRow)
                .where(ContentBlobRow.created_at < older_than, ContentBlobRow.data.is_not(None))
                .values(data=None, purged_at=now)
            )
            return int(getattr(result, "rowcount", 0) or 0)


def _finding(row: InjectionFindingRow) -> dict[str, Any]:
    return {
        "finding_id": row.finding_id,
        "technique": row.technique,
        "severity": row.severity,
        "targets": list(row.targets),
        "locator": row.locator,
        "excerpt": row.excerpt,
        "confidence": float(row.confidence),
        "location": row.location,
        "pattern": row.pattern,
    }
