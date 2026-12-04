"""SQLAlchemy mappings of the safety tables created by migrations 0002 and 0007.

The migrations are the source of truth for the schema; these classes only map onto it, and
tests/safety/test_content_store_postgres.py checks that they still agree.
"""

from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import Numeric, Text
from sqlalchemy.dialects.postgresql import ARRAY, BYTEA, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import DateTime


class SafetyBase(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True), str: Text()}


class ContentRecordRow(SafetyBase):
    __tablename__ = "content_records"

    content_id: Mapped[str] = mapped_column(primary_key=True)
    transaction_id: Mapped[str]
    tool_call_id: Mapped[str | None]
    source_type: Mapped[str]
    source_url: Mapped[str]
    domain: Mapped[str]
    content_hash: Mapped[str]
    blob_ref: Mapped[str]
    classification: Mapped[str]
    trust_label: Mapped[str]
    fetched_at: Mapped[datetime]
    scan_id: Mapped[str | None]
    visible_text: Mapped[str]


class ScanReportRow(SafetyBase):
    __tablename__ = "scan_reports"

    scan_id: Mapped[str] = mapped_column(primary_key=True)
    content_id: Mapped[str]
    site_risk_score: Mapped[Decimal] = mapped_column(Numeric(4, 3))
    site_risk_level: Mapped[str]
    site_signals: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    injection_detected: Mapped[bool]
    injection_severity: Mapped[str]
    scanner_version: Mapped[str]
    detectors_enabled: Mapped[list[str]] = mapped_column(ARRAY(Text))
    created_at: Mapped[datetime]


class InjectionFindingRow(SafetyBase):
    __tablename__ = "injection_findings"

    finding_id: Mapped[str] = mapped_column(primary_key=True)
    scan_id: Mapped[str]
    technique: Mapped[str]
    severity: Mapped[str]
    targets: Mapped[list[str]] = mapped_column(ARRAY(Text))
    locator: Mapped[dict[str, Any]] = mapped_column(JSONB)
    excerpt: Mapped[str]
    confidence: Mapped[Decimal] = mapped_column(Numeric(4, 3))
    location: Mapped[str | None]
    pattern: Mapped[str | None]


class ContentBlobRow(SafetyBase):
    __tablename__ = "content_blobs"

    blob_ref: Mapped[str] = mapped_column(primary_key=True)
    content_hash: Mapped[str]
    size_bytes: Mapped[int]
    data: Mapped[bytes | None] = mapped_column(BYTEA)
    created_at: Mapped[datetime]
    purged_at: Mapped[datetime | None]
