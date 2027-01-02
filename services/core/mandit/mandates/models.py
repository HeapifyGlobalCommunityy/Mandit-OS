from datetime import datetime
from typing import Any

from sqlalchemy import CHAR, BigInteger, DateTime, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True), str: Text()}


class MandateRow(Base):
    __tablename__ = "mandates"
    mandate_id: Mapped[str] = mapped_column(primary_key=True)
    version: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[str]
    agent_id: Mapped[str]
    agent_key_thumbprint: Mapped[str]
    task_description: Mapped[str]
    constraints: Mapped[dict[str, Any]] = mapped_column(JSONB)
    not_before: Mapped[datetime]
    expires_at: Mapped[datetime]
    nonce: Mapped[str]
    supersedes: Mapped[str | None]
    signature: Mapped[dict[str, Any]] = mapped_column(JSONB)
    digest: Mapped[str]
    status: Mapped[str]
    created_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]


class MandateSpendRow(Base):
    __tablename__ = "mandate_spend"
    reservation_id: Mapped[str] = mapped_column(primary_key=True)
    mandate_id: Mapped[str]
    mandate_version: Mapped[int | None]
    proposal_id: Mapped[str] = mapped_column(unique=True)
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(CHAR(3))
    status: Mapped[str]
    created_at: Mapped[datetime]
