"""One bounded expiry pass; safe for concurrent maintenance workers."""

import asyncio
import os
import sys
from datetime import UTC

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from mandit.common.events import EventEmitter

from .models import MandateRow


async def expire_due(sessions: async_sessionmaker[AsyncSession], *, limit: int = 100) -> int:
    if not 1 <= limit <= 1000:
        raise ValueError("Expiry batch size must be between 1 and 1000")
    emitter = EventEmitter(durable_only=True)
    async with sessions.begin() as session:
        rows = (
            await session.scalars(
                select(MandateRow)
                .where(MandateRow.status == "ACTIVE", MandateRow.expires_at <= func.now())
                .order_by(MandateRow.expires_at, MandateRow.mandate_id, MandateRow.version)
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
        ).all()
        for row in rows:
            row.status = "EXPIRED"
            await emitter.emit(
                session,
                transaction_id=None,
                event_type="MANDATE_EXPIRED",
                producer="mandates",
                actor={"type": "SERVICE", "id": "svc_mandates"},
                refs={"mandate_id": row.mandate_id},
                payload={
                    "version": row.version,
                    "expired_at": row.expires_at.astimezone(UTC)
                    .isoformat(timespec="milliseconds")
                    .replace("+00:00", "Z"),
                },
            )
    return len(rows)


async def main() -> None:
    engine = create_async_engine(os.environ["DATABASE_URL"])
    try:
        print(f"Expired {await expire_due(async_sessionmaker(engine))} mandates")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    with asyncio.Runner(
        loop_factory=asyncio.SelectorEventLoop if sys.platform == "win32" else None
    ) as runner:
        runner.run(main())
