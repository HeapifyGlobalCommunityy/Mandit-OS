from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mandit.common.events import EventEmitter
from mandit.grounding.interface import MerchantDirectory
from mandit.identity.interface import active_user_jwk, agent_key_active

from .matching import (
    MandateState,
    MandateStatus,
    MatchResult,
    ProposedAction,
)
from .matching import match as evaluate_match
from .models import MandateRow
from .schemas import Constraints, Mandate, MandateError
from .signing import digest, verify


@dataclass(frozen=True)
class Caller:
    kind: Literal["USER", "SERVICE", "AGENT"]
    id: str
    key_thumbprint: str | None = None


def user(caller: Caller) -> None:
    if caller.kind != "USER" or not caller.id:
        raise MandateError("FORBIDDEN")


def service_caller(caller: Caller) -> None:
    if caller.kind != "SERVICE" or not caller.id:
        raise MandateError("FORBIDDEN")


def timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class MandateRegistry:
    def __init__(self, sessions: async_sessionmaker[AsyncSession], merchants: MerchantDirectory):
        self.sessions = sessions
        self.merchants = merchants
        self.events = EventEmitter(durable_only=True)

    async def event(
        self,
        session: AsyncSession,
        caller: Caller,
        name: str,
        refs: dict[str, str],
        payload: dict[str, Any],
        *,
        transaction_id: str | None = None,
    ) -> None:
        await self.events.emit(
            session,
            transaction_id=transaction_id,
            event_type=name,
            producer="mandates",
            actor={"type": caller.kind, "id": caller.id},
            refs=refs,
            payload=payload,
        )

    async def rejected(self, caller: Caller, code: str, fingerprint: str | None) -> None:
        async with self.sessions.begin() as session:
            await self.event(
                session,
                caller,
                "MANDATE_REJECTED",
                {"user_id": caller.id},
                {"code": code, "digest": fingerprint},
            )

    async def create(self, caller: Caller, document: Any) -> dict[str, Any]:
        user(caller)
        fingerprint = None
        try:
            try:
                mandate = Mandate.model_validate(document)
            except ValidationError:
                raise MandateError("MANDATE_MALFORMED") from None
            now = datetime.now(UTC)
            mandate.validate_window(now)
            if mandate.user_id != caller.id:
                raise MandateError("FORBIDDEN")
            async with self.sessions.begin() as session:
                jwk = await active_user_jwk(session, caller.id, mandate.signature.key_id)
                if jwk is None:
                    raise MandateError("MANDATE_SIGNATURE_INVALID")
                signed_bytes = digest(mandate.model_dump(exclude={"signature"}))
                fingerprint = "sha256:" + signed_bytes.hex()
                verify(mandate, jwk, signed_bytes)
                if not await agent_key_active(
                    session, mandate.agent_id, mandate.agent_key_thumbprint
                ):
                    raise MandateError("AGENT_REVOKED")
                domains: set[str] = set()
                for merchant_id in mandate.constraints.allowed_merchants:
                    merchant = await self.merchants.get_merchant(merchant_id)
                    if (
                        not merchant
                        or merchant.status != "VERIFIED"
                        or merchant.merchant_id != merchant_id
                    ):
                        raise MandateError("MERCHANT_NOT_IN_REGISTRY")
                    domains.update(merchant.domains)
                if set(mandate.constraints.allowed_domains) != domains:
                    raise MandateError("MERCHANT_NOT_IN_REGISTRY")
                now = datetime.now(UTC)
                mandate.validate_window(now)
                values = mandate.model_dump()
                values.update(
                    not_before=datetime.fromisoformat(mandate.not_before),
                    expires_at=datetime.fromisoformat(mandate.expires_at),
                    created_at=now,
                    status="ACTIVE",
                    digest=fingerprint,
                )
                statement = (
                    insert(MandateRow)
                    .values(**values)
                    .on_conflict_do_nothing()
                    .returning(MandateRow.mandate_id)
                )
                if await session.scalar(statement) is None:
                    raise MandateError("CONFLICT")
                await self.event(
                    session,
                    caller,
                    "MANDATE_CREATED",
                    {
                        "user_id": caller.id,
                        "agent_id": mandate.agent_id,
                        "mandate_id": mandate.mandate_id,
                    },
                    {
                        "version": mandate.version,
                        "digest": fingerprint,
                        "constraints_digest": "sha256:" + digest(values["constraints"]).hex(),
                        "expires_at": mandate.expires_at,
                        "supersedes": None,
                    },
                )
        except MandateError as exc:
            await self.rejected(caller, exc.code, fingerprint)
            raise
        return {
            "mandate_id": mandate.mandate_id,
            "version": mandate.version,
            "status": "ACTIVE",
            "digest": fingerprint,
            "created_at": timestamp(now),
        }

    async def get(self, caller: Caller, mandate_id: str) -> dict[str, Any]:
        async with self.sessions() as session:
            row = await session.get(MandateRow, (mandate_id, 1))
            if row is None or not (
                caller.kind == "SERVICE"
                or (caller.kind == "USER" and caller.id == row.user_id)
                or (
                    caller.kind == "AGENT"
                    and caller.id == row.agent_id
                    and caller.key_thumbprint == row.agent_key_thumbprint
                )
            ):
                raise MandateError("NOT_FOUND")
            totals = (
                await session.execute(
                    text(
                        "SELECT COALESCE(sum(amount_minor),0), count(*) FROM mandate_spend "
                        "WHERE mandate_id=:id AND status IN ('RESERVED','COMMITTED')"
                    ),
                    {"id": mandate_id},
                )
            ).one()
            result = {col.name: getattr(row, col.name) for col in MandateRow.__table__.columns}
            for field in ("not_before", "expires_at", "created_at", "revoked_at"):
                if result[field] is not None:
                    result[field] = timestamp(result[field])
            if caller.kind == "AGENT":
                result["signature"] = {k: v for k, v in row.signature.items() if k != "value"}
            result.update(
                status=self.status(row),
                spent_minor=int(totals[0]),
                txn_count=totals[1],
                remaining_minor=row.constraints["max_amount_total_minor"] - int(totals[0]),
            )
            return result

    @staticmethod
    def status(row: MandateRow) -> str:
        return (
            "EXPIRED"
            if row.status == "ACTIVE" and row.expires_at <= datetime.now(UTC)
            else row.status
        )

    async def list_owned(self, caller: Caller, after: str, limit: int) -> dict[str, Any]:
        user(caller)
        if not 1 <= limit <= 100:
            raise MandateError("MANDATE_MALFORMED")
        async with self.sessions() as session:
            rows = (
                await session.scalars(
                    select(MandateRow)
                    .where(MandateRow.user_id == caller.id, MandateRow.mandate_id > after)
                    .order_by(MandateRow.mandate_id)
                    .limit(limit + 1)
                )
            ).all()
            page = rows[:limit]
            balances = (
                dict(
                    (
                        await session.execute(
                            text(
                                "SELECT mandate_id, SUM(amount_minor) FROM mandate_spend "
                                "WHERE mandate_id = ANY(:ids) "
                                "AND status IN ('RESERVED','COMMITTED') "
                                "GROUP BY mandate_id"
                            ),
                            {"ids": [row.mandate_id for row in page]},
                        )
                    )
                    .tuples()
                    .all()
                )
                if page
                else {}
            )
            return {
                "items": [
                    {
                        "mandate_id": row.mandate_id,
                        "version": row.version,
                        "agent_id": row.agent_id,
                        "status": self.status(row),
                        "expires_at": timestamp(row.expires_at),
                        "remaining_minor": row.constraints["max_amount_total_minor"]
                        - int(balances.get(row.mandate_id, 0)),
                    }
                    for row in page
                ],
                "next_cursor": rows[limit - 1].mandate_id if len(rows) > limit else None,
            }

    async def revoke(self, caller: Caller, mandate_id: str, reason: str) -> dict[str, Any]:
        user(caller)
        async with self.sessions.begin() as session:
            row = await session.scalar(
                select(MandateRow)
                .where(
                    MandateRow.mandate_id == mandate_id,
                    MandateRow.version == 1,
                    MandateRow.user_id == caller.id,
                )
                .with_for_update()
            )
            if row is None:
                raise MandateError("NOT_FOUND")
            if self.status(row) == "ACTIVE":
                row.status, row.revoked_at = "REVOKED", datetime.now(UTC)
                await self.event(
                    session,
                    caller,
                    "MANDATE_REVOKED",
                    {"user_id": caller.id, "mandate_id": mandate_id},
                    {"reason": reason, "version": row.version},
                )
            if row.status != "REVOKED" or row.revoked_at is None:
                raise MandateError("CONFLICT")
            return {
                "mandate_id": mandate_id,
                "status": row.status,
                "revoked_at": timestamp(row.revoked_at),
            }

    async def match(
        self,
        mandate_id: str,
        action: ProposedAction,
        *,
        caller: Caller | None = None,
        transaction_id: str | None = None,
        proposal_id: str | None = None,
    ) -> MatchResult:
        if caller is not None:
            service_caller(caller)
        if not mandate_id:
            raise MandateError("NOT_FOUND")
        actor = caller if caller is not None else Caller("SERVICE", "svc_mandates")
        async with self.sessions.begin() as session:
            row = await session.scalar(
                select(MandateRow)
                .where(MandateRow.mandate_id == mandate_id)
                .order_by(MandateRow.version.desc())
                .limit(1)
            )
            if row is None:
                raise MandateError("NOT_FOUND")
            totals = (
                await session.execute(
                    text(
                        "SELECT COALESCE(sum(amount_minor),0), count(*) FROM mandate_spend "
                        "WHERE mandate_id=:id AND status IN ('RESERVED','COMMITTED')"
                    ),
                    {"id": mandate_id},
                )
            ).one()
            state = MandateState(
                mandate_id=row.mandate_id,
                version=row.version,
                agent_id=row.agent_id,
                agent_key_thumbprint=row.agent_key_thumbprint,
                constraints=Constraints.model_validate(row.constraints),
                not_before=row.not_before,
                expires_at=row.expires_at,
                status=cast(MandateStatus, row.status),
            )
            result = evaluate_match(
                state,
                action,
                spent_minor=int(totals[0]),
                txn_count=int(totals[1]),
            )
            refs = {"mandate_id": row.mandate_id}
            if proposal_id is not None:
                refs["proposal_id"] = proposal_id
            await self.event(
                session,
                actor,
                "MANDATE_MATCH_EVALUATED",
                refs,
                {
                    "satisfied": result.satisfied,
                    "violations": [v.code for v in result.violations],
                    "signals": [s.code for s in result.signals],
                    "matcher_version": result.matcher_version,
                },
                transaction_id=transaction_id,
            )
            return result
