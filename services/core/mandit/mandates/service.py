from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from ulid import ULID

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
from .models import MandateRow, MandateSpendRow
from .schemas import (
    Constraints,
    Mandate,
    MandateError,
    SpendReservation,
    SpendStatus,
    UsableMandate,
)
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

    @asynccontextmanager
    async def _tx(self, session: AsyncSession | None) -> AsyncIterator[AsyncSession]:
        if session is not None:
            yield session
            return
        async with self.sessions.begin() as owned:
            yield owned

    @asynccontextmanager
    async def _ro(self, session: AsyncSession | None) -> AsyncIterator[AsyncSession]:
        if session is not None:
            yield session
            return
        async with self.sessions() as owned:
            yield owned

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
        try:
            await self.events.emit(
                session,
                transaction_id=transaction_id,
                event_type=name,
                producer="mandates",
                actor={"type": caller.kind, "id": caller.id},
                refs=refs,
                payload=payload,
            )
        except Exception as exc:
            raise MandateError("DEPENDENCY_UNAVAILABLE") from exc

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
                unsigned = (
                    {k: v for k, v in document.items() if k != "signature"}
                    if isinstance(document, Mapping)
                    else mandate.model_dump(exclude={"signature"})
                )
                signed_bytes = digest(unsigned)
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
                raw_constraints = (
                    unsigned["constraints"]
                    if isinstance(unsigned.get("constraints"), Mapping)
                    else values["constraints"]
                )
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
                        "constraints_digest": "sha256:" + digest(dict(raw_constraints)).hex(),
                        "expires_at": mandate.expires_at,
                        "supersedes": None,
                    },
                )
        except MandateError as exc:
            if exc.code != "DEPENDENCY_UNAVAILABLE":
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

    @staticmethod
    def _reservation(
        row: MandateSpendRow, *, spent_after_minor: int | None = None
    ) -> SpendReservation:
        return SpendReservation(
            reservation_id=row.reservation_id,
            mandate_id=row.mandate_id,
            proposal_id=row.proposal_id,
            amount_minor=row.amount_minor,
            currency=row.currency.strip(),
            status=cast(SpendStatus, row.status),
            created_at=row.created_at,
            spent_after_minor=spent_after_minor,
        )

    @staticmethod
    def _check_usable_row(row: MandateRow, now: datetime) -> Constraints:
        if row.status != "ACTIVE":
            raise MandateError(f"MANDATE_{row.status}")
        if now >= row.expires_at:
            raise MandateError("MANDATE_EXPIRED")
        if now < row.not_before:
            raise MandateError("MANDATE_NOT_YET_VALID")
        return Constraints.model_validate(row.constraints)

    async def assert_usable(
        self,
        mandate_id: str,
        agent: Any | None = None,
        *,
        session: AsyncSession | None = None,
    ) -> UsableMandate:
        if not mandate_id:
            raise MandateError("NOT_FOUND")
        now = datetime.now(UTC)
        async with self._ro(session) as db:
            row = await db.scalar(
                select(MandateRow)
                .where(MandateRow.mandate_id == mandate_id)
                .order_by(MandateRow.version.desc())
                .limit(1)
                # A caller's session may hold an older copy, e.g. from before a revocation.
                .execution_options(populate_existing=True)
            )
            if row is None:
                raise MandateError("NOT_FOUND")
            constraints = self._check_usable_row(row, now)
            if agent is not None:
                agent_id = getattr(agent, "agent_id", None)
                key_thumbprint = getattr(agent, "key_thumbprint", None)
                if row.agent_id != agent_id or row.agent_key_thumbprint != key_thumbprint:
                    raise MandateError("AGENT_NOT_BOUND_TO_MANDATE")
            return UsableMandate(
                mandate_id=row.mandate_id,
                version=row.version,
                user_id=row.user_id,
                agent_id=row.agent_id,
                agent_key_thumbprint=row.agent_key_thumbprint,
                constraints=constraints,
                allowed_merchants=tuple(constraints.allowed_merchants),
                allowed_domains=tuple(d.lower() for d in constraints.allowed_domains),
                not_before=row.not_before,
                expires_at=row.expires_at,
                status="ACTIVE",
            )

    async def get_reservation(
        self,
        reservation_id: str,
        *,
        session: AsyncSession | None = None,
    ) -> SpendReservation | None:
        if not reservation_id:
            return None
        async with self._ro(session) as db:
            row = await db.get(MandateSpendRow, reservation_id, populate_existing=True)
            return None if row is None else self._reservation(row)

    async def reserve_spend(
        self,
        mandate_id: str,
        proposal_id: str,
        amount_minor: int,
        currency: str,
        *,
        session: AsyncSession | None = None,
        transaction_id: str | None = None,
        caller: Caller | None = None,
    ) -> SpendReservation:
        if not mandate_id:
            raise MandateError("NOT_FOUND")
        if not proposal_id or amount_minor <= 0 or not currency:
            raise MandateError("MANDATE_MALFORMED")
        actor = caller if caller is not None else Caller("SERVICE", "svc_mandates")
        txn_id = transaction_id or f"txn_{ULID()}"
        now = datetime.now(UTC)
        async with self._tx(session) as tx:
            mandate_row = await tx.scalar(
                select(MandateRow)
                .where(MandateRow.mandate_id == mandate_id)
                .order_by(MandateRow.version.desc())
                .limit(1)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if mandate_row is None:
                raise MandateError("NOT_FOUND")
            constraints = self._check_usable_row(mandate_row, now)

            existing = await tx.scalar(
                select(MandateSpendRow)
                .where(MandateSpendRow.proposal_id == proposal_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if existing is not None:
                if (
                    existing.mandate_id == mandate_id
                    and existing.amount_minor == amount_minor
                    and existing.currency.strip() == currency
                    and existing.status == "RESERVED"
                ):
                    return self._reservation(existing)
                raise MandateError("CONFLICT")

            if currency != constraints.currency:
                raise MandateError("CURRENCY_MISMATCH")
            if amount_minor > constraints.max_amount_per_txn_minor:
                raise MandateError("OVER_TXN_CAP")

            totals = (
                await tx.execute(
                    text(
                        "SELECT COALESCE(sum(amount_minor),0), count(*) FROM mandate_spend "
                        "WHERE mandate_id=:id AND status IN ('RESERVED','COMMITTED')"
                    ),
                    {"id": mandate_id},
                )
            ).one()
            spent_minor = int(totals[0])
            txn_count = int(totals[1])
            if spent_minor + amount_minor > constraints.max_amount_total_minor:
                raise MandateError("OVER_TOTAL_CAP")
            if txn_count + 1 > constraints.max_txn_count:
                raise MandateError("TXN_COUNT_EXCEEDED")

            spent_after_minor = spent_minor + amount_minor
            spend_row = MandateSpendRow(
                reservation_id=f"res_{ULID()}",
                mandate_id=mandate_id,
                proposal_id=proposal_id,
                amount_minor=amount_minor,
                currency=currency,
                status="RESERVED",
                created_at=now,
            )
            # Another mandate may be reserving this proposal: its row lock does not block ours, so
            # the unique proposal_id decides. DO NOTHING keeps the caller's transaction usable.
            inserted = await tx.scalar(
                insert(MandateSpendRow)
                .values(
                    {
                        col.name: getattr(spend_row, col.name)
                        for col in MandateSpendRow.__table__.columns
                    }
                )
                .on_conflict_do_nothing(index_elements=["proposal_id"])
                .returning(MandateSpendRow.reservation_id)
            )
            if inserted is None:
                raise MandateError("CONFLICT")
            await self.event(
                tx,
                actor,
                "SPEND_RESERVED",
                {"mandate_id": mandate_id, "proposal_id": proposal_id},
                {
                    "reservation_id": spend_row.reservation_id,
                    "amount_minor": amount_minor,
                    "currency": currency,
                    "spent_after_minor": spent_after_minor,
                },
                transaction_id=txn_id,
            )
            return self._reservation(spend_row, spent_after_minor=spent_after_minor)

    async def commit_spend(
        self,
        reservation_id: str,
        *,
        session: AsyncSession | None = None,
        transaction_id: str | None = None,
        caller: Caller | None = None,
    ) -> SpendReservation:
        if not reservation_id:
            raise MandateError("NOT_FOUND")
        actor = caller if caller is not None else Caller("SERVICE", "svc_mandates")
        txn_id = transaction_id or f"txn_{ULID()}"
        async with self._tx(session) as tx:
            mandate_id = await tx.scalar(
                select(MandateSpendRow.mandate_id).where(
                    MandateSpendRow.reservation_id == reservation_id
                )
            )
            if mandate_id is None:
                raise MandateError("NOT_FOUND")
            mandate_row = await tx.scalar(
                select(MandateRow)
                .where(MandateRow.mandate_id == mandate_id)
                .order_by(MandateRow.version.desc())
                .limit(1)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            row = await tx.scalar(
                select(MandateSpendRow)
                .where(MandateSpendRow.reservation_id == reservation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is None:
                raise MandateError("NOT_FOUND")
            if row.status == "COMMITTED":
                return self._reservation(row)
            if row.status != "RESERVED":
                raise MandateError("CONFLICT")
            row.status = "COMMITTED"
            await tx.flush()
            await self.event(
                tx,
                actor,
                "SPEND_COMMITTED",
                {"mandate_id": row.mandate_id},
                {"reservation_id": row.reservation_id},
                transaction_id=txn_id,
            )
            if mandate_row is not None and mandate_row.status == "ACTIVE":
                committed = (
                    await tx.execute(
                        text(
                            "SELECT COALESCE(sum(amount_minor),0), count(*) FROM mandate_spend "
                            "WHERE mandate_id=:id AND status='COMMITTED'"
                        ),
                        {"id": row.mandate_id},
                    )
                ).one()
                committed_spent = int(committed[0])
                committed_count = int(committed[1])
                constraints = Constraints.model_validate(mandate_row.constraints)
                if (
                    committed_spent >= constraints.max_amount_total_minor
                    or committed_count >= constraints.max_txn_count
                ):
                    mandate_row.status = "EXHAUSTED"
                    await tx.flush()
                    await self.event(
                        tx,
                        actor,
                        "MANDATE_EXHAUSTED",
                        {"mandate_id": mandate_row.mandate_id},
                        {"spent_minor": committed_spent, "txn_count": committed_count},
                        transaction_id=txn_id,
                    )
            return self._reservation(row)

    async def release_spend(
        self,
        reservation_id: str,
        *,
        reason: str = "payment_failed",
        session: AsyncSession | None = None,
        transaction_id: str | None = None,
        caller: Caller | None = None,
    ) -> SpendReservation:
        if not reservation_id:
            raise MandateError("NOT_FOUND")
        actor = caller if caller is not None else Caller("SERVICE", "svc_mandates")
        txn_id = transaction_id or f"txn_{ULID()}"
        async with self._tx(session) as tx:
            row = await tx.scalar(
                select(MandateSpendRow)
                .where(MandateSpendRow.reservation_id == reservation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is None:
                raise MandateError("NOT_FOUND")
            if row.status == "RELEASED":
                return self._reservation(row)
            if row.status != "RESERVED":
                raise MandateError("CONFLICT")
            row.status = "RELEASED"
            await tx.flush()
            await self.event(
                tx,
                actor,
                "SPEND_RELEASED",
                {"mandate_id": row.mandate_id},
                {"reservation_id": row.reservation_id, "reason": reason},
                transaction_id=txn_id,
            )
            return self._reservation(row)
