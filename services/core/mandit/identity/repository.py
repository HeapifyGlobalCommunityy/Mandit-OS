"""Registry storage behind the registration service.

`RegistrationService` talks to a `UnitOfWork`: one database transaction that exposes the
registry store and an event sink bound to the same session. The service calls `commit()` only
after every write and event in the operation succeeded; leaving the block without committing
rolls everything back, so a registry change never exists without its ledger event.
"""

from collections.abc import Callable
from datetime import datetime
from types import TracebackType
from typing import Literal, Protocol, Self, cast

from sqlalchemy import func, select, update
from sqlalchemy.exc import DBAPIError, IntegrityError, InterfaceError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .events import EventSink
from .models import (
    AgentChallengeRow,
    AgentCredentialRow,
    AgentKeyRow,
    AgentRow,
    OperatorRow,
    UserKeyRow,
)
from .schemas import (
    AgentKeyRecord,
    AgentKeyStatus,
    AgentRecord,
    AgentStatus,
    AgentView,
    ChallengeRecord,
    CredentialRecord,
    IdentityError,
    OperatorRecord,
    OperatorStatus,
    UserKeyRecord,
)

LockMode = Literal["share", "update"] | None

UNIQUE_VIOLATION = "23505"


class RegistrationStore(Protocol):
    async def add_user_key(self, key: UserKeyRecord) -> None: ...

    async def add_operator(self, operator: OperatorRecord) -> None: ...

    async def get_operator(
        self, operator_id: str, *, lock: LockMode = None
    ) -> OperatorRecord | None: ...

    async def save_operator_status(self, operator: OperatorRecord) -> None: ...

    async def add_agent(self, agent: AgentRecord, key: AgentKeyRecord) -> None:
        """Raises IdentityError("CONFLICT") if the key thumbprint is already registered."""
        ...

    async def get_agent(self, agent_id: str) -> AgentView | None: ...

    # --- Key rotation, revocation and directory (R5) ---

    async def get_agent_locked(
        self, agent_id: str, *, lock: LockMode = "update"
    ) -> AgentView | None: ...

    async def add_agent_key(self, key: AgentKeyRecord) -> None:
        """Raises IdentityError("CONFLICT") if the key thumbprint is already registered."""
        ...

    async def retire_agent_key(
        self, agent_id: str, key_id: str, *, retired_at: datetime
    ) -> AgentKeyRecord | None: ...

    async def revoke_agent(
        self, agent_id: str, *, revoked_at: datetime, reason: str
    ) -> tuple[AgentRecord, tuple[str, ...]] | None: ...

    async def list_revocations(
        self, *, since: datetime | None
    ) -> tuple[list[AgentRecord], list[AgentKeyRecord]]: ...

    # --- Credential issuance (R3) ---

    async def get_agent_key(
        self, agent_id: str, key_id: str, *, lock: LockMode = None
    ) -> tuple[AgentRecord, AgentKeyRecord] | None:
        """The agent and one of its keys; None if the key does not belong to that agent.

        `lock` applies to both rows: "update" serializes challenge creation per key, "share"
        keeps a concurrent revocation or retirement waiting until a token issuance commits.
        """
        ...

    async def count_open_challenges(self, key_id: str, now: datetime) -> int:
        """Challenges of the key that are neither consumed nor expired at `now`."""
        ...

    async def add_challenge(self, challenge: ChallengeRecord) -> None: ...

    async def consume_challenge(
        self, challenge_id: str, *, agent_id: str, key_id: str, now: datetime
    ) -> ChallengeRecord | None:
        """Atomically mark an unconsumed, unexpired challenge of this agent and key as consumed.

        Returns the consumed challenge, or None if no such challenge exists. Of any number of
        concurrent calls for one challenge, at most one returns it.
        """
        ...

    async def add_credential(self, credential: CredentialRecord) -> None: ...


class UnitOfWork(Protocol):
    store: RegistrationStore
    events: EventSink

    async def __aenter__(self) -> Self: ...

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...

    async def commit(self) -> None: ...


# --- PostgreSQL implementation -----------------------------------------------------------


def _operator(row: OperatorRow) -> OperatorRecord:
    return OperatorRecord(
        operator_id=row.operator_id,
        legal_name=row.legal_name,
        domain=row.domain,
        contact_email=row.contact_email,
        status=cast(OperatorStatus, row.status),
        verified_at=row.verified_at,
        created_at=row.created_at,
    )


def _agent(row: AgentRow) -> AgentRecord:
    return AgentRecord(
        agent_id=row.agent_id,
        operator_id=row.operator_id,
        name=row.name,
        version=row.version,
        model_declared=row.model_declared,
        scopes=tuple(row.scopes),
        status=cast(AgentStatus, row.status),
        created_at=row.created_at,
        revoked_at=row.revoked_at,
        revoked_reason=row.revoked_reason,
    )


def _key(row: AgentKeyRow) -> AgentKeyRecord:
    return AgentKeyRecord(
        key_id=row.key_id,
        agent_id=row.agent_id,
        jwk={str(k): str(v) for k, v in row.jwk.items()},
        thumbprint=row.thumbprint,
        status=cast(AgentKeyStatus, row.status),
        created_at=row.created_at,
        retired_at=row.retired_at,
    )


class SqlRegistrationStore:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add_user_key(self, key: UserKeyRecord) -> None:
        self._session.add(
            UserKeyRow(
                key_id=key.key_id,
                user_id=key.user_id,
                jwk=key.jwk,
                created_at=key.created_at,
                alg=key.alg,
                status=key.status,
            )
        )
        await self._session.flush()

    async def add_operator(self, operator: OperatorRecord) -> None:
        self._session.add(OperatorRow(**operator.__dict__))
        await self._session.flush()

    async def get_operator(
        self, operator_id: str, *, lock: LockMode = None
    ) -> OperatorRecord | None:
        query = select(OperatorRow).where(OperatorRow.operator_id == operator_id)
        if lock is not None:
            # FOR SHARE keeps the operator from changing status until this transaction ends;
            # FOR UPDATE serializes concurrent status changes of the same operator.
            query = query.with_for_update(read=lock == "share")
        row = (await self._session.execute(query)).scalar_one_or_none()
        return None if row is None else _operator(row)

    async def save_operator_status(self, operator: OperatorRecord) -> None:
        await self._session.execute(
            update(OperatorRow)
            .where(OperatorRow.operator_id == operator.operator_id)
            .values(status=operator.status, verified_at=operator.verified_at)
        )

    async def add_agent(self, agent: AgentRecord, key: AgentKeyRecord) -> None:
        try:
            # Two flushes: the mappings declare no relationship, so the unit of work would not
            # otherwise order the agent row before the key row that references it.
            self._session.add(AgentRow(**{**agent.__dict__, "scopes": list(agent.scopes)}))
            await self._session.flush()
            self._session.add(AgentKeyRow(**key.__dict__))
            await self._session.flush()
        except IntegrityError as exc:
            # The UNIQUE constraint on agent_keys.thumbprint is the authority; a check-then-
            # insert in application code alone would race with a concurrent registration.
            if getattr(exc.orig, "sqlstate", None) == UNIQUE_VIOLATION:
                raise IdentityError("CONFLICT", "Public key is already registered") from exc
            raise

    async def get_agent(self, agent_id: str) -> AgentView | None:
        row = await self._session.get(AgentRow, agent_id)
        if row is None:
            return None
        keys = await self._session.execute(
            select(AgentKeyRow)
            .where(AgentKeyRow.agent_id == agent_id)
            .order_by(AgentKeyRow.created_at, AgentKeyRow.key_id)
        )
        return AgentView(_agent(row), tuple(_key(k) for k in keys.scalars()))

    async def get_agent_locked(
        self, agent_id: str, *, lock: LockMode = "update"
    ) -> AgentView | None:
        query = select(AgentRow).where(AgentRow.agent_id == agent_id)
        if lock is not None:
            query = query.with_for_update(read=lock == "share")
        row = (await self._session.execute(query)).scalar_one_or_none()
        if row is None:
            return None
        keys_query = (
            select(AgentKeyRow)
            .where(AgentKeyRow.agent_id == agent_id)
            .order_by(AgentKeyRow.created_at, AgentKeyRow.key_id)
        )
        if lock is not None:
            keys_query = keys_query.with_for_update(read=lock == "share")
        keys = await self._session.execute(keys_query)
        return AgentView(_agent(row), tuple(_key(k) for k in keys.scalars()))

    async def add_agent_key(self, key: AgentKeyRecord) -> None:
        try:
            self._session.add(AgentKeyRow(**key.__dict__))
            await self._session.flush()
        except IntegrityError as exc:
            if getattr(exc.orig, "sqlstate", None) == UNIQUE_VIOLATION:
                raise IdentityError("CONFLICT", "Public key is already registered") from exc
            raise

    async def retire_agent_key(
        self, agent_id: str, key_id: str, *, retired_at: datetime
    ) -> AgentKeyRecord | None:
        stmt = (
            update(AgentKeyRow)
            .where(
                AgentKeyRow.agent_id == agent_id,
                AgentKeyRow.key_id == key_id,
                AgentKeyRow.status == "ACTIVE",
            )
            .values(status="RETIRED", retired_at=retired_at)
            .returning(AgentKeyRow)
            .execution_options(synchronize_session=False)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return None if row is None else _key(row)

    async def revoke_agent(
        self, agent_id: str, *, revoked_at: datetime, reason: str
    ) -> tuple[AgentRecord, tuple[str, ...]] | None:
        agent_stmt = (
            update(AgentRow)
            .where(AgentRow.agent_id == agent_id)
            .values(status="REVOKED", revoked_at=revoked_at, revoked_reason=reason)
            .returning(AgentRow)
            .execution_options(synchronize_session=False)
        )
        agent_row = (await self._session.execute(agent_stmt)).scalar_one_or_none()
        if agent_row is None:
            return None
        key_stmt = (
            update(AgentKeyRow)
            .where(AgentKeyRow.agent_id == agent_id, AgentKeyRow.status != "REVOKED")
            .values(
                status="REVOKED",
                retired_at=func.coalesce(AgentKeyRow.retired_at, revoked_at),
            )
            .returning(AgentKeyRow.key_id)
            .execution_options(synchronize_session=False)
        )
        revoked_keys = tuple((await self._session.execute(key_stmt)).scalars().all())
        return _agent(agent_row), revoked_keys

    async def list_revocations(
        self, *, since: datetime | None
    ) -> tuple[list[AgentRecord], list[AgentKeyRecord]]:
        agent_stmt = select(AgentRow).where(AgentRow.status == "REVOKED")
        if since is not None:
            agent_stmt = agent_stmt.where(AgentRow.revoked_at >= since)
        agent_stmt = agent_stmt.order_by(AgentRow.revoked_at, AgentRow.agent_id)
        agents = [_agent(r) for r in (await self._session.execute(agent_stmt)).scalars()]

        key_stmt = select(AgentKeyRow).where(AgentKeyRow.status.in_(("REVOKED", "RETIRED")))
        if since is not None:
            key_stmt = key_stmt.where(
                func.coalesce(AgentKeyRow.retired_at, AgentKeyRow.created_at) >= since
            )
        key_stmt = key_stmt.order_by(AgentKeyRow.created_at, AgentKeyRow.key_id)
        keys = [_key(r) for r in (await self._session.execute(key_stmt)).scalars()]
        return agents, keys

    async def get_agent_key(
        self, agent_id: str, key_id: str, *, lock: LockMode = None
    ) -> tuple[AgentRecord, AgentKeyRecord] | None:
        query = (
            select(AgentRow, AgentKeyRow)
            .join(AgentKeyRow, AgentKeyRow.agent_id == AgentRow.agent_id)
            .where(AgentRow.agent_id == agent_id, AgentKeyRow.key_id == key_id)
        )
        if lock is not None:
            query = query.with_for_update(read=lock == "share")
        row = (await self._session.execute(query)).one_or_none()
        return None if row is None else (_agent(row[0]), _key(row[1]))

    async def count_open_challenges(self, key_id: str, now: datetime) -> int:
        query = select(func.count()).where(
            AgentChallengeRow.key_id == key_id,
            AgentChallengeRow.consumed_at.is_(None),
            AgentChallengeRow.expires_at > now,
        )
        return int((await self._session.execute(query)).scalar_one())

    async def add_challenge(self, challenge: ChallengeRecord) -> None:
        self._session.add(AgentChallengeRow(**challenge.__dict__))
        await self._session.flush()

    async def consume_challenge(
        self, challenge_id: str, *, agent_id: str, key_id: str, now: datetime
    ) -> ChallengeRecord | None:
        # One conditional UPDATE is the single-use guarantee: PostgreSQL re-checks the WHERE
        # clause after waiting for a concurrent update of the row, so exactly one caller wins.
        statement = (
            update(AgentChallengeRow)
            .where(
                AgentChallengeRow.challenge_id == challenge_id,
                AgentChallengeRow.agent_id == agent_id,
                AgentChallengeRow.key_id == key_id,
                AgentChallengeRow.consumed_at.is_(None),
                AgentChallengeRow.expires_at > now,
            )
            .values(consumed_at=now)
            .returning(
                AgentChallengeRow.challenge_id,
                AgentChallengeRow.agent_id,
                AgentChallengeRow.key_id,
                AgentChallengeRow.nonce,
                AgentChallengeRow.expires_at,
                AgentChallengeRow.consumed_at,
            )
            .execution_options(synchronize_session=False)
        )
        row = (await self._session.execute(statement)).one_or_none()
        return None if row is None else ChallengeRecord(*row)

    async def add_credential(self, credential: CredentialRecord) -> None:
        self._session.add(AgentCredentialRow(**credential.__dict__))
        await self._session.flush()


class SqlUnitOfWork:
    """One session and one transaction per registry operation."""

    store: RegistrationStore
    events: EventSink

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        event_sink_factory: Callable[[AsyncSession], EventSink],
    ) -> None:
        self._session_factory = session_factory
        self._event_sink_factory = event_sink_factory

    async def __aenter__(self) -> Self:
        self._session = self._session_factory()
        self._committed = False
        self.store = SqlRegistrationStore(self._session)
        self.events = self._event_sink_factory(self._session)
        return self

    async def commit(self) -> None:
        await self._session.commit()
        self._committed = True

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        try:
            if not self._committed:
                await self._session.rollback()
            await self._session.close()
        except DBAPIError as cleanup_exc:
            # A dead connection also fails the rollback. Report the original failure if there
            # is one; an uncommitted operation without one still fails closed.
            if exc is None and not self._committed:
                raise IdentityError(
                    "DEPENDENCY_UNAVAILABLE", "Identity storage unavailable"
                ) from cleanup_exc
        if _is_unavailable(exc):
            # Fail closed: the caller gets 503 and nothing was committed.
            raise IdentityError("DEPENDENCY_UNAVAILABLE", "Identity storage unavailable") from exc


def _is_unavailable(exc: BaseException | None) -> bool:
    return isinstance(exc, OperationalError | InterfaceError) or (
        isinstance(exc, DBAPIError) and exc.connection_invalidated
    )
