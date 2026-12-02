"""Agent lookups for other modules: `get_agent` and `is_active` of the `IdentityService` contract.

Callers are trusted in-process services (Team 4's policy engine and token service re-check an
agent before a decision or a payment token), so these methods take no caller `Principal`. The
public HTTP routes in `api.py` keep their own authorization.

Rules:

1. `is_active` is True only if the agent is ACTIVE, its operator is VERIFIED and, when a key is
   given, that key belongs to the agent and is ACTIVE. These are the status checks of
   `verify_request` (modules/01 section 5.3 step 5), so a request and a re-check agree.
2. Every call reads the registry; nothing is cached, so a revocation takes effect at once.
3. If the registry cannot be read, the call raises `IdentityError("DEPENDENCY_UNAVAILABLE")`.
   It never answers True or False without having read the current state.
4. Lookups are read-only: they emit no events and commit nothing.
"""

import os
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from .events import Actor
from .repository import SqlUnitOfWork, UnitOfWork
from .schemas import ID_PATTERN, AgentView, IdentityError


def _valid(kind: str, value: object) -> bool:
    return isinstance(value, str) and ID_PATTERN[kind].fullmatch(value) is not None


class AgentStatusService:
    def __init__(
        self,
        unit_of_work: Callable[[], UnitOfWork],
        *,
        close: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._unit_of_work = unit_of_work
        self._close = close

    async def aclose(self) -> None:
        if self._close:
            await self._close()

    async def get_agent(self, agent_id: str) -> AgentView:
        """The agent and all its keys (public members only), in any status.

        Raises IdentityError("NOT_FOUND") for an unknown or malformed agent ID.
        """
        if not _valid("agt", agent_id):
            raise IdentityError("NOT_FOUND", "Agent not found")
        async with self._unit_of_work() as uow:
            view = await uow.store.get_agent(agent_id)
        if view is None:
            raise IdentityError("NOT_FOUND", "Agent not found")
        return view

    async def is_active(self, agent_id: str, key_id: str | None = None) -> bool:
        """Whether the agent (and, if given, its key) may act now. Unknown IDs are not active."""
        if not _valid("agt", agent_id) or (key_id is not None and not _valid("akey", key_id)):
            return False
        async with self._unit_of_work() as uow:
            view = await uow.store.get_agent(agent_id)
            if view is None or view.agent.status != "ACTIVE":
                return False
            operator = await uow.store.get_operator(view.agent.operator_id)
        if operator is None or operator.status != "VERIFIED":
            return False
        return key_id is None or any(
            key.key_id == key_id and key.status == "ACTIVE" for key in view.keys
        )


class _ReadOnlySink:
    """Lookups never emit; a call here would be a bug, so it fails instead of writing."""

    def __init__(self, session: AsyncSession) -> None:
        pass

    async def emit(
        self,
        *,
        transaction_id: str | None,
        event_type: str,
        producer: str,
        actor: Actor,
        refs: dict[str, str],
        payload: dict[str, Any],
    ) -> str:
        raise RuntimeError("Agent status lookups are read-only")


def build_agent_status(database_url: str | None = None) -> AgentStatusService:
    """An `AgentStatusService` on the registry database (`DATABASE_URL` by default).

    Creating it opens no connection. Call `aclose()` on shutdown to release the pool.
    """
    engine = create_async_engine(database_url or os.environ["DATABASE_URL"], pool_pre_ping=True)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    return AgentStatusService(lambda: SqlUnitOfWork(sessions, _ReadOnlySink), close=engine.dispose)
