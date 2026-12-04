"""AgentStatusService: the `get_agent` and `is_active` lookups other modules call."""

from types import TracebackType
from typing import Any, Self

import pytest
from identity_support import MemoryUnitOfWork, Registry, run
from sqlalchemy.exc import OperationalError

from mandit.identity.interface import AgentStatusService, build_agent_status
from mandit.identity.schemas import IdentityError
from mandit.identity.status import _ReadOnlySink


def _status(registry: Registry) -> AgentStatusService:
    return AgentStatusService(lambda: MemoryUnitOfWork(registry.db))


def _active(registry: Registry, agent_id: Any, key_id: Any = None) -> bool:
    return run(_status(registry).is_active(agent_id, key_id))


# --- get_agent ------------------------------------------------------------------------------


def test_get_agent_returns_the_registry_record(registry):
    agent, key, _ = registry.agent()
    view = run(_status(registry).get_agent(agent.agent_id))
    assert view.agent == agent and view.keys == (key,)
    assert set(view.keys[0].jwk) == {"kty", "crv", "x"}  # public members only


def test_get_agent_returns_revoked_agents_too(registry):
    # A lookup reports state; deciding what a revoked agent may do is the caller's job.
    agent, _, _ = registry.agent()
    registry.set_agent(agent.agent_id, status="REVOKED")
    assert run(_status(registry).get_agent(agent.agent_id)).agent.status == "REVOKED"


@pytest.mark.parametrize("agent_id", ["agt_MISSING", "op_TEST0000", "agt_", "agt_x'--", "", None])
def test_get_agent_unknown_or_malformed_is_not_found(registry, agent_id):
    with pytest.raises(IdentityError) as err:
        run(_status(registry).get_agent(agent_id))
    assert err.value.code == "NOT_FOUND"


# --- is_active ------------------------------------------------------------------------------


def test_active_agent_of_verified_operator(registry):
    agent, key, _ = registry.agent()
    assert _active(registry, agent.agent_id) is True
    assert _active(registry, agent.agent_id, key.key_id) is True


def test_revoked_agent_is_not_active(registry):
    agent, key, _ = registry.agent()
    registry.set_agent(agent.agent_id, status="REVOKED")
    assert _active(registry, agent.agent_id) is False
    assert _active(registry, agent.agent_id, key.key_id) is False


@pytest.mark.parametrize("status", ["PENDING", "SUSPENDED"])
def test_agent_of_unverified_operator_is_not_active(registry, status):
    agent, _, _ = registry.agent()
    registry.set_operator(agent.operator_id, status=status)
    assert _active(registry, agent.agent_id) is False


@pytest.mark.parametrize("status", ["RETIRED", "REVOKED"])
def test_inactive_key_is_not_active(registry, status):
    agent, key, _ = registry.agent()
    registry.set_key(key.key_id, status=status)
    assert _active(registry, agent.agent_id, key.key_id) is False
    assert _active(registry, agent.agent_id) is True  # the agent itself is still active


def test_key_of_another_agent_is_not_active(registry):
    agent, _, _ = registry.agent()
    _, other_key, _ = registry.agent()
    assert _active(registry, agent.agent_id, other_key.key_id) is False


@pytest.mark.parametrize(
    ("agent_id", "key_id"),
    [
        ("agt_MISSING", None),
        ("agt_x'--", None),
        ("op_TEST0000", None),
        (None, None),
        (42, None),
        ("VALID", "akey_MISSING"),
        ("VALID", "agt_NOTAKEY"),
        ("VALID", ""),
        ("VALID", 42),
    ],
)
def test_unknown_or_malformed_ids_are_not_active(registry, agent_id, key_id):
    agent, _, _ = registry.agent()
    agent_id = agent.agent_id if agent_id == "VALID" else agent_id
    assert _active(registry, agent_id, key_id) is False


def test_status_changes_apply_at_once(registry):
    # Nothing is cached: a revocation is visible to the very next check.
    agent, _, _ = registry.agent()
    status = _status(registry)
    assert run(status.is_active(agent.agent_id)) is True
    registry.set_agent(agent.agent_id, status="REVOKED")
    assert run(status.is_active(agent.agent_id)) is False


def test_lookups_are_read_only(registry):
    agent, key, _ = registry.agent()
    before = (registry.db.commits, list(registry.db.events))
    run(_status(registry).get_agent(agent.agent_id))
    run(_status(registry).is_active(agent.agent_id, key.key_id))
    assert (registry.db.commits, registry.db.events) == before


class _Unavailable:
    """A unit of work whose database is down, as SqlUnitOfWork reports it."""

    async def __aenter__(self) -> Self:
        raise IdentityError("DEPENDENCY_UNAVAILABLE", "Identity storage unavailable")

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None


@pytest.mark.parametrize("call", ["get_agent", "is_active"])
def test_unavailable_registry_raises_instead_of_answering(call):
    status = AgentStatusService(lambda: _Unavailable())  # type: ignore[arg-type, return-value]
    with pytest.raises(IdentityError) as err:
        run(getattr(status, call)("agt_X"))
    assert err.value.code == "DEPENDENCY_UNAVAILABLE"


# --- build_agent_status ---------------------------------------------------------------------


def test_built_service_fails_closed_on_an_unreachable_database():
    async def scenario() -> None:
        # Nothing listens on port 1, so the connection is refused immediately.
        status = build_agent_status(
            "postgresql+psycopg://postgres@127.0.0.1:1/mandit_test?connect_timeout=2"
        )
        try:
            with pytest.raises(IdentityError) as err:
                await status.is_active("agt_X")
            assert err.value.code == "DEPENDENCY_UNAVAILABLE"
            assert isinstance(err.value.__cause__, OperationalError)
        finally:
            await status.aclose()

    run(scenario())


def test_build_uses_database_url_from_the_environment(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(KeyError):  # no silent default database
        build_agent_status()
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://postgres@127.0.0.1:1/mandit_test")
    run(build_agent_status().aclose())  # creating it opens no connection


def test_aclose_without_a_pool_is_a_no_op(registry):
    run(_status(registry).aclose())


def test_read_only_sink_refuses_to_emit():
    with pytest.raises(RuntimeError):
        run(
            _ReadOnlySink(None).emit(  # type: ignore[arg-type]
                transaction_id=None,
                event_type="AGENT_REGISTERED",
                producer="identity",
                actor={"type": "SERVICE", "id": "svc"},
                refs={},
                payload={},
            )
        )
