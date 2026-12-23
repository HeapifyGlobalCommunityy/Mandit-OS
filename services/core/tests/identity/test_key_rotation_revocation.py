"""R5 tests: key rotation, key retirement, agent revocation, JWKS directory, revocations."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from identity_support import ADMIN, SERVICE, STRANGER, Registry, operator_admin, public_jwk

from mandit.identity import api
from mandit.identity.keys import jwk_thumbprint
from mandit.identity.schemas import Principal


class _Caller:
    principal: Principal | None = ADMIN


def _client(registry: Registry, caller: _Caller) -> TestClient:
    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[api.get_principal] = lambda: caller.principal
    app.dependency_overrides[api.get_registration_service] = lambda: registry.service
    return TestClient(app, raise_server_exceptions=False)


def test_key_rotation_retirement_and_directory(registry: Registry) -> None:
    caller = _Caller()
    client = _client(registry, caller)
    agent, first_key, _ = registry.agent()
    caller.principal = operator_admin(agent.operator_id)

    second_jwk = public_jwk(Ed25519PrivateKey.generate())
    added = client.post(f"/v1/agents/{agent.agent_id}/keys", json={"public_key": second_jwk})
    assert added.status_code == 201, added.text
    added_body = added.json()
    assert added_body["status"] == "ACTIVE"
    assert added_body["key_thumbprint"] == jwk_thumbprint(second_jwk)
    second_key_id = added_body["key_id"]

    # Duplicate public key anywhere in the registry returns 409 CONFLICT.
    dup = client.post(f"/v1/agents/{agent.agent_id}/keys", json={"public_key": second_jwk})
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "CONFLICT"

    # Retire the first key (idempotent on repeat).
    retired = client.post(f"/v1/agents/{agent.agent_id}/keys/{first_key.key_id}/retire", json={})
    assert retired.status_code == 200
    assert retired.json() == {"key_id": first_key.key_id, "status": "RETIRED"}
    assert (
        client.post(f"/v1/agents/{agent.agent_id}/keys/{first_key.key_id}/retire", json={}).json()
        == retired.json()
    )

    # Public JWKS directory works with no principal.
    caller.principal = None
    directory = client.get(f"/.well-known/mandit/agents/{agent.agent_id}.jwks")
    assert directory.status_code == 200
    dir_body = directory.json()
    assert dir_body["agent_id"] == agent.agent_id
    assert dir_body["operator_id"] == agent.operator_id
    assert dir_body["status"] == "ACTIVE"
    assert dir_body["keys"] == [
        {"kid": first_key.key_id, **first_key.jwk, "status": "RETIRED"},
        {"kid": second_key_id, **second_jwk, "status": "ACTIVE"},
    ]

    assert registry.event_types() == [
        "AGENT_REGISTERED",
        "AGENT_KEY_ADDED",
        "AGENT_KEY_RETIRED",
    ]


def test_agent_revocation_cascades_keys_and_populates_revocations(registry: Registry) -> None:
    caller = _Caller()
    client = _client(registry, caller)
    agent, first_key, _ = registry.agent()
    caller.principal = operator_admin(agent.operator_id)

    second = client.post(
        f"/v1/agents/{agent.agent_id}/keys", json={"public_key": public_jwk()}
    ).json()
    registry.clock.advance(30)

    revoked = client.post(
        f"/v1/agents/{agent.agent_id}/revoke", json={"reason": "compromised"}
    )
    assert revoked.status_code == 200
    assert revoked.json() == {
        "agent_id": agent.agent_id,
        "status": "REVOKED",
        "revoked_at": "2026-11-23T10:00:30.123Z",
    }
    # Idempotent repeat emits no second event.
    assert (
        client.post(f"/v1/agents/{agent.agent_id}/revoke", json={"reason": "compromised"}).json()
        == revoked.json()
    )

    # Adding or retiring keys on a revoked agent fails with 403 AGENT_REVOKED.
    add_after = client.post(f"/v1/agents/{agent.agent_id}/keys", json={"public_key": public_jwk()})
    assert add_after.status_code == 403 and add_after.json()["error"]["code"] == "AGENT_REVOKED"
    retire_after = client.post(
        f"/v1/agents/{agent.agent_id}/keys/{first_key.key_id}/retire", json={}
    )
    assert retire_after.status_code == 403 and retire_after.json()["error"]["code"] == "AGENT_REVOKED"

    # Public revocations feed supports optional `since` filtering.
    caller.principal = None
    all_rev = client.get("/v1/revocations")
    assert all_rev.status_code == 200
    body = all_rev.json()
    assert len(body["agents"]) == 1
    assert body["agents"][0]["agent_id"] == agent.agent_id
    assert body["agents"][0]["reason"] == "compromised"
    assert {k["key_id"] for k in body["keys"]} == {first_key.key_id, second["key_id"]}

    future = client.get("/v1/revocations", params={"since": "2026-11-24T00:00:00Z"})
    assert future.status_code == 200
    assert future.json()["agents"] == [] and future.json()["keys"] == []

    bad_since = client.get("/v1/revocations", params={"since": "not-a-timestamp"})
    assert bad_since.status_code == 400 and bad_since.json()["error"]["code"] == "VALIDATION_ERROR"

    assert registry.event_types() == [
        "AGENT_REGISTERED",
        "AGENT_KEY_ADDED",
        "AGENT_REVOKED",
    ]
    rev_event = registry.db.events[-1]
    assert rev_event.payload == {
        "reason": "compromised",
        "revoked_by": "usr_operator_admin",
        "keys_revoked": sorted([first_key.key_id, second["key_id"]]),
    }


def test_r5_authorization_and_fail_closed_checks(registry: Registry) -> None:
    caller = _Caller()
    client = _client(registry, caller)
    agent, key, _ = registry.agent()

    for principal in (STRANGER, SERVICE):
        caller.principal = principal
        assert (
            client.post(
                f"/v1/agents/{agent.agent_id}/keys", json={"public_key": public_jwk()}
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/v1/agents/{agent.agent_id}/keys/{key.key_id}/retire", json={}
            ).status_code
            == 404
        )
        assert (
            client.post(f"/v1/agents/{agent.agent_id}/revoke", json={"reason": "test"}).status_code
            == 404
        )

    caller.principal = None
    unauth = client.post(f"/v1/agents/{agent.agent_id}/revoke", json={"reason": "test"})
    assert unauth.status_code == 401
    assert client.get("/.well-known/mandit/agents/agt_MISSING.jwks").status_code == 404
    assert client.get("/.well-known/mandit/agents/not-an-id.jwks").status_code == 404
