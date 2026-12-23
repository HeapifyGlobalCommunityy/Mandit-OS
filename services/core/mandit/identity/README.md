# identity

The identity module implements the KYA design in `docs/modules/01-identity-and-mandate.md`.

## Crypto core

For mandate creation, `identity.interface.active_user_jwk` and `agent_key_active` perform transaction-bound shared-lock reads. Mandates never accesses Identity tables directly; the caller keeps the transaction open until the signed mandate and its outbox event commit.

User signing keys are separate from agent KYA keys: the R7 route accepts a public WebCrypto ES256 key for the authenticated console user, not an agent Ed25519 key. The application supplies the same session principal, registration service and transactional ledger sink used by the other registry routes. See module 01, section 6.7 for the wire format. Mandates and Confirmations can reference the returned `ukey_` ID; registration alone does not authorize either action.

- Registration validates the public JWK and stores its RFC 7638 thumbprint. PyNaCl validates the Ed25519 point, not just its byte length. The thumbprint ignores labels such as `kid`.
- `verify_challenge` verifies the signature against the **registered agent key**. The caller must look up the stored nonce, check its expiry, and atomically consume it before issuing a credential.
- `issue_kya_jwt` uses the **Mandit issuer key**. Pass granted scopes from trusted registry state. The signed `cnf.jkt` identifies the agent key, not the issuer key.
- `verify_kya_jwt` checks the credential using only a local issuer key map. Supply the expected thumbprint from the independently resolved agent request key, never from the token itself. A successful return is **not** an authenticated HTTP request: status, request signature, freshness, digest, replay and scope checks still belong to the gateway pipeline.

The compact JWT may contain at most 16,384 ASCII characters, including the signature and separators. Issuance rejects larger credentials with `VALIDATION_ERROR`; verification rejects oversized input with `KYA_TOKEN_INVALID` before decoding it.

## Gateway request authentication (R4)

The gateway verifies every REST and MCP POST with `RequestAuthenticator`. Configure `DATABASE_URL`,
`REDIS_URL`, `MANDIT_KYA_KEY_ID`, and `MANDIT_KYA_PUBLIC_KEY` (the issuer's raw 32-byte **public**
key in unpadded base64url). The gateway needs no issuer private key. Apply the registry and event
outbox migrations first. A missing dependency returns 503; there is no static-token fallback.

Sign the exact method, absolute target URI (including query), `authorization` and `content-digest`.
Cover `mandit-transaction-id` and `x-mandit-ablation` whenever present. Use a fresh 128-bit random
nonce encoded as hex or unpadded base64url, `created` in Unix seconds, `alg="ed25519"`, and the
registered agent `keyid`. The body digest covers the actual transmitted bytes. Configure proxies to
preserve the external scheme, authority and encoded target; do not trust arbitrary forwarded headers.

An active key and agent and a verified operator are read from PostgreSQL for every request. Effective
scopes are the intersection of current grants and token scopes. Redis claims each signed nonce
atomically for five minutes. Authentication denials write `AGENT_AUTH_FAILED` to the outbox without
storing credentials, signatures, body bytes or nonces.

With `TEST_DATABASE_URL` pointing to a disposable PostgreSQL database whose name contains `test`
and `TEST_REDIS_URL` to a disposable Redis instance, run `pytest services/core/tests/identity/test_gateway_auth_integration.py`.
The test runs migrations in a temporary schema, registers two agents, checks mandate ownership,
and verifies that independent gateway instances accept only one concurrent delivery. Redis keys
are scoped by unique registered key IDs and expire naturally.

## Registration (R1, R2)

| Layer | File | Role |
|---|---|---|
| HTTP | `api.py` | FastAPI `router`: body parsing, error envelope, status codes |
| Rules | `service.py` | `RegistrationService`: authorization, operator lifecycle, scope and key checks, events |
| Storage | `repository.py`, `models.py` | `UnitOfWork` protocol; PostgreSQL implementation mapped onto the migration 0001 tables |
| Events | `events.py` | `EventSink` protocol, same arguments as `common.events.emit()` |

Design decisions:

- **Fail closed by default.** `api.get_principal` returns no caller (401) and `api.get_registration_service` returns no service (503) until the application overrides them. Console authentication and `common.events` do not exist yet, so nothing is wired by default.
- **Event and write commit together.** The service writes and emits through one `UnitOfWork`, and commits only after both succeed (REFERENCE 7.7). If the event fails, the registration is rolled back.
- **Authorization before validation, validation before the database.** A caller that may not act for an operator gets `NOT_FOUND`, the same as for a missing one, so identifiers cannot be enumerated.
- **The database is the authority for key uniqueness.** `agent_keys.thumbprint` is `UNIQUE`; a duplicate maps to `CONFLICT` and cannot race. A key identifies exactly one agent (ATK-IMP-008).
- **Locks.** Verification takes `FOR UPDATE` on the operator row, so concurrent verifies emit one event. Agent registration takes `FOR SHARE`, so a concurrent status change waits until the registration commits.
- **Strict input.** Bodies are limited to 16 KiB, must be `application/json` (which an HTML form cannot send cross-site), and may not repeat a member or contain `NaN`. Unknown fields are rejected, so a caller cannot choose `status`, `agent_id` or `scopes`. Validation errors name the field but never echo the value.
- **Synthetic data only.** Operator domains and contact emails must use reserved names (RFC 2606/6761: `*.example`, `*.test`, `*.invalid`, `*.localhost`, `example.com/net/org`). The contact email is not written to the ledger.
- **Scopes are refused, not dropped.** A requested scope outside the Phase 1 tool scopes (REFERENCE §10, without `user:ask`) fails the whole registration with `SCOPE_DENIED`.
- **Only public key members are stored.** The stored JWK is `{kty, crv, x}`; client labels such as `kid` are dropped and a JWK carrying `d` is refused.

To mount the routes, the application provides both dependencies:

```python
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from mandit.identity import api
from mandit.identity.repository import SqlUnitOfWork
from mandit.identity.service import RegistrationService

sessions = async_sessionmaker(create_async_engine(DATABASE_URL), expire_on_commit=False)
service = RegistrationService(lambda: SqlUnitOfWork(sessions, event_sink_factory))
app.include_router(api.router)
app.dependency_overrides[api.get_registration_service] = lambda: service
app.dependency_overrides[api.get_principal] = console_or_service_principal
```

`event_sink_factory(session)` returns an `EventSink` that writes through that session; once Team 5 publishes `common.events.emit`, it is a thin adapter over it.

## Credential issuance (R3)

| Layer | File | Role |
|---|---|---|
| HTTP | `api.py` | PUBLIC `POST /v1/agents/{id}/challenge` and `/token`; `Cache-Control: no-store` |
| Rules | `credentials.py` | `CredentialService`; `KyaIssuer` (the Mandit signing key from configuration) |
| Storage | `repository.py`, `models.py` | `agent_challenges` and `agent_credentials` of migration 0001, in the same `UnitOfWork` |

Design decisions:

- **Consume first, then check.** `consume_challenge` is one conditional `UPDATE ... WHERE consumed_at IS NULL AND expires_at > now`, so of any number of concurrent requests exactly one gets the challenge. After that, every outcome commits the consumption, so a wrong signature uses up the challenge (one attempt each).
- **Not an oracle.** Every challenge failure is the same `CHALLENGE_INVALID` with the same message. The signature is checked before agent, operator and key status, so a caller without the key learns nothing about them.
- **Status is checked twice.** At challenge time (to avoid storing challenges for unusable keys) and again at token time under `FOR SHARE`, because a revocation can land in between (ATK-IMP-011).
- **Bounded public endpoint.** At most 5 open challenges per key; the key row is locked `FOR UPDATE` while counting, so a burst cannot exceed it. Per-client rate limiting remains the gateway's job.
- **Known limitation of the cap.** Agent and key IDs are not secret (the agent ID is the JWT `sub`), so anyone can hold a key's 5 slots and keep its runtime from getting a challenge, for 60 seconds at a time. The cap trades that availability risk for a bounded table; per-client limiting at the gateway is what closes it.
- **Registry-derived claims.** `sub`, `op`, `scope` and `cnf.jkt` come from the stored rows. The stored credential's `jti`, `issued_at` and `expires_at` equal the signed claims.
- **No generated issuer key.** `KyaIssuer.from_env()` reads `MANDIT_KYA_SIGNING_KEY` (base64url 32-byte seed) and `MANDIT_KYA_KEY_ID`, and raises if the key is missing or malformed. A key that changed on every start would invalidate earlier credentials. The token never appears in events, logs or `repr`.

Generate a local key with:

```bash
python -c "import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b'=').decode())"
```

Expired challenges are not deleted yet; a cleanup job belongs with the worker (REFERENCE 3.3).

## Agent status lookups (`get_agent`, `is_active`)

`AgentStatusService` (`status.py`) implements the two lookup methods of the `IdentityService`
contract for in-process callers such as Team 4's policy engine and token service. Build it with
`build_agent_status()` (reads `DATABASE_URL`; no connection is opened until the first call) and
call `aclose()` on shutdown.

| Method | Returns | Failure |
|---|---|---|
| `get_agent(agent_id)` | `AgentView`: the agent record and all its keys (public JWK members only), in any status | `NOT_FOUND` for an unknown or malformed ID |
| `is_active(agent_id, key_id=None)` | `True` only if the agent is `ACTIVE`, its operator is `VERIFIED` and, when `key_id` is given, the key belongs to that agent and is `ACTIVE`; otherwise `False`, including for unknown or malformed IDs | — |

Both raise `DEPENDENCY_UNAVAILABLE` when the registry cannot be read.

- **Same rules as the gateway.** The status checks are those of `verify_request` (modules/01
  section 5.3 step 5), so a request accepted at the gateway and a later re-check agree.
- **No cache.** Every call reads PostgreSQL, so a revocation is visible to the next check. The
  read uses its own transaction; it is not part of the caller's transaction.
- **Fail closed, not silent.** An unreachable registry raises instead of returning `True` or
  `False`, so a caller can tell an outage (503) from a revoked agent (403).
- **No caller principal.** These are service-to-service calls inside the core process. The HTTP
  `GET /v1/agents/{id}` keeps its own authorization.
- **Read-only.** Lookups commit nothing, and their event sink raises if anything tries to emit.

## Status

| Piece | Status |
|---|---|
| Ed25519 JWK validation and RFC 7638 thumbprint (`keys.py`) | Implemented |
| Challenge message and signature check (`challenge.py`) | Implemented |
| KYA JWT issue and verify (`kya_jwt.py`) | Implemented |
| `AgentContext`, `IdentityError`, `IdentityService` (`schemas.py`, `interface.py`) | Published |
| `get_agent`, `is_active` (`status.py`, `AgentStatusService`) | Implemented; Team 4 wires it in place of its stubs |
| Operator registration, manual verification and read (`POST /v1/operators`, `GET /v1/operators/{id}`, `POST /v1/operators/{id}/verify`) | Implemented; needs console auth and `common.events` to be wired |
| Agent registration and read (`POST /v1/agents/register`, `GET /v1/agents/{id}`) | Implemented; same wiring dependency |
| Challenge and token endpoints (`POST /v1/agents/{id}/challenge`, `POST /v1/agents/{id}/token`), challenge storage, expiry and single use | Implemented; needs `common.events` and the issuer key to be wired |
| RFC 9421 `verify_request`; Redis nonce store | Implemented for the gateway (R4) |
| User signing-key registration (`POST /v1/users/me/keys`, R7) | Implemented (PR #13) |
| Key rotation; revocation; directory (R5) | Implemented (`POST /v1/agents/{id}/keys`, `/retire`, `/revoke`, `/.well-known/mandit/agents/{id}.jwks`, `/v1/revocations`) |
| Agent SDK that signs requests (R6) | **Not started** (`sdk/python/mandit_sdk/` is empty) |

Mandates (R8 to R12) are in [`mandates/`](../mandates/README.md). Full status: [module 01 §2.1](../../../../docs/modules/01-identity-and-mandate.md#21-implementation-status-as-of-2026-12-04-main-after-pr-17).

## Tests

From the repository root, in a Python 3.12 environment with `requirements-dev.txt` installed:

```bash
python -m pytest services/core/tests/identity
```

`test_registration_postgres.py` runs only when `TEST_DATABASE_URL` is set in the environment and names a database containing `test` (for example `mandit_test` from `.env.example`). Each test builds the migration 0001 tables in its own randomly named schema and drops that schema afterwards, so the shared tables of that database are never touched. The tests check that the models match the migration, the round trip through PostgreSQL, the `UNIQUE` thumbprint under concurrent registrations, the verification lock, and that `is_active` follows status changes made in the database. Without the variable these tests are skipped.

```bash
TEST_DATABASE_URL=postgresql+psycopg://postgres:mandit@localhost:5432/mandit_test \
  python -m pytest services/core/tests/identity
```

`test_redteam_impersonation.py` replays the T2 corpus cases in `redteam/corpus/impersonation/`
(`ATK-IMP-001` to `ATK-IMP-011`) against this code. Their gateway-level steps run once the
gateway and the red-team harness exist.
