"""Runtime dependency wiring and OutboxDrainer lifecycle for the Evidence API.

Connects verified caller authentication (`SERVICE` JWT via `ServiceAuthVerifier`,
`AGENT` HTTP-signature/KYA via `RequestAuthenticator`, and optional pluggable verified
`USER` session resolver), async SQLAlchemy sessions (`DATABASE_URL`), persistent
`LedgerService`, and a single guarded `OutboxDrainer` background worker.

Always fails closed: missing authentication or untrusted headers return `None` (`401`),
and missing database or ledger key configuration yields `None` (`503`).
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import FastAPI, Request
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from mandit.common.crypto import Ed25519Signer, b64url_decode, decode_fixed_base64url
from mandit.evidence import api as evidence_api
from mandit.evidence.api import EvidenceCaller
from mandit.evidence.outbox import OutboxDrainer
from mandit.evidence.service import (
    LEDGER_KEY_ID_ENV,
    LEDGER_PUBLIC_KEY_ENV,
    LEDGER_PUBLIC_KEYS_ENV,
    LEDGER_SIGNING_KEY_ENV,
    LedgerConfigurationError,
    LedgerService,
    load_ledger_signer_from_env,
)
from mandit.identity.schemas import AgentContext
from mandit.tokens.service_auth import ServiceAuthError, ServiceAuthVerifier

logger = logging.getLogger(__name__)

SERVICE_PUBLIC_KEYS_ENV = "MANDIT_EVIDENCE_SERVICE_PUBLIC_KEYS"
LEGACY_SERVICE_PUBLIC_KEYS_ENV = "MANDIT_SERVICE_PUBLIC_KEYS"
SERVICE_PUBLIC_KEY_ENV = "MANDIT_SERVICE_PUBLIC_KEY"
SERVICE_KEY_ID_ENV = "MANDIT_SERVICE_KEY_ID"
SERVICE_AUDIENCE_ENV = "MANDIT_SERVICE_AUDIENCE"
SERVICE_TRUSTED_ISSUERS_ENV = "MANDIT_SERVICE_TRUSTED_ISSUERS"

DEFAULT_SERVICE_KEY_ID = "mandit-service-2026-11"
DEFAULT_SERVICE_AUDIENCE = "mandit-core"
DEFAULT_TRUSTED_SERVICE_ISSUERS: frozenset[str] = frozenset(
    {
        "mandit-core",
        "evidence",
        "gateway",
        "identity",
        "mandates",
        "safety",
        "grounding",
        "policy",
        "payments",
    }
)

UserVerifier = Callable[[str], EvidenceCaller | None | Awaitable[EvidenceCaller | None]]
AgentVerifier = Callable[[Request], Awaitable[AgentContext | None]]


@dataclass(frozen=True)
class _FastApiRawRequest:
    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes
    source_ip_hash: str | None


def normalize_async_db_url(url: str) -> str:
    """Ensure a PostgreSQL connection URL uses psycopg async driver notation if plain."""
    stripped = url.strip()
    if stripped.startswith("postgresql://"):
        return "postgresql+psycopg://" + stripped.removeprefix("postgresql://")
    if stripped.startswith("postgres://"):
        return "postgresql+psycopg://" + stripped.removeprefix("postgres://")
    return stripped


def _decode_ed25519_public_key(encoded: str, label: str) -> ed25519.Ed25519PublicKey:
    try:
        raw = decode_fixed_base64url(encoded.strip(), 32)
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise LedgerConfigurationError(
            f"{label} must be canonical base64url of a 32-byte Ed25519 public key"
        ) from exc


def parse_public_key_map_from_env(
    environ: Mapping[str, str],
    *,
    json_env: str,
    single_pub_env: str,
    key_id_env: str,
    default_key_id: str,
    fallback_json_env: str | None = None,
) -> dict[str, ed25519.Ed25519PublicKey]:
    """Load public Ed25519 verification keys indexed by key_id from environment variables."""
    keys: dict[str, ed25519.Ed25519PublicKey] = {}

    raw_map = environ.get(json_env, "").strip()
    active_env = json_env
    if not raw_map and fallback_json_env:
        raw_map = environ.get(fallback_json_env, "").strip()
        active_env = fallback_json_env

    if raw_map:
        try:
            parsed = json.loads(raw_map)
        except json.JSONDecodeError as exc:
            raise LedgerConfigurationError(f"{active_env} must be a valid JSON object") from exc
        if not isinstance(parsed, dict):
            raise LedgerConfigurationError(
                f"{active_env} must be a JSON object mapping key_id to public key"
            )
        for kid, pub_b64 in parsed.items():
            if not isinstance(kid, str) or not kid.strip() or not isinstance(pub_b64, str):
                raise LedgerConfigurationError(
                    f"{active_env} entries must map non-empty string key_id to string public key"
                )
            keys[kid.strip()] = _decode_ed25519_public_key(pub_b64, f"{active_env}[{kid}]")

    single_pub = environ.get(single_pub_env, "").strip()
    if single_pub:
        kid = (environ.get(key_id_env) or default_key_id).strip()
        keys[kid] = _decode_ed25519_public_key(single_pub, single_pub_env)

    return keys


def load_component_public_keys_from_env(
    environ: Mapping[str, str] = os.environ,
) -> dict[str, dict[str, ed25519.Ed25519PublicKey]]:
    """Load non-ledger component verification public keys (policy, token, kya) when configured.

    Reads only public key env variables; never loads private signing seeds.
    """
    specs: tuple[tuple[str, str, str, str, str], ...] = (
        (
            "policy",
            "MANDIT_POLICY_PUBLIC_KEYS",
            "MANDIT_POLICY_PUBLIC_KEY",
            "MANDIT_POLICY_KEY_ID",
            "mandit-policy-2026-11",
        ),
        (
            "token",
            "MANDIT_TOKEN_PUBLIC_KEYS",
            "MANDIT_TOKEN_PUBLIC_KEY",
            "MANDIT_TOKEN_KEY_ID",
            "mandit-token-2026-11",
        ),
        (
            "kya",
            "MANDIT_KYA_PUBLIC_KEYS",
            "MANDIT_KYA_PUBLIC_KEY",
            "MANDIT_KYA_KEY_ID",
            "mandit-kya-2026-11",
        ),
    )
    out: dict[str, dict[str, ed25519.Ed25519PublicKey]] = {}
    for component, json_env, single_env, kid_env, default_kid in specs:
        loaded = parse_public_key_map_from_env(
            environ,
            json_env=json_env,
            single_pub_env=single_env,
            key_id_env=kid_env,
            default_key_id=default_kid,
        )
        if loaded:
            out[component] = loaded
    return out


def load_service_auth_verifier_from_env(
    environ: Mapping[str, str] = os.environ,
) -> tuple[ServiceAuthVerifier, frozenset[str]]:
    """Build a fail-closed `ServiceAuthVerifier` and trusted issuer allowlist from env."""
    trusted_keys = parse_public_key_map_from_env(
        environ,
        json_env=SERVICE_PUBLIC_KEYS_ENV,
        single_pub_env=SERVICE_PUBLIC_KEY_ENV,
        key_id_env=SERVICE_KEY_ID_ENV,
        default_key_id=DEFAULT_SERVICE_KEY_ID,
        fallback_json_env=LEGACY_SERVICE_PUBLIC_KEYS_ENV,
    )
    audience = (environ.get(SERVICE_AUDIENCE_ENV) or DEFAULT_SERVICE_AUDIENCE).strip()
    raw_issuers = environ.get(SERVICE_TRUSTED_ISSUERS_ENV, "").strip()
    if raw_issuers:
        issuers = frozenset(part.strip() for part in raw_issuers.split(",") if part.strip())
    else:
        issuers = DEFAULT_TRUSTED_SERVICE_ISSUERS

    verifier = ServiceAuthVerifier(
        trusted_keys=trusted_keys,
        default_issuer="mandit-core",
        default_audience=audience,
    )
    return verifier, issuers


def _peek_service_issuer(auth_header: str) -> str | None:
    """Extract `iss` from compact Service JWT payload before cryptographic check."""
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0] != "Service":
        return None
    jws_parts = parts[1].split(".")
    if len(jws_parts) != 3:
        return None
    try:
        payload = json.loads(b64url_decode(jws_parts[1]).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    iss = payload.get("iss")
    return iss if isinstance(iss, str) and iss else None


def _build_env_agent_verifier(environ: Mapping[str, str]) -> AgentVerifier | None:
    """Build Team 1 RequestAuthenticator wrapper only when all required env vars are set."""
    required = ("DATABASE_URL", "REDIS_URL", "MANDIT_KYA_PUBLIC_KEY", "MANDIT_KYA_KEY_ID")
    if not all(environ.get(name, "").strip() for name in required):
        return None

    from mandit.identity.request_store import build_authenticator

    authenticator = build_authenticator()

    async def _verify_agent(request: Request) -> AgentContext | None:
        raw_body = await request.body()
        url = request.url
        if (raw_path := request.scope.get("raw_path")) is not None:
            url = url.replace(
                path=raw_path.decode("ascii"),
                query=request.scope.get("query_string", b"").decode("ascii"),
                fragment="",
            )
        peer_hash = (
            hashlib.sha256(request.client.host.encode()).hexdigest() if request.client else None
        )
        raw_req = _FastApiRawRequest(
            method=request.method,
            url=str(url),
            headers=request.headers,
            body=raw_body,
            source_ip_hash=peer_hash,
        )
        try:
            return await authenticator.verify_request(raw_req)
        except Exception:
            return None

    return _verify_agent


class EvidenceRuntime:
    """Holds Evidence API runtime dependencies and manages OutboxDrainer lifecycle."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        engine: AsyncEngine | None = None,
        ledger_service: LedgerService | None = None,
        ledger_signer: Ed25519Signer | None = None,
        service_verifier: ServiceAuthVerifier | None = None,
        service_trusted_issuers: frozenset[str] = DEFAULT_TRUSTED_SERVICE_ISSUERS,
        agent_verifier: AgentVerifier | None = None,
        user_verifier: UserVerifier | None = None,
        outbox_poll_interval: float = 0.25,
    ) -> None:
        self.session_factory = session_factory
        self._engine = engine
        self.ledger_service = ledger_service
        self.ledger_signer = ledger_signer
        self.service_verifier = service_verifier or ServiceAuthVerifier()
        self.service_trusted_issuers = service_trusted_issuers
        self.agent_verifier = agent_verifier
        self.user_verifier = user_verifier
        self.outbox_poll_interval = outbox_poll_interval

        self._lock = asyncio.Lock()
        self._drainer: OutboxDrainer | None = None
        self._drainer_task: asyncio.Task[Any] | None = None

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] = os.environ,
        *,
        user_verifier: UserVerifier | None = None,
        agent_verifier: AgentVerifier | None = None,
        outbox_poll_interval: float = 0.25,
    ) -> EvidenceRuntime:
        """Construct runtime wiring from environment; missing resources remain fail-closed."""
        engine: AsyncEngine | None = None
        session_factory: async_sessionmaker[AsyncSession] | None = None
        raw_db_url = environ.get("DATABASE_URL", "").strip()
        if raw_db_url:
            engine = create_async_engine(normalize_async_db_url(raw_db_url), pool_pre_ping=True)
            session_factory = async_sessionmaker(engine, expire_on_commit=False)

        ledger_service: LedgerService | None = None
        ledger_signer: Ed25519Signer | None = None
        has_ledger_env = any(
            environ.get(name, "").strip()
            for name in (
                LEDGER_SIGNING_KEY_ENV,
                LEDGER_PUBLIC_KEY_ENV,
                LEDGER_PUBLIC_KEYS_ENV,
            )
        )
        if has_ledger_env:
            # Validate key configuration strictly when provided; never silently fall back.
            if environ.get(LEDGER_SIGNING_KEY_ENV, "").strip():
                ledger_signer = load_ledger_signer_from_env(environ)
            else:
                # Validate ledger key_id format if present without a signer
                environ.get(LEDGER_KEY_ID_ENV)
            if ledger_signer is not None:
                ledger_service = LedgerService.from_env(environ)

        service_verifier, trusted_issuers = load_service_auth_verifier_from_env(environ)
        resolved_agent_verifier = agent_verifier or _build_env_agent_verifier(environ)

        return cls(
            session_factory=session_factory,
            engine=engine,
            ledger_service=ledger_service,
            ledger_signer=ledger_signer,
            service_verifier=service_verifier,
            service_trusted_issuers=trusted_issuers,
            agent_verifier=resolved_agent_verifier,
            user_verifier=user_verifier,
            outbox_poll_interval=outbox_poll_interval,
        )

    @property
    def is_drainer_running(self) -> bool:
        """Return True when the background OutboxDrainer worker task is active."""
        return self._drainer_task is not None and not self._drainer_task.done()

    async def start(self) -> bool:
        """Start a single background OutboxDrainer if DB and signer are configured."""
        async with self._lock:
            if self._drainer_task is not None and not self._drainer_task.done():
                return False
            if self.session_factory is None or self.ledger_signer is None:
                logger.info(
                    "OutboxDrainer not started: DATABASE_URL or MANDIT_LEDGER_SIGNING_KEY unset"
                )
                return False

            drainer = OutboxDrainer(
                session_factory=self.session_factory,
                signer=self.ledger_signer,
                poll_interval_seconds=self.outbox_poll_interval,
            )
            self._drainer = drainer
            self._drainer_task = asyncio.create_task(
                drainer.run(),
                name="mandit-evidence-outbox-drainer",
            )
            return True

    async def stop(self, *, timeout: float = 5.0) -> None:
        """Stop the background OutboxDrainer cleanly and dispose the database engine."""
        async with self._lock:
            task = self._drainer_task
            drainer = self._drainer
            self._drainer_task = None
            self._drainer = None

            if drainer is not None:
                drainer.request_stop()

            if task is not None:
                try:
                    await asyncio.wait_for(task, timeout=timeout)
                except TimeoutError:
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                except asyncio.CancelledError:
                    pass

            if self._engine is not None:
                await self._engine.dispose()

    async def resolve_caller(self, request: Request) -> EvidenceCaller | None:
        """Authenticate an incoming request exclusively from verified credentials.

        Never inspects untrusted headers such as `X-User-ID`, `X-Auditor`, or `X-Service-ID`.
        """
        auth_header = request.headers.get("authorization")
        if not auth_header:
            return None

        stripped = auth_header.strip()
        scheme, _, token = stripped.partition(" ")
        if not token.strip():
            return None

        if scheme == "Service":
            iss = _peek_service_issuer(stripped)
            if iss is None or iss not in self.service_trusted_issuers:
                return None
            try:
                claims = self.service_verifier.verify_service_jwt(
                    stripped,
                    expected_iss=iss,
                    expected_aud=self.service_verifier.default_audience,
                )
            except ServiceAuthError:
                return None
            return EvidenceCaller(kind="SERVICE", id=claims.iss)

        if scheme == "Bearer":
            has_http_sig = bool(
                request.headers.get("signature-input") and request.headers.get("signature")
            )
            if has_http_sig and self.agent_verifier is not None:
                agent_ctx = await self.agent_verifier(request)
                if agent_ctx is None:
                    return None
                return EvidenceCaller(
                    kind="AGENT",
                    id=agent_ctx.agent_id,
                    scopes=agent_ctx.scopes,
                    operator_id=agent_ctx.operator_id,
                    key_id=agent_ctx.key_id,
                    key_thumbprint=agent_ctx.key_thumbprint,
                    credential_id=agent_ctx.credential_id,
                )

            if self.user_verifier is not None:
                resolved = self.user_verifier(token.strip())
                if inspect.isawaitable(resolved):
                    resolved = await resolved
                if isinstance(resolved, EvidenceCaller) and resolved.kind == "USER":
                    return resolved
            return None

        return None

    async def session_dep(self) -> AsyncIterator[AsyncSession | None]:
        """Yield a scoped AsyncSession with rollback-on-error cleanup, or None if unconfigured."""
        if self.session_factory is None:
            yield None
            return
        async with self.session_factory() as session:
            try:
                yield session
            except Exception:
                await session.rollback()
                raise

    def get_ledger_service(self) -> LedgerService | None:
        """Return configured LedgerService or None (503 fail-closed)."""
        return self.ledger_service


def configure_evidence_runtime(app: FastAPI, runtime: EvidenceRuntime) -> EvidenceRuntime:
    """Attach `EvidenceRuntime` dependencies onto a FastAPI app."""
    app.state.evidence_runtime = runtime
    app.dependency_overrides[evidence_api.get_caller] = runtime.resolve_caller
    app.dependency_overrides[evidence_api.get_db_session] = runtime.session_dep
    app.dependency_overrides[evidence_api.get_ledger_service] = runtime.get_ledger_service
    return runtime
