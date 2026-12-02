"""Identity-owned registry, replay store and durable authentication audit."""

import os
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from mandit.common import events
from mandit.identity.keys import decode_fixed
from mandit.identity.models import AgentKeyRow, AgentRow, OperatorRow
from mandit.identity.request_auth import RawRequest, RegisteredKey, RequestAuthenticator


def build_authenticator() -> RequestAuthenticator:
    kid = os.environ["MANDIT_KYA_KEY_ID"]
    public_key = Ed25519PublicKey.from_public_bytes(
        decode_fixed(os.environ["MANDIT_KYA_PUBLIC_KEY"], 32)
    )
    engine = create_async_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
    sessions = async_sessionmaker(engine)
    redis = Redis.from_url(os.environ["REDIS_URL"], socket_connect_timeout=3, socket_timeout=3)
    audit_sink = events.EventEmitter(durable_only=True)

    async def lookup(thumbprint: str) -> RegisteredKey | None:
        stmt = (
            select(AgentKeyRow, AgentRow, OperatorRow)
            .select_from(AgentKeyRow)
            .join(AgentRow, AgentRow.agent_id == AgentKeyRow.agent_id)
            .join(OperatorRow, OperatorRow.operator_id == AgentRow.operator_id)
            .where(AgentKeyRow.thumbprint == thumbprint)
        )
        async with sessions() as session:
            row = (await session.execute(stmt)).one_or_none()
            if row is None:
                return None
            key, agent, operator = row
            return RegisteredKey(
                key.key_id,
                key.jwk,
                key.status,
                agent.agent_id,
                agent.status,
                operator.operator_id,
                operator.status,
                frozenset(agent.scopes),
            )

    async def claim(key_id: str, nonce: str) -> bool:
        return bool(await redis.set(f"mandit:nonce:{key_id}:{nonce}", "1", nx=True, ex=300))

    async def audit(
        code: str, agent_id: str | None, key_id: str | None, request: RawRequest
    ) -> None:
        async with sessions.begin() as session:
            await audit_sink.emit(
                session,
                transaction_id=None,
                event_type="AGENT_AUTH_FAILED",
                producer="identity",
                actor={"type": "SERVICE", "id": "mandit-gateway"},
                refs={"agent_id": agent_id} if agent_id else {},
                payload={
                    "code": code,
                    "key_id": key_id,
                    "route": urlsplit(request.url).path,
                    "source_ip_hash": request.source_ip_hash,
                },
            )

    async def close() -> None:
        try:
            await redis.aclose()
        finally:
            await engine.dispose()

    return RequestAuthenticator({kid: public_key}, lookup, claim, audit, close)
