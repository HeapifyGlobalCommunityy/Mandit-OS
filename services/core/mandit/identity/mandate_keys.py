"""Session-bound Identity reads for mandate creation. Locks last until the caller commits."""

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import AgentKeyRow, AgentRow, OperatorRow, UserKeyRow


async def active_user_jwk(
    session: AsyncSession, user_id: str, key_id: str
) -> dict[str, Any] | None:
    jwk = await session.scalar(
        select(UserKeyRow.jwk)
        .where(
            UserKeyRow.key_id == key_id,
            UserKeyRow.user_id == user_id,
            UserKeyRow.status == "ACTIVE",
            UserKeyRow.alg == "ES256",
        )
        .with_for_update(read=True)
    )
    return jwk if isinstance(jwk, dict) else None


async def agent_key_active(session: AsyncSession, agent_id: str, thumbprint: str) -> bool:
    query = (
        select(AgentKeyRow.key_id)
        .join(AgentRow)
        .join(OperatorRow)
        .where(
            AgentRow.agent_id == agent_id,
            AgentRow.status == "ACTIVE",
            OperatorRow.status == "VERIFIED",
            AgentKeyRow.thumbprint == thumbprint,
            AgentKeyRow.status == "ACTIVE",
        )
        .with_for_update(read=True)
    )
    return await session.scalar(query) is not None
