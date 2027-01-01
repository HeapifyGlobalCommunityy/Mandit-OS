"""The API application for the local, test and demo profiles: every router, with console
sessions and PostgreSQL-backed registries wired in.

    cd services/core && python -m mandit.devserver        # http://127.0.0.1:8000/docs

Without ``DATABASE_URL`` the database-backed routes answer 503; without a users file (written by
``scripts/seed.py``) every USER route answers 401. Both fail closed.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from mandit.common import events
from mandit.confirmation import api as confirmation_api
from mandit.confirmation.schemas import AuthenticationError
from mandit.evidence import api as evidence_api
from mandit.evidence.api import EvidenceCaller
from mandit.evidence.runtime import EvidenceRuntime, configure_evidence_runtime
from mandit.gateway import api as gateway_api
from mandit.gateway.wiring import current_profile
from mandit.grounding import api as grounding_api
from mandit.grounding.service import build_merchant_directory
from mandit.identity import api as identity_api
from mandit.identity import session_api
from mandit.identity.repository import SqlUnitOfWork
from mandit.identity.schemas import Principal
from mandit.identity.service import RegistrationService
from mandit.identity.sessions import SessionError, SessionService, build_session_service
from mandit.mandates import api as mandates_api
from mandit.mandates.interface import Caller, MandateRegistry
from mandit.safety import api as safety_api


class _OutboxSink:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def emit(self, **kwargs: Any) -> Any:
        return await events.emit(self.session, **kwargs)


class _SessionAuth:
    """Confirmation UserAuthService over console sessions."""

    def __init__(self, sessions: SessionService | None) -> None:
        self._sessions = sessions

    async def authenticate_user(self, authorization: str | None) -> str:
        if self._sessions is None:
            raise AuthenticationError("Console session required", code="UNAUTHENTICATED")
        try:
            return self._sessions.verify(authorization).user_id
        except SessionError as exc:
            raise AuthenticationError(exc.message, code=exc.code) from None


def _confirmations_unavailable() -> Any:
    # ConfirmationServiceImpl needs the decision service, which the API does not wire yet.
    raise HTTPException(
        503,
        detail={
            "code": "DEPENDENCY_UNAVAILABLE",
            "message": "Confirmations are not wired to the decision service yet",
        },
    )


def create_app(profile: str | None = None, *, runtime: EvidenceRuntime | None = None) -> FastAPI:
    profile = profile or current_profile()
    if profile == "cloud":
        raise RuntimeError("mandit.app wires fixture adapters; it is not for the cloud profile")
    sessions = build_session_service(profile)

    def evidence_user(token: str) -> EvidenceCaller | None:
        # Console users are never auditors: the users file has no such claim.
        if sessions is None:
            return None
        try:
            return EvidenceCaller("USER", sessions.verify(f"Bearer {token}").user_id)
        except SessionError:
            return None

    evidence = runtime or EvidenceRuntime.from_env(user_verifier=evidence_user)
    engine: AsyncEngine | None = None

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await evidence.start()
        try:
            yield
        finally:
            await evidence.stop()
            if engine is not None:
                await engine.dispose()

    app = FastAPI(title=f"Mandit OS API ({profile})", lifespan=lifespan)
    for router in (
        gateway_api.router,
        safety_api.router,
        safety_api.content_router,
        grounding_api.router,
        grounding_api.checkouts_router,
        mandates_api.router,
        identity_api.router,
        session_api.router,
        confirmation_api.router,
        evidence_api.router,
    ):
        app.include_router(router)
    configure_evidence_runtime(app, evidence)

    def caller(request: Request) -> Caller | None:
        if sessions is None:
            return None
        try:
            return Caller("USER", sessions.verify(request.headers.get("authorization")).user_id)
        except SessionError:
            return None

    def principal(request: Request) -> Principal | None:
        return sessions.principal(request.headers.get("authorization")) if sessions else None

    app.dependency_overrides[session_api.get_session_service] = lambda: sessions
    app.dependency_overrides[mandates_api.get_caller] = caller
    app.dependency_overrides[identity_api.get_principal] = principal
    app.dependency_overrides[confirmation_api.get_user_auth_service] = lambda: _SessionAuth(
        sessions
    )
    app.dependency_overrides[confirmation_api.get_confirmation_service] = _confirmations_unavailable

    url = os.environ.get("DATABASE_URL")
    if url:
        engine = create_async_engine(url, pool_pre_ping=True)
        db = async_sessionmaker(engine, expire_on_commit=False)
        registry = MandateRegistry(db, build_merchant_directory())
        registration = RegistrationService(lambda: SqlUnitOfWork(db, _OutboxSink))
        app.dependency_overrides[mandates_api.get_registry] = lambda: registry
        app.dependency_overrides[identity_api.get_registration_service] = lambda: registration
    return app
