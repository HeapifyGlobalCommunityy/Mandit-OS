"""Console login routes (Phase 1, seeded synthetic users; see sessions.py).

POST /v1/auth/login   {"username", "password"} -> {"session_token", "expires_at", "user"}
GET  /v1/auth/me      Bearer session -> {"user"}
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .sessions import ConsoleUser, SessionError, SessionService

router = APIRouter(prefix="/v1/auth", tags=["sessions"])
NO_STORE = {"Cache-Control": "no-store"}


def get_session_service() -> SessionService | None:
    """Overridden by the application (mandit.app) when a users file exists."""
    return None


Sessions = Annotated[SessionService | None, Depends(get_session_service)]


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


def _error(code: str, message: str, status: int) -> JSONResponse:
    body = {"error": {"code": code, "message": message, "details": {}}}
    return JSONResponse(body, status_code=status, headers=NO_STORE)


def _user(user: ConsoleUser) -> dict[str, Any]:
    return {"user_id": user.user_id, "username": user.username, "display_name": user.display_name}


@router.post("/login")
async def login(request: Request, sessions: Sessions) -> JSONResponse:
    if sessions is None:
        return _error("DEPENDENCY_UNAVAILABLE", "No console users configured", 503)
    try:
        body = Login.model_validate(await request.json())
    except (ValidationError, ValueError):
        return _error("VALIDATION_ERROR", "username and password are required", 400)
    try:
        token, expires, user = sessions.login(body.username, body.password)
    except SessionError as exc:
        return _error(exc.code, exc.message, exc.status)
    expires_at = expires.isoformat(timespec="seconds").replace("+00:00", "Z")
    data = {"session_token": token, "expires_at": expires_at, "user": _user(user)}
    return JSONResponse(data, headers=NO_STORE)


@router.get("/me")
async def me(request: Request, sessions: Sessions) -> JSONResponse:
    if sessions is None:
        return _error("UNAUTHENTICATED", "Console session required", 401)
    try:
        user = sessions.verify(request.headers.get("authorization"))
    except SessionError as exc:
        return _error(exc.code, exc.message, exc.status)
    return JSONResponse({"user": _user(user)}, headers=NO_STORE)
