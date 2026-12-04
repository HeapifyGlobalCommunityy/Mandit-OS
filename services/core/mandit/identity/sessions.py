"""Console sessions for seeded synthetic users (REFERENCE section 8, Phase 1).

Phase 1 has no real accounts: a small users file (written by ``scripts/seed.py``) lists synthetic
users with scrypt password hashes. ``POST /v1/auth/login`` checks the password and returns a
short-lived session JWT; the console keeps it in an HTTP-only cookie and sends it to the API as
``Authorization: Bearer <session-jwt>``. Phase 2 replaces all of this with a real identity
provider and WebAuthn.

Refused in the cloud profile, like every other fixture-backed adapter.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import yaml

from .schemas import Principal

log = logging.getLogger(__name__)

USERS_ENV = "MANDIT_CONSOLE_USERS"
SECRET_ENV = "MANDIT_SESSION_SECRET"
DEFAULT_USERS_FILE = Path(".local/console-users.yaml")
ISSUER = "mandit-console"
AUDIENCE = "mandit-api"
SESSION_TTL = timedelta(minutes=15)
MIN_SECRET_LENGTH = 32
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1


class SessionError(Exception):
    """Login or session verification failed. The message is safe to return."""

    def __init__(self, code: str, message: str, status: int = 401) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass(frozen=True)
class ConsoleUser:
    user_id: str
    username: str
    display_name: str
    password_scrypt: str
    mandit_admin: bool = False
    operator_ids: frozenset[str] = field(default_factory=frozenset)


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32
    )
    b64 = base64.urlsafe_b64encode
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${b64(salt).decode()}${b64(digest).decode()}"


def check_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, expected = stored.split("$")
        if scheme != "scrypt":
            return False
        got = hashlib.scrypt(
            password.encode(),
            salt=base64.urlsafe_b64decode(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=32,
        )
        return hmac.compare_digest(got, base64.urlsafe_b64decode(expected))
    except (ValueError, TypeError):
        return False


# A real hash to compare against when the user name is unknown, so timing does not reveal it.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def load_users(path: Path) -> dict[str, ConsoleUser]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    users = {}
    for row in data.get("users", []):
        user = ConsoleUser(
            user_id=str(row["user_id"]),
            username=str(row["username"]),
            display_name=str(row.get("display_name") or row["username"]),
            password_scrypt=str(row["password_scrypt"]),
            mandit_admin=bool(row.get("mandit_admin", False)),
            operator_ids=frozenset(row.get("operator_ids") or ()),
        )
        if not user.user_id.startswith("usr_"):
            raise ValueError(f"user_id must start with usr_: {user.user_id!r}")
        users[user.username] = user
    return users


class SessionService:
    def __init__(
        self,
        users: dict[str, ConsoleUser],
        secret: str,
        *,
        clock: Any = lambda: datetime.now(UTC),
        ttl: timedelta = SESSION_TTL,
    ) -> None:
        if len(secret) < MIN_SECRET_LENGTH:
            raise ValueError(f"{SECRET_ENV} must be at least {MIN_SECRET_LENGTH} characters")
        self._users = users
        self._by_id = {u.user_id: u for u in users.values()}
        self._secret = secret
        self._clock = clock
        self._ttl = ttl

    def login(self, username: str, password: str) -> tuple[str, datetime, ConsoleUser]:
        user = self._users.get(username)
        ok = check_password(password, user.password_scrypt if user else _DUMMY_HASH)
        if user is None or not ok:
            raise SessionError("LOGIN_FAILED", "Unknown user name or wrong password")
        now = self._clock()
        expires = now + self._ttl
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": user.user_id,
            "iat": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": secrets.token_urlsafe(12),
        }
        return jwt.encode(claims, self._secret, algorithm="HS256"), expires, user

    def verify(self, authorization: str | None) -> ConsoleUser:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme != "Bearer" or not token:
            raise SessionError("UNAUTHENTICATED", "Console session required")
        try:
            claims = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
                leeway=0,
            )
        except jwt.PyJWTError:
            raise SessionError("SESSION_INVALID", "Session expired or invalid") from None
        user = self._by_id.get(str(claims["sub"]))
        if user is None:
            raise SessionError("SESSION_INVALID", "Session expired or invalid")
        return user

    def principal(self, authorization: str | None) -> Principal | None:
        """``identity.api.get_principal``."""
        try:
            user = self.verify(authorization)
        except SessionError:
            return None
        return Principal("USER", user.user_id, user.mandit_admin, user.operator_ids)


def build_session_service(profile: str) -> SessionService | None:
    """None (every USER route answers 401) when no users file exists. Refused in cloud."""
    if profile == "cloud":
        raise RuntimeError("console sessions use seeded synthetic users; not for the cloud")
    path = Path(os.environ.get(USERS_ENV, str(DEFAULT_USERS_FILE)))
    if not path.is_file():
        log.warning("No console users file at %s: run scripts/seed.py", path)
        return None
    secret = os.environ.get(SECRET_ENV, "")
    if not secret:
        # Sessions then last until the process restarts; set the variable to keep them across.
        secret = secrets.token_urlsafe(48)
        log.warning("%s is not set; using a random per-process secret", SECRET_ENV)
    return SessionService(load_users(path), secret)
