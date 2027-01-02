"""Seed a local database with what the console needs (synthetic data only).

    alembic upgrade head
    python scripts/seed.py                     # prints the console login once

Creates, through the identity service (so events are recorded like any registration):

1. a verified demo operator;
2. a demo shopping agent under it, with a fresh Ed25519 key (private JWK written to
   ``.local/agents/<agent_id>.jwk.json``, mode 0600, for an agent runtime);
3. the console users file ``.local/console-users.yaml``: one synthetic user who administers the
   demo operator (so the console can read the agent's key thumbprint for a mandate), with a
   scrypt hash of the password. The password is printed once and stored nowhere else.

Every run registers a new operator and agent and rewrites the users file. Refused unless
``MANDIT_PROFILE`` is local, test or demo. Needs ``DATABASE_URL``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dotenv import find_dotenv, load_dotenv

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "services" / "core"))

from mandit.identity.keys import base64url, jwk_thumbprint  # noqa: E402
from mandit.identity.schemas import (  # noqa: E402
    AgentRegistration,
    OperatorRegistration,
    Principal,
)
from mandit.identity.sessions import hash_password  # noqa: E402

SCOPES = [
    "transaction:open",
    "merchant:read",
    "web:fetch",
    "checkout:create",
    "purchase:propose",
    "purchase:read",
    "purchase:execute",
]
SEED_ADMIN = Principal("USER", "usr_seed_admin", mandit_admin=True)


async def seed(url: str) -> dict[str, Any]:
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from mandit.common import events
    from mandit.identity.repository import SqlUnitOfWork
    from mandit.identity.service import RegistrationService

    class Sink:
        def __init__(self, session: Any) -> None:
            self.session = session

        async def emit(self, **kwargs: Any) -> Any:
            return await events.emit(self.session, **kwargs)

    engine = create_async_engine(url)
    try:
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        registry = RegistrationService(lambda: SqlUnitOfWork(sessions, Sink))
        operator = await registry.register_operator(
            SEED_ADMIN,
            OperatorRegistration(
                legal_name="Demo Agent Operator (synthetic)",
                domain="demo-operator.example",
                contact_email="ops@demo-operator.example",
            ),
        )
        await registry.verify_operator(SEED_ADMIN, operator.operator_id)
        key = Ed25519PrivateKey.generate()
        public = {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64url(key.public_key().public_bytes_raw()),
        }
        owner = Principal("USER", "usr_seed_admin", operator_ids=frozenset({operator.operator_id}))
        view = await registry.register_agent(
            owner,
            AgentRegistration(
                operator_id=operator.operator_id,
                name="demo-shopper",
                version="1.0.0",
                model_declared="demo-llm",
                public_key=public,
                requested_scopes=SCOPES,
            ),
        )
    finally:
        await engine.dispose()
    private = {**public, "d": base64url(key.private_bytes_raw())}
    return {
        "operator_id": operator.operator_id,
        "agent_id": view.agent.agent_id,
        "key_id": view.keys[0].key_id,
        "thumbprint": jwk_thumbprint(public),
        "private_jwk": private,
    }


def write_private(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def main() -> int:
    load_dotenv(find_dotenv(usecwd=True))
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--username", default="demo")
    parser.add_argument("--user-id", default="usr_demo_user")
    parser.add_argument("--display-name", default="Demo User (synthetic)")
    parser.add_argument("--password", help="default: a random one, printed once")
    parser.add_argument("--local-dir", default=str(REPO / ".local"))
    args = parser.parse_args()

    profile = os.environ.get("MANDIT_PROFILE", "local")
    if profile not in ("local", "test", "demo"):
        print(f"refusing to seed in the {profile!r} profile", file=sys.stderr)
        return 2
    url = os.environ.get("DATABASE_URL")
    if not url:
        print("DATABASE_URL is not set (see .env.example)", file=sys.stderr)
        return 2

    with asyncio.Runner(
        loop_factory=asyncio.SelectorEventLoop if sys.platform == "win32" else None
    ) as runner:
        result = runner.run(seed(url))
    local = Path(args.local_dir)
    key_path = local / "agents" / f"{result['agent_id']}.jwk.json"
    write_private(key_path, {"agent_id": result["agent_id"], "key_id": result["key_id"],
                             "jwk": result.pop("private_jwk")})  # fmt: skip
    password = args.password or secrets.token_urlsafe(12)
    users = {
        "users": [
            {
                "user_id": args.user_id,
                "username": args.username,
                "display_name": args.display_name,
                "password_scrypt": hash_password(password),
                "operator_ids": [result["operator_id"]],
            }
        ]
    }
    users_path = local / "console-users.yaml"
    users_path.parent.mkdir(parents=True, exist_ok=True)
    users_path.write_text(
        "# Written by scripts/seed.py. Synthetic users for the console (local profiles only).\n"
        + yaml.safe_dump(users, sort_keys=False),
        encoding="utf-8",
    )
    print(f"operator   {result['operator_id']} (VERIFIED)")
    print(f"agent      {result['agent_id']}  key {result['key_id']}")
    print(f"thumbprint {result['thumbprint']}")
    print(f"agent key  {key_path}")
    print(f"users file {users_path}")
    print(f"console    user name {args.username!r}, password {password!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
