"""Console sessions for seeded synthetic users (sessions.py, session_api.py, mandit.app)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from mandit.app import create_app
from mandit.identity.sessions import (
    AUDIENCE,
    ISSUER,
    SessionError,
    SessionService,
    build_session_service,
    check_password,
    hash_password,
    load_users,
)

ROOT = Path(__file__).resolve().parents[4]
SECRET = "s" * 48
NOW = datetime(2026, 12, 4, 10, 0, tzinfo=UTC)


@pytest.fixture
def users_file(tmp_path):
    path = tmp_path / "users.yaml"
    path.write_text(
        "users:\n"
        "  - user_id: usr_demo_user\n"
        "    username: demo\n"
        "    display_name: Demo\n"
        f"    password_scrypt: '{hash_password('correct horse')}'\n"
        "    operator_ids: [op_demo]\n",
        encoding="utf-8",
    )
    return path


@pytest.fixture
def service(users_file):
    return SessionService(load_users(users_file), SECRET, clock=lambda: NOW)


def test_password_hash_round_trip():
    stored = hash_password("pw")
    assert check_password("pw", stored)
    assert not check_password("pW", stored)
    assert not check_password("pw", "md5$abc")
    assert not check_password("pw", "garbage")


def test_login_issues_a_short_lived_bound_token(service):
    token, expires, user = service.login("demo", "correct horse")
    claims = jwt.decode(token, SECRET, algorithms=["HS256"], audience=AUDIENCE,
                        options={"verify_exp": False})  # fmt: skip
    assert claims["sub"] == "usr_demo_user" and claims["iss"] == ISSUER
    assert expires - NOW == timedelta(minutes=15)
    assert user.operator_ids == frozenset({"op_demo"})


@pytest.mark.parametrize("username, password", [("demo", "wrong"), ("nobody", "correct horse")])
def test_login_failure_does_not_say_which_part_was_wrong(service, username, password):
    with pytest.raises(SessionError) as err:
        service.login(username, password)
    assert err.value.code == "LOGIN_FAILED"


def test_expired_session_is_refused(users_file):
    past = SessionService(load_users(users_file), SECRET, clock=lambda: NOW - timedelta(hours=1))
    token, _, _ = past.login("demo", "correct horse")
    with pytest.raises(SessionError, match="expired or invalid"):
        past.verify(f"Bearer {token}")


@pytest.mark.parametrize(
    "forge",
    [
        lambda t: jwt.encode(
            jwt.decode(t, options={"verify_signature": False}), "x" * 48, algorithm="HS256"
        ),  # fmt: skip
        lambda t: jwt.encode(
            jwt.decode(t, options={"verify_signature": False}), None, algorithm="none"
        ),  # fmt: skip
        lambda t: jwt.encode(
            {**jwt.decode(t, options={"verify_signature": False}), "aud": "other"},
            SECRET,
            algorithm="HS256",
        ),  # fmt: skip
        lambda t: jwt.encode(
            {**jwt.decode(t, options={"verify_signature": False}), "sub": "usr_someone_else"},
            SECRET,
            algorithm="HS256",
        ),  # fmt: skip
    ],
    ids=["wrong_secret", "alg_none", "wrong_audience", "unknown_user"],
)
def test_forged_sessions_are_refused(users_file, forge):
    live = SessionService(load_users(users_file), SECRET)
    token, _, _ = live.login("demo", "correct horse")
    with pytest.raises(SessionError):
        live.verify(f"Bearer {forge(token)}")


@pytest.mark.parametrize("header", [None, "", "Basic abc", "Bearer", "KYA abc"])
def test_missing_or_wrong_scheme_is_refused(service, header):
    with pytest.raises(SessionError) as err:
        service.verify(header)
    assert err.value.code == "UNAUTHENTICATED"


def test_principal_carries_operator_ids(users_file):
    live = SessionService(load_users(users_file), SECRET)
    token, _, _ = live.login("demo", "correct horse")
    principal = live.principal(f"Bearer {token}")
    assert principal is not None
    assert (principal.kind, principal.id, principal.mandit_admin) == (
        "USER",
        "usr_demo_user",
        False,
    )
    assert principal.acts_for("op_demo") and not principal.acts_for("op_other")
    assert live.principal("Bearer nope") is None


def test_short_secret_and_bad_user_ids_are_refused(users_file, tmp_path):
    with pytest.raises(ValueError):
        SessionService(load_users(users_file), "short")
    bad = tmp_path / "bad.yaml"
    bad.write_text("users: [{user_id: demo, username: demo, password_scrypt: x}]\n")
    with pytest.raises(ValueError):
        load_users(bad)


def test_build_session_service(monkeypatch, users_file, tmp_path):
    with pytest.raises(RuntimeError):
        build_session_service("cloud")
    monkeypatch.setenv("MANDIT_CONSOLE_USERS", str(tmp_path / "missing.yaml"))
    assert build_session_service("local") is None
    monkeypatch.setenv("MANDIT_CONSOLE_USERS", str(users_file))
    monkeypatch.setenv("MANDIT_SESSION_SECRET", SECRET)
    assert build_session_service("local") is not None


# --- the composed application ---------------------------------------------------------------
@pytest.fixture
def client(monkeypatch, users_file):
    monkeypatch.setenv("MANDIT_CONSOLE_USERS", str(users_file))
    monkeypatch.setenv("MANDIT_SESSION_SECRET", SECRET)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    return TestClient(create_app("local"))


def _login(client) -> dict[str, str]:
    r = client.post("/v1/auth/login", json={"username": "demo", "password": "correct horse"})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    return {"Authorization": f"Bearer {r.json()['session_token']}"}


def test_login_and_me(client):
    headers = _login(client)
    assert client.get("/v1/auth/me", headers=headers).json()["user"]["user_id"] == "usr_demo_user"
    assert client.get("/v1/auth/me").status_code == 401
    bad = client.post("/v1/auth/login", json={"username": "demo", "password": "nope"})
    assert bad.status_code == 401 and bad.json()["error"]["code"] == "LOGIN_FAILED"
    assert client.post("/v1/auth/login", json={"username": "demo"}).status_code == 400


def test_user_routes_need_a_session_and_fail_closed_without_a_database(client):
    assert client.get("/v1/mandates").status_code == 401
    headers = _login(client)
    r = client.get("/v1/mandates", headers=headers)
    assert r.status_code == 503 and r.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"


def test_confirmations_use_sessions_and_report_missing_wiring(client):
    assert client.get("/v1/confirmations/conf_x").status_code == 401
    r = client.get("/v1/confirmations/conf_x", headers=_login(client))
    assert r.status_code == 503


def test_evidence_routes_use_sessions_and_ignore_spoofed_headers(client):
    spoofed = {"X-User-ID": "usr_demo_user", "X-Auditor": "true"}
    assert client.get("/v1/transactions", headers=spoofed).status_code == 401
    forged = {"Authorization": "Bearer not.a.session"}
    assert client.get("/v1/transactions", headers=forged).status_code == 401
    headers = _login(client)
    # Authenticated, but no database or ledger key is configured.
    assert client.get("/v1/transactions", headers=headers).status_code == 503
    # Console users are never auditors.
    assert client.get("/v1/ledger/verify", headers=headers).status_code == 403


def test_app_mounts_checkout_and_evidence_routes(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert {"/v1/checkouts/snapshots/{checkout_id}", "/v1/evidence/{transaction_id}/bundle"} <= set(
        paths
    )


def test_without_users_file_every_user_route_is_401(monkeypatch, tmp_path):
    monkeypatch.setenv("MANDIT_CONSOLE_USERS", str(tmp_path / "missing.yaml"))
    client = TestClient(create_app("local"))
    assert client.post("/v1/auth/login", json={"username": "a", "password": "b"}).status_code == 503
    assert client.get("/v1/mandates").status_code == 401


def test_app_is_refused_in_cloud():
    with pytest.raises(RuntimeError):
        create_app("cloud")


# --- end to end against PostgreSQL: seed, log in, register a key, create and revoke a mandate ---
@pytest.fixture
def database(monkeypatch):
    import os
    import secrets

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("Requires TEST_DATABASE_URL")
    assert "test" in (make_url(url).database or "")
    schema = "console_test_" + secrets.token_hex(6)
    admin = create_engine(url)
    scoped = make_url(url).update_query_dict({"options": f"-csearch_path={schema}"})
    try:
        with admin.begin() as conn:
            conn.execute(text(f"CREATE SCHEMA {schema}"))
        monkeypatch.setenv("DATABASE_URL", scoped.render_as_string(hide_password=False))
        command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
        yield
    finally:
        with admin.begin() as conn:
            conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
        admin.dispose()


def test_seed_then_console_flow(database, monkeypatch, tmp_path):
    import base64
    import hashlib
    import json
    import secrets
    import subprocess
    import sys

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from ulid import ULID

    seeded = subprocess.run(
        [sys.executable, str(ROOT / "scripts/seed.py"), "--local-dir", str(tmp_path),
         "--password", "pw-for-test"],
        capture_output=True, text=True, check=True, cwd=ROOT,
    )  # fmt: skip
    agent_id = next(ln.split()[1] for ln in seeded.stdout.splitlines() if ln.startswith("agent "))
    monkeypatch.setenv("MANDIT_CONSOLE_USERS", str(tmp_path / "console-users.yaml"))
    monkeypatch.setenv("MANDIT_SESSION_SECRET", SECRET)
    with TestClient(create_app("local")) as client:
        r = client.post("/v1/auth/login", json={"username": "demo", "password": "pw-for-test"})
        headers = {"Authorization": f"Bearer {r.json()['session_token']}"}

        def b64(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

        key = ec.generate_private_key(ec.SECP256R1())
        n = key.public_key().public_numbers()
        jwk = {"kty": "EC", "crv": "P-256", "x": b64(n.x.to_bytes(32)), "y": b64(n.y.to_bytes(32))}
        r = client.post("/v1/users/me/keys", json={"public_key": jwk}, headers=headers)
        assert r.status_code == 201, r.text
        key_id = r.json()["key_id"]
        agent = client.get(f"/v1/agents/{agent_id}", headers=headers).json()
        now = datetime.now(UTC)

        def ts(d: datetime) -> str:
            return d.isoformat(timespec="milliseconds").replace("+00:00", "Z")

        doc = {
            "mandate_id": f"man_{ULID()}", "version": 1, "supersedes": None,
            "user_id": "usr_demo_user", "agent_id": agent_id,
            "agent_key_thumbprint": agent["keys"][0]["key_thumbprint"],
            "task_description": "Synthetic laptop purchase",
            "constraints": {
                "allowed_merchants": ["mer_croma_demo"],
                "allowed_domains": ["croma.mock.mandit.local"],
                "allowed_categories": ["electronics.laptops"], "currency": "INR",
                "max_amount_per_txn_minor": 8000000, "max_amount_total_minor": 8000000,
                "max_txn_count": 1, "approval_threshold_minor": 5000000,
                "payment_methods": ["CARD_TOKEN"], "require_refund_policy": True,
                "min_returns_window_days": 7, "max_delivery_days": 5,
                "forbidden_line_types": [], "selection_rule": "NONE",
            },
            "not_before": ts(now), "expires_at": ts(now + timedelta(days=7)),
            "nonce": secrets.token_urlsafe(16),
        }  # fmt: skip
        canonical = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        fingerprint = hashlib.sha256(canonical.encode()).digest()
        r_, s_ = decode_dss_signature(key.sign(fingerprint, ec.ECDSA(hashes.SHA256())))
        doc["signature"] = {"alg": "ES256", "key_id": key_id,
                            "signed_digest": "sha256:" + fingerprint.hex(),
                            "value": b64(r_.to_bytes(32) + s_.to_bytes(32))}  # fmt: skip
        created = client.post("/v1/mandates", json=doc, headers=headers)
        assert created.status_code == 201, created.text
        listed = client.get("/v1/mandates", headers=headers).json()["items"]
        assert [m["mandate_id"] for m in listed] == [doc["mandate_id"]]
        revoked = client.post(f"/v1/mandates/{doc['mandate_id']}/revoke",
                              json={"reason": "user_request"}, headers=headers)  # fmt: skip
        assert revoked.json()["status"] == "REVOKED"
