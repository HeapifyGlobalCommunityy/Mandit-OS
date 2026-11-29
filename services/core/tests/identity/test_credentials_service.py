"""Challenge-response credential issuance (modules/01 R3, sections 6.3 and 6.4)."""

import base64
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from identity_support import ISSUER, Registry, run, sign_challenge

from mandit.identity.credentials import (
    CHALLENGE_TTL,
    MAX_OPEN_CHALLENGES,
    KyaIssuer,
    new_nonce,
)
from mandit.identity.keys import base64url
from mandit.identity.kya_jwt import TTL, issue_kya_jwt, verify_kya_jwt
from mandit.identity.schemas import (
    ChallengeRecord,
    ChallengeRequest,
    IdentityError,
    TokenRequest,
)


def _challenge(registry: Registry, agent_id: str, key_id: str) -> ChallengeRecord:
    return run(registry.credentials.create_challenge(agent_id, ChallengeRequest(key_id=key_id)))


def _token(registry: Registry, challenge: ChallengeRecord, signature: str, **overrides: str):
    request = TokenRequest(
        challenge_id=overrides.get("challenge_id", challenge.challenge_id),
        key_id=overrides.get("key_id", challenge.key_id),
        signature=signature,
    )
    return run(
        registry.credentials.issue_token(overrides.get("agent_id", challenge.agent_id), request)
    )


def _code(fn) -> str:
    with pytest.raises(IdentityError) as err:
        fn()
    return err.value.code


# --- Challenge ------------------------------------------------------------------------------


def test_challenge_is_stored_for_sixty_seconds(registry):
    agent, key, _ = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    assert challenge.challenge_id.startswith("chl_")
    assert (challenge.agent_id, challenge.key_id) == (agent.agent_id, key.key_id)
    assert challenge.expires_at == registry.clock.now + timedelta(seconds=60)
    assert challenge.consumed_at is None
    assert registry.db.challenges[challenge.challenge_id] == challenge
    assert registry.event_types() == ["AGENT_REGISTERED"]  # no event for a challenge
    assert (key.key_id, "update") in registry.db.locks


def test_default_nonce_is_256_random_bits():
    nonces = {new_nonce() for _ in range(100)}
    assert len(nonces) == 100
    assert all(len(base64.urlsafe_b64decode(n + "=")) == 32 for n in nonces)


def test_challenge_for_unknown_agent_or_foreign_key_is_not_found(registry):
    agent, key, _ = registry.agent()
    other, other_key, _ = registry.agent()
    assert _code(lambda: _challenge(registry, "agt_MISSING", key.key_id)) == "NOT_FOUND"
    assert _code(lambda: _challenge(registry, agent.agent_id, "akey_MISSING")) == "NOT_FOUND"
    assert _code(lambda: _challenge(registry, agent.agent_id, other_key.key_id)) == "NOT_FOUND"
    assert registry.db.challenges == {}


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("agent", "AGENT_REVOKED"),
        ("operator", "OPERATOR_NOT_VERIFIED"),
        ("retired_key", "KEY_NOT_ACTIVE"),
        ("revoked_key", "KEY_NOT_ACTIVE"),
    ],
)
def test_challenge_requires_a_usable_agent_operator_and_key(registry, change, code):
    agent, key, _ = registry.agent()
    if change == "agent":
        registry.set_agent(agent.agent_id, status="REVOKED")
    elif change == "operator":
        registry.set_operator(agent.operator_id, status="SUSPENDED")
    else:
        registry.set_key(key.key_id, status=change.split("_")[0].upper())
    assert _code(lambda: _challenge(registry, agent.agent_id, key.key_id)) == code
    assert registry.db.challenges == {}


def test_open_challenges_per_key_are_capped(registry):
    agent, key, _ = registry.agent()
    for _ in range(MAX_OPEN_CHALLENGES):
        _challenge(registry, agent.agent_id, key.key_id)
    assert _code(lambda: _challenge(registry, agent.agent_id, key.key_id)) == "RATE_LIMITED"
    # Expired challenges no longer count.
    registry.clock.advance(int(CHALLENGE_TTL.total_seconds()))
    _challenge(registry, agent.agent_id, key.key_id)


def test_consumed_challenges_do_not_count_towards_the_cap(registry):
    agent, key, signer = registry.agent()
    for _ in range(MAX_OPEN_CHALLENGES):
        challenge = _challenge(registry, agent.agent_id, key.key_id)
        _token(registry, challenge, sign_challenge(signer, challenge))
    _challenge(registry, agent.agent_id, key.key_id)


def test_the_cap_is_per_key(registry):
    agent, key, _ = registry.agent()
    other, other_key, _ = registry.agent()
    for _ in range(MAX_OPEN_CHALLENGES):
        _challenge(registry, agent.agent_id, key.key_id)
    _challenge(registry, other.agent_id, other_key.key_id)


# --- Token: success -------------------------------------------------------------------------


def test_token_is_a_valid_key_bound_kya_jwt(registry):
    agent, key, signer = registry.agent()
    registry.clock.now = datetime.now(UTC)  # verify_kya_jwt checks real time
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    issued = _token(registry, challenge, sign_challenge(signer, challenge))

    now = int(registry.clock.now.timestamp())
    claims = verify_kya_jwt(
        issued.access_token,
        issuer_keys={ISSUER.kid: ISSUER.signing_key.public_key()},
        expected_thumbprint=key.thumbprint,
    )
    assert claims["sub"] == agent.agent_id
    assert claims["op"] == agent.operator_id
    assert claims["scope"] == " ".join(agent.scopes)  # from the registry, not the request
    assert claims["cnf"] == {"jkt": key.thumbprint}
    assert (claims["iat"], claims["nbf"], claims["exp"]) == (now, now, now + TTL)
    assert issued.expires_in == TTL == 900
    assert issued.scopes == agent.scopes


def test_token_is_recorded_with_its_event_and_consumes_the_challenge(registry):
    agent, key, signer = registry.agent()
    registry.clock.now = datetime.now(UTC)  # verify_kya_jwt checks real time
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    issued = _token(registry, challenge, sign_challenge(signer, challenge))

    jti = verify_kya_jwt(
        issued.access_token,
        issuer_keys={ISSUER.kid: ISSUER.signing_key.public_key()},
        expected_thumbprint=key.thumbprint,
    )["jti"]
    credential = registry.db.credentials[jti]
    issued_at = datetime.fromtimestamp(int(registry.clock.now.timestamp()), UTC)
    assert (credential.agent_id, credential.key_id) == (agent.agent_id, key.key_id)
    assert credential.issued_at == issued_at
    assert credential.expires_at == issued_at + timedelta(seconds=TTL)
    assert registry.db.challenges[challenge.challenge_id].consumed_at == registry.clock.now

    event = registry.db.events[-1]
    assert event.event_type == "AGENT_CREDENTIAL_ISSUED"
    assert event.producer == "identity"
    assert event.transaction_id is None
    assert event.actor == {"type": "AGENT", "id": agent.agent_id}
    assert event.refs == {"agent_id": agent.agent_id}
    # The payload of modules/05 section 12, and nothing else: never the token itself.
    assert event.payload == {
        "jti": jti,
        "key_id": key.key_id,
        "scopes": list(agent.scopes),
        "expires_at": credential.expires_at.isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        ),
    }
    assert issued.access_token not in repr(issued)


def test_token_rechecks_with_share_locks(registry):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    registry.db.locks.clear()
    _token(registry, challenge, sign_challenge(signer, challenge))
    assert (key.key_id, "share") in registry.db.locks
    assert (agent.operator_id, "share") in registry.db.locks


def test_just_before_expiry_is_accepted(registry):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    registry.clock.advance(59)
    _token(registry, challenge, sign_challenge(signer, challenge))


# --- Token: the challenge is single use and not an oracle ----------------------------------


def test_replayed_challenge_is_rejected(registry):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    signature = sign_challenge(signer, challenge)
    _token(registry, challenge, signature)
    assert _code(lambda: _token(registry, challenge, signature)) == "CHALLENGE_INVALID"
    assert len(registry.db.credentials) == 1
    assert registry.event_types().count("AGENT_CREDENTIAL_ISSUED") == 1


def test_expired_challenge_is_rejected(registry):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    registry.clock.advance(60)  # expires_at itself is already too late
    assert _code(lambda: _token(registry, challenge, sign_challenge(signer, challenge))) == (
        "CHALLENGE_INVALID"
    )
    assert registry.db.credentials == {}


def test_unknown_challenge_is_rejected(registry):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    code = _code(
        lambda: _token(
            registry, challenge, sign_challenge(signer, challenge), challenge_id="chl_UNKNOWN"
        )
    )
    assert code == "CHALLENGE_INVALID"


def test_wrong_signature_spends_the_challenge(registry):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    forged = sign_challenge(Ed25519PrivateKey.generate(), challenge)
    assert _code(lambda: _token(registry, challenge, forged)) == "CHALLENGE_INVALID"
    assert registry.db.challenges[challenge.challenge_id].consumed_at is not None
    # One attempt per challenge: the genuine signature cannot be tried after a failure.
    genuine = sign_challenge(signer, challenge)
    assert _code(lambda: _token(registry, challenge, genuine)) == "CHALLENGE_INVALID"
    assert registry.db.credentials == {}
    assert "AGENT_CREDENTIAL_ISSUED" not in registry.event_types()


@pytest.mark.parametrize("signature", ["x", "A" * 86, "A" * 85 + "=", "!" * 86, "A" * 128])
def test_malformed_signature_is_challenge_invalid(registry, signature):
    agent, key, _ = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    assert _code(lambda: _token(registry, challenge, signature)) == "CHALLENGE_INVALID"


def test_signature_over_another_agent_id_is_rejected(registry):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    wrong = ChallengeRecord(**{**challenge.__dict__, "agent_id": "agt_OTHER"})
    code = _code(lambda: _token(registry, challenge, sign_challenge(signer, wrong)))
    assert code == "CHALLENGE_INVALID"


@pytest.mark.parametrize("field", ["agent_id", "key_id"])
def test_challenge_of_another_agent_or_key_is_rejected_and_left_unused(registry, field):
    agent, key, signer = registry.agent()
    other, other_key, _ = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    signature = sign_challenge(signer, challenge)
    override = {"agent_id": other.agent_id} if field == "agent_id" else {"key_id": other_key.key_id}
    assert _code(lambda: _token(registry, challenge, signature, **override)) == "CHALLENGE_INVALID"
    # A caller who does not hold the matching agent and key cannot burn the challenge.
    assert registry.db.challenges[challenge.challenge_id].consumed_at is None
    _token(registry, challenge, signature)


# --- Token: status may change between challenge and token ---------------------------------


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("agent", "AGENT_REVOKED"),
        ("operator", "OPERATOR_NOT_VERIFIED"),
        ("key", "KEY_NOT_ACTIVE"),
    ],
)
def test_status_is_rechecked_at_token_time(registry, change, code):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    if change == "agent":
        registry.set_agent(agent.agent_id, status="REVOKED")
    elif change == "operator":
        registry.set_operator(agent.operator_id, status="SUSPENDED")
    else:
        registry.set_key(key.key_id, status="RETIRED")
    assert _code(lambda: _token(registry, challenge, sign_challenge(signer, challenge))) == code
    assert registry.db.credentials == {}
    assert registry.db.challenges[challenge.challenge_id].consumed_at is not None


def test_signature_is_checked_before_status(registry):
    """A caller without the key learns nothing about the agent's status."""
    agent, key, _ = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    registry.set_agent(agent.agent_id, status="REVOKED")
    forged = sign_challenge(Ed25519PrivateKey.generate(), challenge)
    assert _code(lambda: _token(registry, challenge, forged)) == "CHALLENGE_INVALID"


# --- Token: fail closed ---------------------------------------------------------------------


def test_ledger_failure_issues_nothing_and_leaves_the_challenge_usable(registry):
    agent, key, signer = registry.agent()
    challenge = _challenge(registry, agent.agent_id, key.key_id)
    signature = sign_challenge(signer, challenge)
    registry.db.fail_on_emit = True
    with pytest.raises(RuntimeError):
        _token(registry, challenge, signature)
    assert registry.db.credentials == {}
    assert registry.db.challenges[challenge.challenge_id].consumed_at is None
    registry.db.fail_on_emit = False
    _token(registry, challenge, signature)  # the agent can retry after the outage


# --- Issuer key configuration ---------------------------------------------------------------


def _seed() -> tuple[str, Ed25519PrivateKey]:
    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return base64url(raw), key


def test_issuer_loads_from_the_environment():
    seed, key = _seed()
    issuer = KyaIssuer.from_env({"MANDIT_KYA_SIGNING_KEY": seed, "MANDIT_KYA_KEY_ID": "kya-1"})
    assert issuer.kid == "kya-1"
    assert issuer.signing_key.public_key().public_bytes_raw() == (
        key.public_key().public_bytes_raw()
    )
    assert seed not in repr(issuer)
    assert KyaIssuer.from_env({"MANDIT_KYA_SIGNING_KEY": seed}).kid == "mandit-kya-2026-11"


@pytest.mark.parametrize(
    "environ",
    [
        {},
        {"MANDIT_KYA_SIGNING_KEY": ""},
        {"MANDIT_KYA_SIGNING_KEY": "A" * 42},  # 31 bytes
        {"MANDIT_KYA_SIGNING_KEY": "A" * 44},
        {"MANDIT_KYA_SIGNING_KEY": "!" * 43},
        {"MANDIT_KYA_SIGNING_KEY": "A" * 42 + "B"},  # non-canonical trailing bits
        {"MANDIT_KYA_SIGNING_KEY": "A" * 43, "MANDIT_KYA_KEY_ID": "bad kid"},
    ],
)
def test_issuer_refuses_a_missing_or_malformed_key(environ):
    with pytest.raises(RuntimeError) as err:
        KyaIssuer.from_env(environ)
    value = environ.get("MANDIT_KYA_SIGNING_KEY")
    assert not value or value not in str(err.value)


# --- issue_kya_jwt keyword arguments --------------------------------------------------------


def _issue(**kwargs):
    return issue_kya_jwt(
        ISSUER.signing_key,
        kid=ISSUER.kid,
        agent_id="agt_A",
        operator_id="op_A",
        key_thumbprint=base64url(bytes(32)),
        scopes=["merchant:read"],
        **kwargs,
    )


@pytest.mark.parametrize(
    "kwargs",
    [{"now": -1}, {"now": 1.5}, {"now": True}, {"jti": ""}, {"jti": "abc"}, {"jti": "kya_a b"}],
)
def test_issue_rejects_invalid_now_or_jti(kwargs):
    with pytest.raises(IdentityError) as err:
        _issue(**kwargs)
    assert err.value.code == "VALIDATION_ERROR"
