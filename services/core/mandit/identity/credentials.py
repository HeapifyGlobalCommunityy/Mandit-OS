"""Challenge-response credential issuance (modules/01 responsibility R3, sections 6.3 and 6.4).

An agent runtime proves possession of a registered key and receives a short-lived KYA JWT:

1. `create_challenge`: the agent, its operator and the key must be usable. A random nonce is
   stored for 60 seconds. At most `MAX_OPEN_CHALLENGES` may be open per key, so the public
   endpoint cannot be used to fill the table.
2. `issue_token`: the challenge is consumed first, in one conditional UPDATE. From then on
   every outcome keeps it consumed, including a wrong signature, so each challenge allows
   exactly one attempt. The signature is checked against the registered key, the agent,
   operator and key are re-checked (they may have changed since the challenge), and the
   credential row, the challenge consumption and `AGENT_CREDENTIAL_ISSUED` commit together.

Every challenge failure is the same `CHALLENGE_INVALID`, whether the challenge is unknown,
expired, used, for another agent or key, or wrongly signed, so the endpoint is not an oracle.

The issuer key comes from configuration (`KyaIssuer.from_env`). There is no generated fallback:
a key that changed on every start would make earlier credentials unverifiable.
"""

import base64
import binascii
import dataclasses
import os
import re
import secrets
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import events
from .challenge import verify_challenge
from .ids import new_id
from .keys import base64url, public_key_from_jwk
from .kya_jwt import TTL, issue_kya_jwt
from .repository import UnitOfWork
from .schemas import (
    AgentKeyRecord,
    AgentRecord,
    ChallengeRecord,
    ChallengeRequest,
    CredentialRecord,
    IdentityError,
    IssuedCredential,
    TokenRequest,
    rfc3339,
)

CHALLENGE_TTL = timedelta(seconds=60)
MAX_OPEN_CHALLENGES = 5
NONCE_BYTES = 32  # 256 bits, encoded as 43 base64url characters

DEFAULT_KEY_ID = "mandit-kya-2026-11"
SIGNING_KEY_ENV = "MANDIT_KYA_SIGNING_KEY"
KEY_ID_ENV = "MANDIT_KYA_KEY_ID"


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_nonce() -> str:
    return base64url(secrets.token_bytes(NONCE_BYTES))


@dataclasses.dataclass(frozen=True)
class KyaIssuer:
    """Mandit's KYA signing key and the `kid` that verifiers look it up by."""

    kid: str
    signing_key: Ed25519PrivateKey = dataclasses.field(repr=False)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] = os.environ) -> "KyaIssuer":
        """Load the key from `MANDIT_KYA_SIGNING_KEY`: the base64url 32-byte Ed25519 seed.

        Raises RuntimeError if it is missing or malformed. The message never contains the value.
        """
        kid = environ.get(KEY_ID_ENV) or DEFAULT_KEY_ID
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", kid):
            raise RuntimeError(f"{KEY_ID_ENV} must be 1-64 characters of [A-Za-z0-9._-]")
        encoded = environ.get(SIGNING_KEY_ENV, "")
        if not encoded:
            raise RuntimeError(f"{SIGNING_KEY_ENV} is not set; credential issuance is disabled")
        try:
            seed = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except (binascii.Error, ValueError):
            seed = b""
        if len(seed) != 32 or base64url(seed) != encoded:
            raise RuntimeError(f"{SIGNING_KEY_ENV} must be the base64url of a 32-byte seed")
        return cls(kid=kid, signing_key=Ed25519PrivateKey.from_private_bytes(seed))


def challenge_invalid() -> IdentityError:
    return IdentityError("CHALLENGE_INVALID", "Challenge is invalid, expired or already used")


class CredentialService:
    def __init__(
        self,
        unit_of_work: Callable[[], UnitOfWork],
        issuer: KyaIssuer,
        *,
        clock: Callable[[], datetime] = utc_now,
        nonce: Callable[[], str] = new_nonce,
    ) -> None:
        self._unit_of_work = unit_of_work
        self._issuer = issuer
        self._clock = clock
        self._nonce = nonce

    async def create_challenge(self, agent_id: str, request: ChallengeRequest) -> ChallengeRecord:
        now = self._clock()
        async with self._unit_of_work() as uow:
            # FOR UPDATE on the key serializes concurrent challenge requests, so the open
            # challenge count below cannot be exceeded by a burst of parallel requests.
            found = await uow.store.get_agent_key(agent_id, request.key_id, lock="update")
            if found is None:
                raise IdentityError("NOT_FOUND", "Agent key not found")
            agent, key = found
            await self._require_usable(uow, agent, key)
            if await uow.store.count_open_challenges(key.key_id, now) >= MAX_OPEN_CHALLENGES:
                raise IdentityError("RATE_LIMITED", "Too many open challenges for this key")
            challenge = ChallengeRecord(
                challenge_id=new_id("chl"),
                agent_id=agent.agent_id,
                key_id=key.key_id,
                nonce=self._nonce(),
                expires_at=now + CHALLENGE_TTL,
            )
            await uow.store.add_challenge(challenge)
            await uow.commit()
        return challenge

    async def issue_token(self, agent_id: str, request: TokenRequest) -> IssuedCredential:
        now = self._clock()
        async with self._unit_of_work() as uow:
            challenge = await uow.store.consume_challenge(
                request.challenge_id, agent_id=agent_id, key_id=request.key_id, now=now
            )
            if challenge is None:
                raise challenge_invalid()  # nothing was consumed; the rollback is a no-op

            try:
                agent, key = await self._prove_possession(uow, challenge, request.signature)
                await self._require_usable(uow, agent, key)
            except IdentityError:
                # The attempt used up the challenge: commit the consumption, then refuse.
                await uow.commit()
                raise

            issued_at = int(now.timestamp())
            credential = CredentialRecord(
                jti=new_id("kya"),
                agent_id=agent.agent_id,
                key_id=key.key_id,
                issued_at=datetime.fromtimestamp(issued_at, UTC),
                expires_at=datetime.fromtimestamp(issued_at + TTL, UTC),
            )
            # Identity and scopes come from the registry rows, never from the request.
            token = issue_kya_jwt(
                self._issuer.signing_key,
                kid=self._issuer.kid,
                agent_id=agent.agent_id,
                operator_id=agent.operator_id,
                key_thumbprint=key.thumbprint,
                scopes=agent.scopes,
                now=issued_at,
                jti=credential.jti,
            )
            await uow.store.add_credential(credential)
            await uow.events.emit(
                transaction_id=None,
                event_type=events.AGENT_CREDENTIAL_ISSUED,
                producer=events.PRODUCER,
                actor={"type": "AGENT", "id": agent.agent_id},
                refs={"agent_id": agent.agent_id},
                payload={
                    "jti": credential.jti,
                    "key_id": key.key_id,
                    "scopes": list(agent.scopes),
                    "expires_at": rfc3339(credential.expires_at),
                },
            )
            await uow.commit()
        return IssuedCredential(access_token=token, expires_in=TTL, scopes=agent.scopes)

    @staticmethod
    async def _prove_possession(
        uow: UnitOfWork, challenge: ChallengeRecord, signature: str
    ) -> tuple[AgentRecord, AgentKeyRecord]:
        found = await uow.store.get_agent_key(challenge.agent_id, challenge.key_id, lock="share")
        if found is None:
            raise challenge_invalid()
        agent, key = found
        try:
            verify_challenge(
                public_key_from_jwk(key.jwk),
                nonce=challenge.nonce,
                agent_id=agent.agent_id,
                signature=signature,
            )
        except IdentityError as exc:
            raise challenge_invalid() from exc
        return agent, key

    @staticmethod
    async def _require_usable(uow: UnitOfWork, agent: AgentRecord, key: AgentKeyRecord) -> None:
        """Order of modules/01 section 5.3 step 5, then the key."""
        if agent.status != "ACTIVE":
            raise IdentityError("AGENT_REVOKED", "Agent is revoked")
        operator = await uow.store.get_operator(agent.operator_id, lock="share")
        if operator is None or operator.status != "VERIFIED":
            raise IdentityError("OPERATOR_NOT_VERIFIED", "Operator is not verified")
        if key.status != "ACTIVE":
            raise IdentityError("KEY_NOT_ACTIVE", "Key is retired or revoked")
