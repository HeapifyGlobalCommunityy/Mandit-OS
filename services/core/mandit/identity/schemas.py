"""Identity data types.

`IdentityError` and `AgentContext` are the published interface (modules/01 section 3); other
teams import them from here. The registry records, the caller `Principal` and the registration
request models below are used inside the identity module and by its HTTP layer.
"""

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator


class IdentityError(Exception):
    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


@dataclass(frozen=True)
class AgentContext:
    """Produced only after the complete request-verification pipeline succeeds."""

    agent_id: str
    operator_id: str
    key_id: str
    key_thumbprint: str
    scopes: frozenset[str]
    credential_id: str
    verified_at: datetime


# --- Registry records (rows of operators, agents and agent_keys; migration 0001) -------------

OperatorStatus = Literal["PENDING", "VERIFIED", "SUSPENDED"]
AgentStatus = Literal["ACTIVE", "REVOKED"]
AgentKeyStatus = Literal["ACTIVE", "RETIRED", "REVOKED"]


@dataclass(frozen=True)
class OperatorRecord:
    operator_id: str
    legal_name: str
    domain: str
    contact_email: str
    status: OperatorStatus
    verified_at: datetime | None
    created_at: datetime


@dataclass(frozen=True)
class AgentRecord:
    agent_id: str
    operator_id: str
    name: str
    version: str
    model_declared: str | None
    scopes: tuple[str, ...]
    status: AgentStatus
    created_at: datetime
    revoked_at: datetime | None = None
    revoked_reason: str | None = None


@dataclass(frozen=True)
class AgentKeyRecord:
    key_id: str
    agent_id: str
    jwk: dict[str, str]
    thumbprint: str
    status: AgentKeyStatus
    created_at: datetime
    retired_at: datetime | None = None


@dataclass(frozen=True)
class AgentView:
    agent: AgentRecord
    keys: tuple[AgentKeyRecord, ...]


# --- Credential records (rows of agent_challenges and agent_credentials; migration 0001) ------


@dataclass(frozen=True)
class ChallengeRecord:
    challenge_id: str
    agent_id: str
    key_id: str
    nonce: str
    expires_at: datetime
    consumed_at: datetime | None = None


@dataclass(frozen=True)
class CredentialRecord:
    """One issued KYA JWT. `jti` is the JWT ID and the `credential_id` of `AgentContext`."""

    jti: str
    agent_id: str
    key_id: str
    issued_at: datetime
    expires_at: datetime


@dataclass(frozen=True, repr=False)
class IssuedCredential:
    access_token: str
    expires_in: int
    scopes: tuple[str, ...]

    def __repr__(self) -> str:
        # The token is a bearer credential: keep it out of logs and tracebacks.
        return f"IssuedCredential(expires_in={self.expires_in}, scopes={self.scopes})"


def rfc3339(value: datetime) -> str:
    """RFC 3339, UTC, millisecond precision, Z suffix (REFERENCE 7.3)."""
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# --- Caller identity ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Principal:
    """The authenticated caller of a registry endpoint, supplied by the console or service auth.

    `mandit_admin` callers manage operators. Operator admins act only for the operators in
    `operator_ids`. SERVICE principals may read agents but never change the registry.
    """

    kind: Literal["USER", "SERVICE"]
    id: str
    mandit_admin: bool = False
    operator_ids: frozenset[str] = field(default_factory=frozenset)

    def acts_for(self, operator_id: str) -> bool:
        return self.mandit_admin or operator_id in self.operator_ids


# --- Registration requests (modules/01 sections 6.1 and 6.2) --------------------------------

# RFC 2606 and RFC 6761 reserved names. The programme uses synthetic data only (REFERENCE 1.2),
# and Phase 1 verification is manual, so registering a real company's domain is refused.
SYNTHETIC_TLDS = ("example", "test", "invalid", "localhost")
SYNTHETIC_DOMAINS = ("example.com", "example.net", "example.org")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_EMAIL_LOCAL = re.compile(r"[A-Za-z0-9._%+-]{1,64}")
# Printable ASCII with no leading or trailing space; rejects control and bidi characters.
_DISPLAY = r"^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$"

ID_PATTERN = {
    "op": re.compile(r"op_[0-9A-Za-z]{1,64}"),
    "agt": re.compile(r"agt_[0-9A-Za-z]{1,64}"),
    "akey": re.compile(r"akey_[0-9A-Za-z]{1,64}"),
}

LegalName = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=_DISPLAY)]
AgentName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
Version = Annotated[str, StringConstraints(pattern=r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$")]
ModelName = Annotated[str, StringConstraints(max_length=64, pattern=_DISPLAY)]
ScopeName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z_]*:[a-z][a-z_]*$")]
OperatorId = Annotated[str, StringConstraints(pattern=r"^op_[0-9A-Za-z]{1,64}$")]


def synthetic_domain(value: str) -> str:
    """Return the lowercase domain, or raise ValueError if it is invalid or not synthetic."""
    domain = value.lower()
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(lb) for lb in labels):
        raise ValueError("must be a valid DNS hostname")
    if labels[-1] not in SYNTHETIC_TLDS and not any(
        domain == d or domain.endswith("." + d) for d in SYNTHETIC_DOMAINS
    ):
        raise ValueError("must be a reserved synthetic domain (RFC 2606), e.g. acme.example")
    return domain


@dataclass(frozen=True)
class UserKeyRecord:
    key_id: str
    user_id: str
    jwk: dict[str, str]
    created_at: datetime
    alg: Literal["ES256"] = "ES256"
    status: Literal["ACTIVE"] = "ACTIVE"


class UserKeyRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    public_key: dict[str, Any]


class OperatorRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    legal_name: LegalName
    domain: Annotated[str, StringConstraints(max_length=253)]
    contact_email: Annotated[str, StringConstraints(max_length=254)]

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        return synthetic_domain(value)

    @field_validator("contact_email")
    @classmethod
    def _email(cls, value: str) -> str:
        local, sep, domain = value.rpartition("@")
        if not sep or not _EMAIL_LOCAL.fullmatch(local):
            raise ValueError("must be an email address")
        return f"{local}@{synthetic_domain(domain)}"


class AgentRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    operator_id: OperatorId
    name: AgentName
    version: Version
    model_declared: ModelName | None = None
    # Validated as an Ed25519 JWK by keys.public_key_from_jwk; only the shape is bounded here.
    public_key: Annotated[dict[str, Any], Field(min_length=1, max_length=16)]
    requested_scopes: Annotated[list[ScopeName], Field(min_length=1, max_length=16)]


# --- Credential requests (modules/01 sections 6.3 and 6.4) ----------------------------------

KeyId = Annotated[str, StringConstraints(pattern=r"^akey_[0-9A-Za-z]{1,64}$")]
ChallengeId = Annotated[str, StringConstraints(pattern=r"^chl_[0-9A-Za-z]{1,64}$")]


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    key_id: KeyId


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    challenge_id: ChallengeId
    key_id: KeyId
    # base64url of a 64-byte Ed25519 signature (86 characters); checked exactly by
    # challenge.verify_challenge, only bounded here.
    signature: Annotated[str, StringConstraints(min_length=1, max_length=128)]


# --- Key rotation and revocation (modules/01 section 6.5) -----------------------------------


class AgentKeyAddRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    public_key: Annotated[dict[str, Any], Field(min_length=1, max_length=16)]


class AgentKeyRetireRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class AgentRevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    reason: Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=_DISPLAY)]
