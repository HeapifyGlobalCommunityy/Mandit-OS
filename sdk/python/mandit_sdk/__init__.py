"""Mandit OS Python Agent SDK (modules/01 responsibility R6, section 5.4)."""

from __future__ import annotations

from .client import CredentialInfo, ManditClient
from .errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    DependencyUnavailableError,
    MandateError,
    ManditError,
    NotFoundError,
    RateLimitError,
    ServerError,
    SignatureError,
    TransportError,
    ValidationError,
    exception_for_error,
)
from .signing import Ed25519Signer, base64url, content_digest_header, generate_nonce

__all__ = [
    "AuthenticationError",
    "AuthorizationError",
    "ConflictError",
    "CredentialInfo",
    "DependencyUnavailableError",
    "Ed25519Signer",
    "MandateError",
    "ManditClient",
    "ManditError",
    "NotFoundError",
    "RateLimitError",
    "ServerError",
    "SignatureError",
    "TransportError",
    "ValidationError",
    "base64url",
    "content_digest_header",
    "exception_for_error",
    "generate_nonce",
]
