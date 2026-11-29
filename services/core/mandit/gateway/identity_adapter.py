"""Translate the public Identity verifier's errors to the gateway contract."""

from functools import cached_property

from mandit.identity.interface import (
    AgentContext,
    IdentityError,
    RequestAuthenticator,
    build_authenticator,
)

from .errors import identity_error, unavailable
from .ports import GatewayRequest


class GatewayIdentityVerifier:
    @cached_property
    def _identity(self) -> RequestAuthenticator:
        return build_authenticator()

    async def aclose(self) -> None:
        if identity := self.__dict__.pop("_identity", None):
            await identity.aclose()

    async def verify_request(self, request: GatewayRequest) -> AgentContext:
        try:
            return await self._identity.verify_request(request)
        except IdentityError as exc:
            raise identity_error(exc.code, exc.message) from exc
        except Exception as exc:
            raise unavailable("Request verification") from exc
