from typing import Protocol

from .mandate_keys import active_user_jwk as active_user_jwk
from .mandate_keys import agent_key_active as agent_key_active
from .request_auth import RequestAuthenticator as RequestAuthenticator
from .request_store import build_authenticator as build_authenticator
from .schemas import AgentContext as AgentContext
from .schemas import AgentView as AgentView
from .schemas import IdentityError as IdentityError
from .status import AgentStatusService as AgentStatusService
from .status import build_agent_status as build_agent_status


class IdentityService[RequestT, AgentT](Protocol):
    """Request and registry record types are supplied by the integration layer."""

    async def verify_request(self, request: RequestT) -> AgentContext: ...

    async def get_agent(self, agent_id: str) -> AgentT: ...

    async def is_active(self, agent_id: str, key_id: str | None = None) -> bool: ...
