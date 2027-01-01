"""Read the latest signed mandate for every tool call, never a cached authorization."""

from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from mandit.grounding.interface import MerchantDirectory
from mandit.identity.interface import AgentContext
from mandit.mandates.interface import MandateError, MandateRegistry

from .errors import mandate_error, unavailable
from .ports import MandateView


class GatewayMandateProvider:
    def __init__(self, database_url: str | None, directory: MerchantDirectory) -> None:
        self._database_url = database_url
        self._directory = directory
        self._engine: AsyncEngine | None = None
        self._registry: MandateRegistry | None = None

    def _get_registry(self) -> MandateRegistry:
        if self._registry is None:
            if not self._database_url:
                raise RuntimeError("DATABASE_URL is required")
            self._engine = create_async_engine(self._database_url, pool_pre_ping=True)
            self._registry = MandateRegistry(async_sessionmaker(self._engine), self._directory)
        return self._registry

    async def aclose(self) -> None:
        if self._engine is not None:
            await self._engine.dispose()
            self._engine = None
            self._registry = None

    async def assert_usable(
        self, mandate_id: str, agent: AgentContext, *, expected_version: int | None = None
    ) -> MandateView:
        try:
            mandate = await self._get_registry().assert_usable(
                mandate_id, agent, expected_version=expected_version
            )
        except MandateError as exc:
            raise mandate_error(exc.code) from exc
        except Exception as exc:
            raise unavailable("Mandate registry") from exc
        return MandateView(
            mandate_id=mandate.mandate_id,
            mandate_version=mandate.version,
            user_id=mandate.user_id,
            agent_id=mandate.agent_id,
            allowed_merchants=mandate.allowed_merchants,
            allowed_domains=mandate.allowed_domains,
        )
