"""Local test server for Mandit OS Core APIs: gateway, safety, merchants, mandates, evidence.

    cd services/core && python -m mandit.devserver        # http://127.0.0.1:8000/docs

Binds to loopback only. USER session authentication is not mounted on `main` yet (pending
Team 1 / Console sessions), so Evidence USER routes remain fail-closed (`401`) unless
overridden in tests or verified via configured `SERVICE` / `AGENT` credentials.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import uvicorn
from dotenv import find_dotenv, load_dotenv
from fastapi import FastAPI

from mandit.evidence import api as evidence_api
from mandit.evidence.runtime import EvidenceRuntime, configure_evidence_runtime
from mandit.gateway import api as gateway_api
from mandit.grounding import api as grounding_api
from mandit.mandates import api as mandates_api
from mandit.safety import api as safety_api


def create_devserver_app(runtime: EvidenceRuntime | None = None) -> FastAPI:
    """Create the Core devserver FastAPI application with Evidence runtime lifespan."""
    resolved_runtime = runtime if runtime is not None else EvidenceRuntime.from_env()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await resolved_runtime.start()
        try:
            yield
        finally:
            await resolved_runtime.stop()

    application = FastAPI(title="Mandit OS (local test server)", lifespan=lifespan)
    application.include_router(gateway_api.router)
    application.include_router(safety_api.router)
    application.include_router(safety_api.content_router)
    application.include_router(grounding_api.router)
    application.include_router(grounding_api.checkouts_router)
    application.include_router(mandates_api.router)
    application.include_router(evidence_api.router)
    configure_evidence_runtime(application, resolved_runtime)
    return application


app = create_devserver_app()

if __name__ == "__main__":
    load_dotenv(find_dotenv(usecwd=True))
    uvicorn.run(create_devserver_app(), host="127.0.0.1", port=8000)
