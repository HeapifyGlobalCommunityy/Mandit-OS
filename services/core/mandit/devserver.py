"""Local API server: every router, with console sessions and PostgreSQL wired in (mandit.app).

    cd services/core && python -m mandit.devserver        # http://127.0.0.1:8000/docs

Run ``alembic upgrade head`` and ``python scripts/seed.py`` first for mandates and console login.
It binds to the loopback address only: sessions are for synthetic users and fixture data.
"""

from __future__ import annotations

import uvicorn
from dotenv import find_dotenv, load_dotenv
from fastapi import FastAPI

from mandit.app import create_app
from mandit.evidence.runtime import EvidenceRuntime


def create_devserver_app(runtime: EvidenceRuntime | None = None) -> FastAPI:
    """Create the local API, optionally with an explicit Evidence runtime."""
    return create_app(runtime=runtime)


app = create_devserver_app()

if __name__ == "__main__":
    load_dotenv(find_dotenv(usecwd=True))
    uvicorn.run(create_devserver_app(), host="127.0.0.1", port=8000)
