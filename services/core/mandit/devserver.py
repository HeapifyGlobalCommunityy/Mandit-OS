"""Local API server: every router, with console sessions and PostgreSQL wired in (mandit.app).

    cd services/core && python -m mandit.devserver        # http://127.0.0.1:8000/docs

Run ``alembic upgrade head`` and ``python scripts/seed.py`` first for mandates and console login.
It binds to the loopback address only: sessions are for synthetic users and fixture data.
"""

from __future__ import annotations

import uvicorn
from dotenv import find_dotenv, load_dotenv

from mandit.app import create_app

app = create_app()

if __name__ == "__main__":
    load_dotenv(find_dotenv(usecwd=True))
    uvicorn.run(create_app(), host="127.0.0.1", port=8000)
