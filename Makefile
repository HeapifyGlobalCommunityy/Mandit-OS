# Same commands locally and in CI (.github/workflows/ci.yml). Run `make help` for the list.

PYTHON ?= python
PY_SRC := services sdk apps redteam scripts tools
STRICT_MODULES := services/core/mandit/common services/core/mandit/policy services/core/mandit/tokens
GITLEAKS_IMAGE := ghcr.io/gitleaks/gitleaks:v8.24.3

.PHONY: help install install-demo browser demo lint format test migrations secrets redteam console console-dev ci

help:
	@echo "install     install runtime and dev dependencies"
	@echo "lint        ruff (lint + format check) and mypy"
	@echo "format      apply ruff fixes and formatting"
	@echo "test        pytest (services/core/tests)"
	@echo "browser     download Chromium for the web.fetch browser worker (MANDIT_BROWSER_FETCH=on)"
	@echo "migrations  alembic round trip against DATABASE_URL (needs Postgres)"
	@echo "secrets     gitleaks over the git history (needs Docker)"
	@echo "redteam     scripted red-team corpus (report in redteam/reports/; needs Postgres + Redis for identity cases)"
	@echo "console     console: npm ci, vitest, next build (typecheck included), tsc"
	@echo "console-dev console dev server on :3000 against MANDIT_API_URL (default http://127.0.0.1:8000)"
	@echo "ci          lint + test (what you should run before opening a PR)"
	@echo "install-demo  install the live demo agent's extra dependency (google-genai)"
	@echo "demo        start the mock merchant and the live demo console (needs GEMINI_API_KEY)"

install:
	$(PYTHON) -m pip install -r requirements-dev.txt

install-demo:
	$(PYTHON) -m pip install -r apps/demo-agent/requirements.txt

browser:
	$(PYTHON) -m playwright install $(BROWSER_FLAGS) chromium

demo:
	$(PYTHON) apps/demo-agent/run.py

lint:
	$(PYTHON) -m ruff check $(PY_SRC)
	$(PYTHON) -m ruff format --check $(PY_SRC)
	$(PYTHON) -m mypy services/core/mandit tools
	$(PYTHON) -m mypy --strict $(STRICT_MODULES)

format:
	$(PYTHON) -m ruff check --fix $(PY_SRC)
	$(PYTHON) -m ruff format $(PY_SRC)

test:
	$(PYTHON) -m pytest

migrations:
	$(PYTHON) scripts/ci/check_migrations.py

# Scans only the history of HEAD (in a PR: the PR merged into main), not other branches.
secrets:
	docker run --rm -v "$(CURDIR):/repo" $(GITLEAKS_IMAGE) git /repo --log-opts="HEAD" --redact --verbose

REDTEAM_REPORT ?= redteam/reports/latest-scripted.json

redteam:
	$(PYTHON) -m redteam.harness validate
	$(PYTHON) -m redteam.harness run --mode scripted --fail-on MEDIUM --report $(REDTEAM_REPORT)

ci: lint test

console:
	cd apps/console && npm ci --no-audit --no-fund && npm test && npx next build && npm run typecheck

console-dev:
	cd apps/console && npm run dev
