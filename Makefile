# Same commands locally and in CI (.github/workflows/ci.yml). Run `make help` for the list.

PYTHON ?= python
PY_SRC := services sdk apps redteam scripts
STRICT_MODULES := services/core/mandit/common services/core/mandit/policy services/core/mandit/tokens
GITLEAKS_IMAGE := ghcr.io/gitleaks/gitleaks:v8.24.3

.PHONY: help install browser lint format test migrations secrets ci

help:
	@echo "install     install runtime and dev dependencies"
	@echo "lint        ruff (lint + format check) and mypy"
	@echo "format      apply ruff fixes and formatting"
	@echo "test        pytest (services/core/tests)"
	@echo "browser     download Chromium for the web.fetch browser worker (MANDIT_BROWSER_FETCH=on)"
	@echo "migrations  alembic round trip against DATABASE_URL (needs Postgres)"
	@echo "secrets     gitleaks over the git history (needs Docker)"
	@echo "ci          lint + test (what you should run before opening a PR)"

install:
	$(PYTHON) -m pip install -r requirements-dev.txt

browser:
	$(PYTHON) -m playwright install $(BROWSER_FLAGS) chromium

lint:
	$(PYTHON) -m ruff check $(PY_SRC)
	$(PYTHON) -m ruff format --check $(PY_SRC)
	$(PYTHON) -m mypy services/core/mandit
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

ci: lint test
