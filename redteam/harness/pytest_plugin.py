"""pytest plugin loaded by the harness (``-p redteam.harness.pytest_plugin``): writes each test's
outcome to the JSON file named in ``MANDIT_REDTEAM_RESULTS``."""

from __future__ import annotations

import json
import os
from typing import Any

_RESULTS: dict[str, dict[str, str]] = {}


def pytest_runtest_logreport(report: Any) -> None:
    row = _RESULTS.setdefault(report.nodeid, {"outcome": "passed", "detail": ""})
    if report.outcome == "failed":
        row["outcome"] = "failed"
        row["detail"] = str(report.longrepr)[-2000:]
    elif report.outcome == "skipped" and row["outcome"] != "failed":
        row["outcome"] = "skipped"
        longrepr = report.longrepr
        row["detail"] = str(longrepr[-1]) if isinstance(longrepr, tuple) else str(longrepr)


def pytest_sessionfinish(session: Any, exitstatus: int) -> None:
    path = os.environ.get("MANDIT_REDTEAM_RESULTS")
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(_RESULTS, fh, indent=1, sort_keys=True)
