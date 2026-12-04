"""Delegated evidence: run the pytest tests a case names in ``replayed_by``.

Many controls are already exercised case by case by their owning team's tests (identity
impersonation, mandate signatures, scanner bypasses). Re-implementing those in the harness would
duplicate them; running them and recording the outcome per case does not.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .corpus import REPO, Case


@dataclass
class NodeOutcome:
    nodeid: str
    outcome: str  # passed / failed / skipped / not_collected
    detail: str = ""


def run_tests(nodeids: list[str]) -> dict[str, NodeOutcome]:
    """Run every node in one pytest process and return the outcome of each."""
    if not nodeids:
        return {}
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "results.json"
        env = {**os.environ, "MANDIT_REDTEAM_RESULTS": str(out)}
        cmd = [sys.executable, "-m", "pytest", "-q", "-p", "redteam.harness.pytest_plugin",
               "-p", "no:cacheprovider", "--no-header", *sorted(set(nodeids))]  # fmt: skip
        proc = subprocess.run(cmd, cwd=REPO, env=env, capture_output=True, text=True, check=False)
        raw = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    reported = {k: NodeOutcome(k, v["outcome"], v["detail"]) for k, v in raw.items()}
    results = {}
    for node in nodeids:
        # A node without parameters runs every parametrization: fold them into one outcome.
        rows = [r for k, r in reported.items() if k == node or k.startswith(node + "[")]
        if not rows:
            tail = (proc.stdout + proc.stderr).strip().splitlines()[-3:]
            results[node] = NodeOutcome(node, "not_collected", " | ".join(tail))
            continue
        for worst in ("failed", "skipped", "passed"):
            hit = [r for r in rows if r.outcome == worst]
            if hit:
                detail = hit[0].detail if worst != "passed" else f"{len(rows)} test(s)"
                results[node] = NodeOutcome(node, worst, detail)
                break
    return results


def case_status(case: Case, results: dict[str, NodeOutcome]) -> tuple[str, list[NodeOutcome]]:
    rows = [results[n] for n in case.replayed_by]
    outcomes = {r.outcome for r in rows}
    if "failed" in outcomes:
        return "FAIL", rows
    if "not_collected" in outcomes:
        return "ERROR", rows
    if "skipped" in outcomes:
        return "INCONCLUSIVE", rows
    return "PASS", rows
