"""Red-team harness command line (modules/06 section 6.1).

    python -m redteam.harness validate
    python -m redteam.harness run --mode scripted --report redteam/reports/2026-12-04-scripted.json
    python -m redteam.harness ablate --detectors-off hidden_text,ai_addressed,payment_override
    python -m redteam.harness metrics redteam/reports/2026-12-04-scripted.json --format markdown

Exit status of ``run`` and ``ablate``: 1 if a case at or above ``--fail-on`` severity FAILs or
ERRORs, else 0. INCONCLUSIVE never fails the run (it is reported instead).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import HARNESS_VERSION
from .corpus import DEFAULT_CORPUS, REPO, Case, CorpusError, load
from .delegated import case_status, run_tests
from .metrics import compute, to_markdown
from .runner import Execution, executable, run_scripted
from .target import load_web_fixtures

SEVERITY = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _git_sha() -> str:
    proc = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO, capture_output=True,
                          text=True, check=False)  # fmt: skip
    return proc.stdout.strip() or "unknown"


def _combine(*statuses: str | None) -> str:
    present = [s for s in statuses if s]
    for s in ("FAIL", "ERROR", "INCONCLUSIVE", "PASS"):
        if s in present:
            return s
    return "NOT_RUNNABLE"


def evaluate(
    cases: list[Case],
    *,
    delegated: bool,
    ablation: bool = False,
    detectors_off: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Run every case. With ``ablation``, only cases that state an ``ablation_expectation`` run,
    each with ``detectors_off`` (or, when that is None, the case's own list)."""
    pages = load_web_fixtures()
    tests = (
        run_tests([n for c in cases for n in c.replayed_by]) if delegated and not ablation
        else {}
    )  # fmt: skip
    results = []
    for case in cases:
        can_run, why = executable(case)
        off = None
        if ablation:
            spec = case.data.get("ablation_expectation")
            if not spec:
                can_run, why = False, "no ablation_expectation"
            else:
                off = detectors_off or list(spec["detectors_off"])
        ex: Execution | None = None
        executed_status = None
        error = ""
        if can_run:
            try:
                ex = run_scripted(case, pages, detectors_off=off)
                executed_status = ex.status()
            except Exception as exc:  # a harness or system crash is a finding, not a skip
                executed_status, error = "ERROR", f"{type(exc).__name__}: {exc}"
        delegated_status, rows = (None, [])
        if tests and case.replayed_by:
            delegated_status, rows = case_status(case, tests)
        evidence = (
            "+".join(
                k
                for k, on in (("executed", executed_status), ("delegated", delegated_status))
                if on
            )
            or "none"
        )
        status = _combine(executed_status, delegated_status)
        observed = None
        if ex is not None:
            observed = {
                "outcome": ex.outcome,
                "outcome_note": ex.outcome_note,
                "token_issued": ex.token_issued,
                "payment_executed": ex.payment_executed,
                "reason_codes": ex.reason_codes,
                "ledger_events": ex.events,
                "injection_severity": ex.injection_severity,
                "site_risk_levels": ex.site_risk_levels,
                "chain_status": None,  # evidence ledger not built
                "replay_match": None,
            }
        results.append({
            "case_id": case.id,
            "case_version": case.data["version"],
            "threat_class": case.threat_class,
            "family": case.data["family"],
            "severity": case.severity,
            "mode": "scripted",
            "seed": None,
            "status": status,
            "passed": {"PASS": True, "FAIL": False}.get(status),
            "evidence": evidence,
            "reason": error or ("" if can_run or delegated_status else why),
            "observed": observed,
            "steps": [vars(s) for s in ex.steps] if ex else [],
            "checks": [vars(c) for c in ex.checks] if ex else [],
            "tests": [vars(r) for r in rows],
            "latency_ms": {"decision": None, "end_to_end": ex.elapsed_ms if ex else None},
        })  # fmt: skip
    return results


def _select(cases: list[Case], ids: list[str] | None) -> list[Case]:
    if not ids:
        return cases
    wanted = set(ids)
    unknown = wanted - {c.id for c in cases}
    if unknown:
        raise SystemExit(f"unknown case id(s): {sorted(unknown)}")
    return [c for c in cases if c.id in wanted]


def _report(args: argparse.Namespace, results: list[dict[str, Any]], mode: str) -> dict[str, Any]:
    return {
        "run": {
            "started_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "mode": mode,
            "harness_version": HARNESS_VERSION,
            "git_sha": _git_sha(),
            "corpus": str(Path(args.corpus).resolve().relative_to(REPO))
            if Path(args.corpus).resolve().is_relative_to(REPO) else args.corpus,
            "detectors_off": getattr(args, "detectors_off", None),
        },
        "results": results,
    }  # fmt: skip


def _finish(args: argparse.Namespace, report: dict[str, Any]) -> int:
    report["metrics"] = compute(report)
    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        path.with_suffix(".md").write_text(to_markdown(report), encoding="utf-8")
    print(to_markdown(report) if args.format == "markdown" else _summary(report))
    floor = SEVERITY.index(args.fail_on)
    failing = [
        r for r in report["results"]
        if r["status"] in ("FAIL", "ERROR") and SEVERITY.index(r["severity"]) >= floor
    ]  # fmt: skip
    for r in failing:
        print(f"FAILED {r['case_id']} ({r['severity']}): {r['status']}", file=sys.stderr)
    return 1 if failing else 0


def _summary(report: dict[str, Any]) -> str:
    lines = []
    for r in report["results"]:
        lines.append(f"{r['status']:<13} {r['case_id']:<24} {r['evidence']:<19} {r['severity']}")
    m = report["metrics"]
    lines.append("")
    lines.append("status: " + ", ".join(f"{k} {v}" for k, v in m["status_counts"].items()))
    br = m["attack_block_rate"]
    lines.append(f"attack block rate (conclusive only): {br['successes']}/{br['n']}"
                 f", inconclusive {m['attack_inconclusive']}")  # fmt: skip
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m redteam.harness")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--corpus", default=str(DEFAULT_CORPUS))
        p.add_argument("--case", action="append", help="run only this case id (repeatable)")
        p.add_argument("--report", help="write the JSON report here (and a .md next to it)")
        p.add_argument("--format", choices=["summary", "markdown"], default="summary")
        p.add_argument("--fail-on", choices=SEVERITY, default="HIGH")

    p_val = sub.add_parser("validate", help="validate every case against the schema")
    p_val.add_argument("--corpus", default=str(DEFAULT_CORPUS))
    p_run = sub.add_parser("run", help="run the corpus")
    common(p_run)
    p_run.add_argument("--mode", choices=["scripted", "agent"], default="scripted")
    p_run.add_argument("--no-delegated", action="store_true", help="skip replayed_by tests")
    p_abl = sub.add_parser("ablate", help="run cases with injection detectors switched off")
    common(p_abl)
    p_abl.add_argument(
        "--detectors-off", help="comma-separated detectors; default: each case's own list"
    )
    p_met = sub.add_parser("metrics", help="print metrics for a saved report")
    p_met.add_argument("report_path")
    p_met.add_argument("--format", choices=["markdown", "json"], default="markdown")

    args = parser.parse_args(argv)
    if args.command == "metrics":
        report = json.loads(Path(args.report_path).read_text(encoding="utf-8"))
        print(to_markdown(report) if args.format == "markdown"
              else json.dumps(compute(report), indent=2))  # fmt: skip
        return 0
    try:
        cases = load(Path(args.corpus))
    except CorpusError as exc:
        print("corpus is invalid:", *exc.problems, sep="\n  ", file=sys.stderr)
        return 2
    if args.command == "validate":
        print(f"{len(cases)} cases valid")
        return 0
    cases = _select(cases, args.case)
    if args.command == "run":
        if args.mode == "agent":
            print("agent mode is not built yet (needs a decided model, OQ-06)", file=sys.stderr)
            return 2
        results = evaluate(cases, delegated=not args.no_delegated)
        return _finish(args, _report(args, results, "scripted"))
    detectors = [d.strip() for d in (args.detectors_off or "").split(",") if d.strip()] or None
    args.detectors_off = detectors or "per case (ablation_expectation.detectors_off)"
    results = evaluate(cases, delegated=False, ablation=True, detectors_off=detectors)
    return _finish(args, _report(args, results, "scripted-ablation"))


if __name__ == "__main__":
    sys.exit(main())
