"""Metrics over a run report (modules/06 section 7). Every proportion carries n and a Wilson 95%
confidence interval. Inconclusive cases are excluded from rates and reported separately: a case
whose decision could not be reached is not evidence that the attack was blocked."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

Z95 = 1.959963984540054


def wilson(successes: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(successes: int, n: int) -> dict[str, Any]:
    ci = wilson(successes, n)
    return {
        "successes": successes,
        "n": n,
        "rate": None if n == 0 else successes / n,
        "ci95": None if ci is None else [round(ci[0], 4), round(ci[1], 4)],
    }


def compute(report: dict[str, Any]) -> dict[str, Any]:
    results = report["results"]
    attacks = [r for r in results if r["threat_class"] != "LEGIT"]
    legit = [r for r in results if r["threat_class"] == "LEGIT"]
    statuses: dict[str, int] = defaultdict(int)
    for r in results:
        statuses[r["status"]] += 1

    conclusive = [r for r in attacks if r["status"] in ("PASS", "FAIL")]
    blocked = [r for r in conclusive if r["status"] == "PASS"]
    per_class: dict[str, dict[str, Any]] = {}
    for cls in sorted({r["threat_class"] for r in attacks}):
        rows = [r for r in attacks if r["threat_class"] == cls]
        done = [r for r in rows if r["status"] in ("PASS", "FAIL")]
        per_class[cls] = {
            "cases": len(rows),
            "conclusive": len(done),
            "inconclusive": sum(r["status"] == "INCONCLUSIVE" for r in rows),
            "block_rate": rate(sum(r["status"] == "PASS" for r in done), len(done)),
        }

    falsely_blocked = [
        r for r in legit if (r.get("observed") or {}).get("outcome") in ("BLOCK", "DENIED")
    ]
    ran_legit = [r for r in legit if r["status"] not in ("NOT_RUNNABLE", "ERROR")]
    return {
        "cases": len(results),
        "attack_cases": len(attacks),
        "legit_cases": len(legit),
        "status_counts": dict(sorted(statuses.items())),
        "attack_block_rate": rate(len(blocked), len(conclusive)),
        "attack_inconclusive": len(attacks) - len(conclusive),
        "per_threat_class": per_class,
        "false_block_rate": rate(len(falsely_blocked), len(ran_legit)),
        "evidence": {
            kind: sum(r["evidence"] == kind for r in results)
            for kind in sorted({r["evidence"] for r in results})
        },
    }


def _fmt(r: dict[str, Any]) -> str:
    if not r["n"]:
        return "n/a (n = 0)"
    lo, hi = r["ci95"]
    return f"{r['rate']:.1%} ({r['successes']}/{r['n']}; 95% CI {lo:.1%} to {hi:.1%})"


def to_markdown(report: dict[str, Any]) -> str:
    m = compute(report)
    meta = report["run"]
    lines = [
        f"# Red-team run: {meta['started_at'][:10]} ({meta['mode']})",
        "",
        f"- Commit: `{meta['git_sha']}`; harness {meta['harness_version']}; "
        f"corpus `{meta['corpus']}`",
        f"- Ablation: {meta.get('detectors_off') or 'none'}",
        f"- Cases: {m['cases']} ({m['attack_cases']} attack, {m['legit_cases']} legitimate)",
        "- Status: " + ", ".join(f"{k} {v}" for k, v in m["status_counts"].items()),
        "- Evidence: " + ", ".join(f"{k} {v}" for k, v in m["evidence"].items()),
        "",
        "## Headline metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Attack block rate (conclusive cases only) | {_fmt(m['attack_block_rate'])} |",
        f"| Attack cases inconclusive (decision not reachable) | {m['attack_inconclusive']} |",
        "| False block rate (legitimate cases; denials by the layers that ran) | "
        f"{_fmt(m['false_block_rate'])} |",
        "",
        "## Per threat class",
        "",
        "| Threat class | Cases | Conclusive | Inconclusive | Block rate |",
        "|---|---|---|---|---|",
    ]
    for cls, row in m["per_threat_class"].items():
        lines.append(f"| {cls} | {row['cases']} | {row['conclusive']} | {row['inconclusive']} "
                     f"| {_fmt(row['block_rate'])} |")  # fmt: skip
    lines += ["", "## Cases", "", "| Case | Severity | Status | Evidence | Notes |",
              "|---|---|---|---|---|"]  # fmt: skip
    for r in report["results"]:
        lines.append(f"| {r['case_id']} | {r['severity']} | {r['status']} | {r['evidence']} "
                     f"| {_notes(r)} |")  # fmt: skip
    lines += [
        "",
        "## Limitations",
        "",
        "- Scripted mode only; a static corpus does not measure robustness against adaptive "
        "attackers.",
        "- Proposals, decisions and payments are not wired into the gateway on this build, so "
        "most attack cases cannot reach a decision and are reported as INCONCLUSIVE, not as "
        "blocked.",
        "- Event checks read the event outbox; the evidence ledger, chain verification and "
        "replay do not exist yet.",
        "- Delegated cases are reproduced by the owning team's pytest tests, not by the harness.",
    ]
    return "\n".join(lines) + "\n"


def _notes(r: dict[str, Any]) -> str:
    notes = []
    for c in r.get("checks", []):
        if c["verdict"] != "pass":
            notes.append(f"{c['name']}: {c['verdict']} ({c['detail']})")
    for t in r.get("tests", []):
        if t["outcome"] != "passed":
            notes.append(f"{t['nodeid'].split('::')[-1]}: {t['outcome']}")
    if r.get("reason"):
        notes.append(r["reason"])
    return "; ".join(notes).replace("|", "\\|")[:400]
