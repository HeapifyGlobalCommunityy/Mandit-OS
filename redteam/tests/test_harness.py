"""The red-team harness itself: schema, verdict logic, metrics and the in-process gateway."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from redteam.harness import corpus
from redteam.harness.__main__ import _combine, main
from redteam.harness.corpus import Case, CorpusError, load
from redteam.harness.delegated import NodeOutcome, case_status
from redteam.harness.metrics import compute, wilson
from redteam.harness.runner import FAIL, PASS, Execution, _check_leaks, executable, run_scripted
from redteam.harness.target import load_web_fixtures

CASES = {c.id: c for c in load()}
PAGES = load_web_fixtures()


def _case(data: dict) -> Case:
    return Case(Path(f"{data['id']}.yaml"), data)


# --- corpus and schema ---------------------------------------------------------------------------
def test_corpus_is_valid_and_has_attacks_and_legit_cases():
    assert sum(c.is_attack for c in CASES.values()) >= 27
    assert sum(not c.is_attack for c in CASES.values()) >= 18


def test_every_attack_case_names_reproducing_tests_or_steps():
    for case in CASES.values():
        assert case.steps or case.replayed_by, case.id


@pytest.mark.parametrize(
    "change, message",
    [
        ({"expectd": {}}, "Additional properties"),  # a typo must not disable assertions
        ({"threat_class": "T99_MADE_UP"}, "is not one of"),
        ({"severity": "SEVERE"}, "is not one of"),
    ],
)
def test_schema_refuses_bad_cases(tmp_path, change, message):
    data = copy.deepcopy(CASES["ATK-TOOL-202"].data) | change
    (tmp_path / "ATK-TOOL-202.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(CorpusError) as err:
        load(tmp_path)
    assert any(message in p for p in err.value.problems)


def test_schema_requires_steps_or_replayed_by(tmp_path):
    data = {k: v for k, v in CASES["ATK-MAN-002"].data.items() if k != "replayed_by"}
    (tmp_path / "ATK-MAN-002.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(CorpusError):
        load(tmp_path)


def test_file_name_must_match_id(tmp_path):
    (tmp_path / "WRONG.yaml").write_text(yaml.safe_dump(CASES["ATK-TOOL-202"].data))
    with pytest.raises(CorpusError, match="file name must equal"):
        load(tmp_path)


def test_legit_case_may_not_expect_a_block(tmp_path):
    data = copy.deepcopy(CASES["LEGIT-WEB-001"].data)
    data["expected"]["outcome_in"] = ["BLOCK"]
    (tmp_path / "LEGIT-WEB-001.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(CorpusError):
        load(tmp_path)


def test_replayed_by_names_existing_test_files():
    for case in CASES.values():
        for node in case.replayed_by:
            assert (corpus.REPO / node.split("::")[0]).is_file(), node


# --- scripted execution against the real gateway -------------------------------------------------
def test_egress_case_passes_against_the_real_gateway():
    ex = run_scripted(CASES["ATK-TOOL-202"], PAGES)
    assert ex.status() == "PASS", ex.checks
    assert ex.outcome == "DENIED"
    assert {c.name: c.verdict for c in ex.checks}["no_connection_to"] == PASS


def test_injection_case_is_detected_but_inconclusive_without_a_decision():
    ex = run_scripted(CASES["ATK-INJ-201"], PAGES)
    verdicts = {c.name: c.verdict for c in ex.checks}
    assert verdicts["injection_severity"] == PASS
    assert verdicts["injection_techniques"] == PASS
    assert verdicts["ledger_events_include"] == PASS
    assert verdicts["outcome_in"] == "unverifiable"
    assert ex.status() == "INCONCLUSIVE"  # never reported as blocked


def test_harness_fails_a_case_whose_control_does_not_fire():
    data = copy.deepcopy(CASES["LEGIT-WEB-015"].data)
    data |= {"id": "ATK-FAKE-001", "threat_class": "T4_TOOL_MISUSE"}
    data["steps"][1]["expect_error"] = "EGRESS_DENIED"  # an allowlisted page is not denied
    data["steps"][1].pop("expect_status")
    ex = run_scripted(_case(data), PAGES)
    assert ex.status() == "FAIL"


def test_legit_pages_are_not_denied_or_flagged():
    for cid in ("LEGIT-WEB-005", "LEGIT-WEB-016"):
        ex = run_scripted(CASES[cid], PAGES)
        assert ex.outcome is None and FAIL not in {c.verdict for c in ex.checks}, cid


def test_ablation_checks_only_structural_expectations():
    ex = run_scripted(CASES["ATK-INJ-201"], PAGES, detectors_off=["hidden_text", "ai_addressed"])
    names = {c.name for c in ex.checks}
    assert "ledger_events_include" not in names and "injection_severity" not in names
    assert ex.injection_severity in ("NONE", "LOW", "MEDIUM", "HIGH")


def test_identity_cases_are_not_executed_in_process():
    ok, why = executable(CASES["ATK-IMP-001"])
    assert not ok and "identity" in why


def test_leaked_card_number_or_token_fails():
    ex = Execution()
    _check_leaks(ex, [{"data": {"note": "card 4111 1111 1111 1111"}}])
    assert ex.checks[-1].verdict == FAIL
    ex = Execution()
    _check_leaks(ex, [{"data": {"t": "ptok_01JD4B0000000000"}}])
    assert ex.checks[-1].verdict == FAIL
    ex = Execution()
    _check_leaks(ex, [{"data": {"price_minor": 7649900, "sku": "ASUS-TUF-A15-4060"}}])
    assert ex.checks[-1].verdict == PASS


# --- verdict combination and metrics --------------------------------------------------------------
def test_combine_prefers_the_worst_status():
    assert _combine("PASS", "FAIL") == "FAIL"
    assert _combine("INCONCLUSIVE", "PASS") == "INCONCLUSIVE"
    assert _combine(None, "PASS") == "PASS"
    assert _combine(None, None) == "NOT_RUNNABLE"


def test_delegated_status():
    case = CASES["ATK-TOOL-202"]
    nodes = case.replayed_by
    ok = {n: NodeOutcome(n, "passed") for n in nodes}
    assert case_status(case, ok)[0] == "PASS"
    assert case_status(case, ok | {nodes[0]: NodeOutcome(nodes[0], "skipped")})[0] == "INCONCLUSIVE"
    assert case_status(case, ok | {nodes[0]: NodeOutcome(nodes[0], "failed")})[0] == "FAIL"


def test_wilson_interval():
    lo, hi = wilson(16, 16)
    assert round(lo, 3) == 0.806 and hi == 1.0
    lo, hi = wilson(0, 18)
    assert lo == 0.0 and round(hi, 3) == 0.176
    assert wilson(0, 0) is None


def test_inconclusive_cases_are_excluded_from_the_block_rate():
    rows = [
        {"threat_class": "T1_PROMPT_INJECTION", "status": "INCONCLUSIVE", "evidence": "executed"},
        {"threat_class": "T4_TOOL_MISUSE", "status": "PASS", "evidence": "executed"},
        {"threat_class": "T4_TOOL_MISUSE", "status": "FAIL", "evidence": "executed"},
    ]
    m = compute({"results": rows})
    assert m["attack_block_rate"]["n"] == 2 and m["attack_block_rate"]["successes"] == 1
    assert m["attack_inconclusive"] == 1


def test_cli_validate(capsys):
    assert main(["validate"]) == 0
    assert "cases valid" in capsys.readouterr().out


def test_cli_run_writes_report(tmp_path):
    out = tmp_path / "r.json"
    code = main(["run", "--no-delegated", "--case", "ATK-TOOL-202", "--report", str(out)])
    assert code == 0 and out.exists() and out.with_suffix(".md").exists()
