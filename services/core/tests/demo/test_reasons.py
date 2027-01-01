"""Plain-language reasons shown in the demo console for policy rule hits."""

import re
from pathlib import Path

import pytest
from demo_agent.reasons import _TEXT, reason

from mandit.policy import rules
from mandit.policy.rules import ALL_HARD_GATES, ALL_STEP_UP_RULES


def test_over_txn_cap_reads_as_a_sentence_with_both_amounts():
    text = reason("OVER_TXN_CAP", {"amount_minor": 2600000, "cap_minor": 2500000})
    assert "26,000" in text and "25,000" in text
    assert "per-purchase limit" in text and "amended mandate" in text
    assert text.startswith("₹26,000") and text.endswith(".")


def test_approval_threshold_names_both_amounts():
    text = reason("ABOVE_APPROVAL_THRESHOLD", {"amount_minor": 2600000, "threshold_minor": 2000000})
    assert "26,000" in text and "20,000" in text


def test_total_cap_by_count_and_by_amount():
    assert "purchase 4" in reason("OVER_TOTAL_CAP", {"current_count": 3, "max_count": 3})
    assert "already spent" in reason("OVER_TOTAL_CAP", {"order_minor": 100, "spent_minor": 50})


@pytest.mark.parametrize("detail", [None, {}, {"amount_minor": "lots"}, {"amount_minor": True}])
def test_missing_or_odd_detail_reads_cleanly(detail):
    assert reason("OVER_TXN_CAP", detail).startswith("The total is over your per-purchase limit.")


def test_unknown_code_falls_back_to_readable_code():
    assert reason("SOMETHING_NEW", None) == "something new"


def test_every_code_the_policy_can_return_has_a_sentence():
    # Rules return their default code and case-specific ones (PAYEE_MISMATCH, MANDATE_EXPIRED...).
    root = Path(rules.__file__).parent
    found: set[str] = set()
    for src in root.glob("*.py"):
        found |= set(re.findall(r'code(?:: str)? ?= ?"([A-Z_]{4,})"', src.read_text()))
    found |= {rule.code for rule in (*ALL_HARD_GATES, *ALL_STEP_UP_RULES)}
    assert found - set(_TEXT) == set()
