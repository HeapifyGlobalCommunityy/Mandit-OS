# policy

Local design notes for this module. Spec: see docs/modules/.

## Status (2026-12-04)

Implemented: the pure `decide()` with 16 hard gates, step-up rules and Trust Score bands; signed decision records; the bounded RETRIEVE_MORE loop; `DecisionService` persistence. Tests: `tests/test_hard_gates.py`, `test_step_up_rules.py`, `test_decision_service.py`, `test_policy_foundation.py`.

Not yet: the Trust Score and the RETRIEVE_MORE re-verification come from Team 3, which has not implemented them (tests inject them); frozen inputs cannot be stored until Team 5's snapshot store exists; the gateway does not call the policy yet. Full status: [module 04 §2.1](../../../../docs/modules/04-policy-and-payments.md#21-implementation-status-as-of-2026-12-04-main-after-pr-17).
