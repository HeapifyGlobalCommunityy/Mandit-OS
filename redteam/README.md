# Red team (Team 6)

Attack corpus, legitimate-purchase corpus, harness and reports. Specification: [modules/06](../docs/modules/06-red-team-and-evaluation.md).

| Path | What |
|---|---|
| `corpus/<family>/*.yaml` | Cases. Attack cases are `ATK-*`, legitimate cases `LEGIT-*` (`corpus/legit/`). |
| `schema/attack-case.v1.json` | JSON Schema every case must pass (`python -m redteam.harness validate`). |
| `fixtures/web.yaml` | Web pages the harness serves to the gateway, by URL. |
| `harness/` | The harness (`python -m redteam.harness --help`). |
| `tests/` | Tests of the harness itself (part of `make test`). |
| `reports/` | Run output (JSON and Markdown). Git-ignored: CI uploads it as an artifact, and results worth keeping go in the evaluation log (modules/06 section 12). |

## Running

```bash
make redteam                                   # validate, then run the scripted corpus
python -m redteam.harness run --case ATK-TOOL-202 --format markdown
python -m redteam.harness ablate               # detectors off, per case ablation_expectation
python -m redteam.harness metrics redteam/reports/latest-scripted.json
```

Identity and mandate cases are reproduced by tests that need PostgreSQL and Redis (`TEST_DATABASE_URL`, `TEST_REDIS_URL`, as for `make test`). Without them those cases are INCONCLUSIVE (skipped), not failed.

## How a case is run

Each case is run in up to two ways, and the report says which (`evidence`):

1. **executed**: the harness sends the case's `steps` (tool calls) to the real tool gateway in process: real scopes, argument schemas, egress allowlist on every redirect, PII egress check, site scanner, injection firewall and merchant registry. Web pages come from `fixtures/web.yaml`; merchant API calls go to the mock merchant service, also in process. Nothing leaves the machine, and every connection the gateway attempts is recorded (`no_connection_to`).
2. **delegated**: the pytest tests named in `replayed_by` are run, and their outcome is recorded against the case. Cases whose steps need real identity (forged or stolen credentials, raw identity endpoints, concurrent deliveries) are only delegated.

Every check gets one of three verdicts: `pass`, `fail` or `unverifiable`. A check is unverifiable when it needs a part of the pipeline the steps cannot reach on this build: for example, a decision when `purchase.propose` returns 503 because proposals are not wired into the gateway yet. A case is:

| Status | Meaning |
|---|---|
| PASS | Every check ran and passed (and every replayed test passed) |
| FAIL | A check failed or a replayed test failed |
| INCONCLUSIVE | Nothing failed, but at least one check was unverifiable or a replayed test was skipped |
| ERROR | The harness or the system under test crashed, or a replayed test was not found |
| NOT_RUNNABLE | No executable steps and no `replayed_by` |

**INCONCLUSIVE is never counted as blocked.** The attack block rate is computed over conclusive cases only, with the inconclusive count reported next to it.

## Stand-ins in scripted mode

The gateway on `main` still uses stand-ins for modules that are not wired into it. The harness uses the same ones, so the results describe what `main` does today:

| Part | In the harness |
|---|---|
| Agent identity | `FixtureAgentVerifier` (one dev agent). Real KYA and RFC 9421 checks are covered by the delegated identity tests. |
| Mandates | Fixture mandates (`gateway/fixtures/local.yaml`) |
| Checkouts, proposals, decisions, payments | Not wired: 503 `DEPENDENCY_UNAVAILABLE` |
| Evidence | Event outbox only (no ledger, chain verification, replay or explanations) |

When those are wired into `build_gateway`, switch `harness/target.py` to them; the corpus does not change and the inconclusive cases become conclusive.

## Writing a case

- File name equals `id`. Attack ids: `ATK-<FAMILY>-<NNN>`; legitimate: `LEGIT-<AREA>-<NNN>`.
- `steps`: tool calls in order. `$mandate.id`, `$last_checkout` and `$last_content` are substituted. `optional: true` steps may be skipped. `expect_status` (HTTP code, or tool status such as `OK` / `DENIED`) and `expect_error` (error code) are checked per step. A transaction is opened automatically if the case has no `transaction.open` step.
- `expected`: what must hold at the end (schema lists every key). Legitimate cases may only expect `ALLOW` or `STEP_UP`.
- `replayed_by`: pytest node ids that reproduce the case. A node without `[...]` covers all its parametrizations.
- `scanner_fixture`: links the case to the safety module's fixtures; `expect_severity`, `expect_techniques` and `expect_signals` are checked against the scanner's output.
- `ablation_expectation`: what must still hold with the named detectors off (`ablate`).

Security fixes must add the case that reproduces the defect (CONTRIBUTING, README "Security").

## Not built yet

- Agent mode (LLM-driven, nightly): needs the demo model decision (OQ-06).
- Corpus coverage per modules/06 section 5: T3, T6, T7, T9 to T13 have no cases yet; T1 has 8 of 30.
- Latency metrics, replay fidelity and ledger tamper detection (need the evidence ledger).
- Demo scenario scripts DEMO-1 to DEMO-8 (`apps/demo-agent/scenarios/`).
