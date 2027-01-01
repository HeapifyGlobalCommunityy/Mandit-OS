# Mandit OS

**A trust and security layer for agentic payments.**

Mandit OS is a mandatory authorization and evidence gateway for purchases initiated by AI agents. Before any money moves, it establishes:

- who the agent is;
- what the user actually authorized;
- whether the websites and tools involved are safe;
- whether the facts the agent relies on are true.

It then issues a narrowly scoped, single-use payment token and records a tamper-evident, replayable evidence trail for every decision.

> **Status:** Phase 1 (baseline) under active development. This is a research prototype that uses **synthetic data and simulated payment rails only**. It is not production-ready, it does not handle real funds, and it does not claim PCI compliance.

---

## The Problem

Autonomous agents now browse the web, compare prices and initiate payments for people. Existing payment security protects *credentials*. It does not protect *delegated authority*: the right of a non-human actor to spend a specific amount, at a specific place, for a specific purpose. An agent that reads a poisoned page, believes a hallucinated price, or is impersonated can move money while every credential remains technically valid.

The design rule of Mandit OS is that **security is enforced outside the model**, at the authorization and transaction boundary, because a prompt cannot protect money.

## Architecture

```mermaid
flowchart LR
    U((User)) --> C[Console<br/>mandates · approvals · audit]
    A[AI Agent] -->|signed tool calls only| G[Tool Gateway / MCP]
    subgraph M[Mandit OS Core]
      G --> I[Identity · KYA]
      G --> S[Safety Scanner ·<br/>Injection Firewall]
      G --> V[Grounding ·<br/>Claim Verification]
      V --> P[Policy Engine ·<br/>Human Confirmation]
      P --> T[Scoped Token ·<br/>Payment Orchestrator]
      I & S & V & P & T --> L[Evidence Ledger ·<br/>Replay · Explanations]
      C --> MD[Mandates]
      C --> P
      C --> L
    end
    G --> MM[Mock Merchants]
    T --> PSP[Mock PSP<br/>card · UPI]
    A -. no route .-x PSP
```

| Module | Purpose |
|---|---|
| Know Your Agent (KYA) | Verifiable agent identity, short-lived key-bound credentials, signed requests |
| Intent Mandate | User-signed constraints on what the agent may buy, where, for how much and until when |
| Web Safety Scanner | Domain, TLS and checkout-integrity risk |
| Prompt Injection Firewall | Detects hidden and AI-addressed instructions; labels all content as untrusted |
| Grounded Agent Intelligence | Verifies every money-relevant claim against authoritative sources; deterministic calculator; Trust Score; abstention |
| Policy Engine | Hard gates, step-up rules and Trust Score bands, resolved to ALLOW, STEP_UP, RETRIEVE_MORE or BLOCK |
| Human Confirmation | Signed approval bound to the exact proposal |
| Scoped Payment Token | Single-use token bound to merchant, payee, amount, currency, checkout and expiry |
| Evidence Ledger | Hash-chained, append-only evidence; deterministic replay; plain-language explanations |

The complete technical specification is in the [System Reference](docs/REFERENCE.md).

## Repository Layout

```
apps/console        Next.js console (mandates, confirmations, audit)
apps/demo-agent     Demonstration shopping agent
services/core       Mandit OS core (FastAPI modular monolith)
services/mock-*     Mock merchant and mock PSP (separate trust domains)
sdk/python          Agent SDK (request signing)
redteam/            Attack corpus, harness and reports
schemas/            Shared JSON Schemas
deploy/             Docker Compose and cloud manifests
docs/               Documentation
```

## Quick Start

```bash
git clone https://github.com/HeapifyGlobalCommunityy/Mandit-OS.git
cd Mandit-OS
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
alembic upgrade head                              # needs a local PostgreSQL 16
python scripts/seed.py                            # demo operator, agent and console user; prints the password once
make browser                                      # headless Chromium for web.fetch and its tests
make ci                                           # lint and tests
```

Node 24 LTS (`nvm use`) is needed for the console:

```bash
cd services/core && python -m mandit.devserver    # API on http://127.0.0.1:8000 (reads .local/console-users.yaml)
make console-dev                                  # console on http://localhost:3000; log in with the seeded user
```

Docker is optional for now. Full setup is in [CONTRIBUTING.md §4](CONTRIBUTING.md#4-getting-started).

## Documentation

Three documents, plus the per-team specifications they point to:

| Document | What it covers |
|---|---|
| This README | Overview, status, open questions, vulnerability reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Workflow, branching, PRs, standards, and which docs to update for which change |
| [docs/REFERENCE.md](docs/REFERENCE.md) | Architecture, pipeline, conventions, endpoints, decision model, delivery gates (§15), glossary, error codes, threat model |

Per-team specifications (`docs/modules/`):

| Team | Specification |
|---|---|
| 1: Identity and Mandate | [01-identity-and-mandate.md](docs/modules/01-identity-and-mandate.md) |
| 2: Safety Scanning | [02-safety-scanning.md](docs/modules/02-safety-scanning.md) |
| 3: Grounding and Verification | [03-grounding-and-verification.md](docs/modules/03-grounding-and-verification.md) |
| 4: Policy and Payments | [04-policy-and-payments.md](docs/modules/04-policy-and-payments.md) |
| 5: Evidence and Experience | [05-evidence-and-experience.md](docs/modules/05-evidence-and-experience.md) (includes the ledger event catalogue) |
| 6: Red Team and Evaluation | [06-red-team-and-evaluation.md](docs/modules/06-red-team-and-evaluation.md) (includes the evaluation log) |

## Project Status (as of 2026-12-05, `main` after the live demo (#19), the red-team harness (#21) and the console)

Each module specification has an "Implementation status" section listing every responsibility (R1, R2, …) as Done, Partial or Not started. Summary:

| Team / module | Done | Main gaps |
|---|---|---|
| 1: Identity | Operator and agent registration, KYA challenge and token, RFC 9421 request verification with Redis replay protection, agent status lookups, user signing keys | Key rotation, revocation and directory (R5); agent SDK (R6) |
| 1: Mandates | Signed creation, listing, reads, revocation, expiry, matching (R9), spend reservation (R10), amendment backend (R12), console form (R11); the gateway enforces signed mandates | Console amendment diff; carrying the approved mandate version through payments |
| 2: Gateway and safety | Gateway (8 tools, MCP, REST mirror), site scanner, injection firewall, content classification, risk API, ablation switches, PostgreSQL content store, headless-browser `web.fetch` | `DRIP_PRICING`; gateway calls to checkouts, proposals, decisions and payments are not wired (they return `503`) |
| 3: Grounding | Merchant registry (YAML), signed checkout snapshots with TOCTOU re-fetch | Mock merchant checkout format vs the gateway client (R1); proposals, claims, calculator, Trust Score, abstention, RETRIEVE_MORE source (R4–R12) |
| 4: Policy and payments | Policy (16 hard gates, step-up rules, Trust Score bands), signed decisions, RETRIEVE_MORE loop, confirmation backend, payment tokens, payment orchestrator, mock PSP, idempotency | Confirmation screen built but not reachable until confirmations are wired into the API (R6); reacting to agent and mandate revocation (R11); the spend reservation it calls is not implemented by Mandates |
| 5: Evidence | Event outbox emitter in `common.events`, used by safety, grounding and payments | Everything else: ledger, hash chain, snapshots, verification, replay, explanations, audit dashboard, bundles |
| 6: Red team | Corpus schema; 27 attack and 18 legitimate cases; scripted harness against the real gateway with Wilson-interval metrics and ablations; `redteam-scripted` CI job; first evaluation log entry | Agent mode; coverage (T3, T6, T7, T9 to T13 have no cases); 11 of 27 attack cases are inconclusive until decisions are wired; DEMO-1 to DEMO-8 scripts |
| Console (`apps/console`) | Next.js app: seeded-user login (HttpOnly session cookie), browser signing key, mandate form with review and signing, mandate list, detail and revoke, confirmation screen; `console` CI job | Passkey or OIDC login; confirmations need API wiring; audit views are not connected to the evidence API |

**Biggest gap: end-to-end wiring.** Most modules work and are tested on their own, but no request yet goes agent → gateway → grounding → policy → token → PSP → ledger through the real modules on `main`. Gateway wiring (`gateway/wiring.py`) still uses fixture mandates and has no checkout, proposal, decision or payment adapters.

**Demo.** The live demo (#19) visualises the whole pipeline: `services/mock-merchant` (honest Croma and Reliance, a malicious `fastlaptopdeals`, attack levels L0 to L5) and a two-agent console in `apps/demo-agent` (`make install-demo`, `make demo`; guide in `demo.md`). It calls the real policy, token, firewall and registry code, with stand-ins for identity, mandates and site risk. It is a demonstration aid, not the product console (`apps/console`).

**Suggested next steps, in order:**
1. Mandates: matching (R9) and spend reservation (R10). Then point the gateway at the real mandate registry.
2. Grounding: proposals, claim verification and calculator (R4–R7), so `purchase.propose` can be wired.
3. Wire the gateway to checkouts, proposals, decisions and payments.
4. Evidence ledger: hash chain, verification and explanations (R2, R7, R9) at minimum.
5. Red team: corpus cases for T7, T9, T10 and T13 (the code exists); point the harness at real decisions once step 3 lands.
6. Console: wire confirmations into `mandit.app` so the confirmation screen runs end to end; audit views over the evidence API.

## Open Questions

| ID | Question | Needed by |
|---|---|---|
| OQ-01 | Which cloud provider and hosting budget will the demo use? | G4 |
| OQ-02 | What is the p95 latency target for automated decisions? | G1 |
| OQ-03 | What are the evidence retention period and deletion policy? | G4 |
| OQ-04 | Server-issued draft mandate IDs or client-generated ULIDs? | G1 |
| OQ-05 | Confirm metric targets (≥ 95% block rate, < 5% false blocks, ≥ 95% verification accuracy) | G1 |
| OQ-06 | Which LLM and agent framework will the demo agent use? (The live demo uses Gemini through `google-genai`; not yet decided.) | G2 |

## Contributing

All pull requests target the **`main`** branch. Branch names follow `<type>/<module>/<short-description>` (for example `feature/mandates/matching-function`), and every pull request declares which other modules it affects, or states "No". See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Mandit OS uses synthetic data and simulated rails only; never deploy it with real payments, card data or personal data.

**Do not report vulnerabilities in public issues or PRs.** Use GitHub Private Vulnerability Reporting (Security tab), or message the technical lead or the Team 6 lead. Include the affected module/commit, the safety invariant violated ([REFERENCE §2.2](docs/REFERENCE.md#22-safety-invariants-frozen-at-the-week-2-gate)), reproduction steps using synthetic fixtures, and the impact. Targets: acknowledgement in 2 working days, triage in 5, fix for a violated invariant before the next gate. Fixes go on a `security/<module>/<description>` branch and add a red-team corpus case.

Never commit keys, tokens or `.env` files (the `gitleaks` hook and CI enforce this); if one leaks, rotate it immediately and report it. Attack techniques in `redteam/` are for testing this project only.

## Code of Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Licence

Licensed under the [Apache License 2.0](LICENSE).
