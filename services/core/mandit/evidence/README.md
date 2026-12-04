# evidence

Local design notes for this module. Spec: see docs/modules/.

## Status (2026-12-04)

Not started. The files in this package are placeholders. What exists elsewhere: `common.events.emit` and the `event_outbox` table, which safety, grounding and payments already write to, and migration 0005, which creates `transactions`, `ledger_events`, `ledger_payloads`, `snapshots` and `replays`. The minimum for the demo is the hash-chained ledger with an outbox relay (R2, R4), chain verification (R7) and template explanations (R9). Full status: [module 05 §2.1](../../../../docs/modules/05-evidence-and-experience.md#21-implementation-status-as-of-2026-12-04-main-after-pr-17).
