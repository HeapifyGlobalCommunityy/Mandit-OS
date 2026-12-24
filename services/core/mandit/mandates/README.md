# mandates

R8 implements signed first-version creation, owner listing, authorized reads and revocation. The local devserver mounts `api.router`. Override `api.get_caller` with authenticated console/service/verified-agent identity and `api.get_registry` with `MandateRegistry(async_sessionmaker, merchant_directory)`. Missing wiring denies access. Never derive `Caller` from unsigned headers. Identity holds shared PostgreSQL locks on the signing key and agent records; merchant domains come from Grounding. Registry writes and their outbox events commit together. Migration 0008 stores the revocation timestamp for idempotent retries. Matching, reservations and amendments are separate responsibilities.

Read and list responses reflect expiry immediately. For durable expiry transitions, run `python -m mandit.mandates.expiry` from `services/core` with `DATABASE_URL` set to the async-compatible PostgreSQL URL. Schedule it in deployment: each invocation processes at most 100 due active mandates, skips locked rows, and commits the status and `MANDATE_EXPIRED` together. Re-running it does not duplicate events. The event timestamp is the signed expiration time, not the time the worker ran.

## Status (2026-12-04)

| Piece | Status |
|---|---|
| Signed v1 creation, owner listing, authorized reads, revocation, expiry worker (R8) | Implemented (PR #17) |
| Gateway uses this registry | **Not yet**: the gateway still reads `FixtureMandates` (`gateway/wiring.py`) |
| Matching with coded reasons (R9) | Implemented (`matching.py`, `MandateRegistry.match`, `POST /v1/mandates/{id}/match`) |
| Spend reservation `reserve_spend` / `commit_spend` / `release_spend` (R10) | Implemented (`MandateRegistry.reserve_spend`, `commit_spend`, `release_spend`, `get_reservation`, `assert_usable`) |
| Amendment through `supersedes` (R12) | Not started |
| Console mandate form (R11) | Not started (no console app) |

