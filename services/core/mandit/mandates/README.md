# mandates

R8 implements signed first-version creation, owner listing, authorized reads and revocation. The local devserver mounts `api.router`. Override `api.get_caller` with authenticated console/service/verified-agent identity and `api.get_registry` with `MandateRegistry(async_sessionmaker, merchant_directory)`. Missing wiring denies access. Never derive `Caller` from unsigned headers. Identity holds shared PostgreSQL locks on the signing key and agent records; merchant domains come from Grounding. Registry writes and their outbox events commit together. Migration 0008 stores the revocation timestamp for idempotent retries. Matching, reservations and amendments are separate responsibilities.

Read and list responses reflect expiry immediately. For durable expiry transitions, run `python -m mandit.mandates.expiry` from `services/core` with `DATABASE_URL` set to the async-compatible PostgreSQL URL. Schedule it in deployment: each invocation processes at most 100 due active mandates, skips locked rows, and commits the status and `MANDATE_EXPIRED` together. Re-running it does not duplicate events. The event timestamp is the signed expiration time, not the time the worker ran.

## Signed amendments

Use `POST /v1/mandates` for both creation and amendment. Read the latest signed fields, omit server metadata, update the terms, increment `version`, set `supersedes` to `<mandate_id>:<previous version>`, generate a fresh nonce and sign the full replacement. For example, version 2 of `man_01JD3Z0000LAPTOP60K0000000` references `man_01JD3Z0000LAPTOP60K0000000:1`. Do not resubmit the old signature. See module 01 section 7.2.

`GET /v1/mandates/{id}?version=1` is an audit read for the owner or a verified service. It returns that stored document with its lifecycle metadata, not a historical balance. Ordinary reads, listing, matching and revocation use the latest version, including terminal versions.

`reserve_spend(..., mandate_version=...)` records the version approved by the decision. The low-level API retains its v1 default for legacy callers, but payment execution requires an explicit frozen binding. See the [token worker](../tokens/README.md#version-binding-and-invalidation) for outstanding token cleanup. The console amendment diff remains separate.

## Status

| Piece | Status |
|---|---|
| Signed v1 creation, owner listing, authorized reads, revocation, expiry worker (R8) | Implemented (PR #17) |
| Gateway uses this registry | `GatewayMandateProvider` verifies current consent on every call and pins the transaction version. Unsigned fixtures require explicit test/demo configuration. |
| Matching with coded reasons (R9) | Implemented (`matching.py`, `MandateRegistry.match`, `POST /v1/mandates/{id}/match`) |
| Spend reservation `reserve_spend` / `commit_spend` / `release_spend` (R10) | Implemented (`MandateRegistry.reserve_spend`, `commit_spend`, `release_spend`, `get_reservation`, `assert_usable`) |
| Amendment through `supersedes` (R12) | Signed backend and audit reads implemented; console UI pending |
| Console mandate form (R11) | Not started (no console app) |

