# gateway

Design note. Spec: [docs/modules/02-safety-scanning.md](../../../../docs/modules/02-safety-scanning.md) §5.

| File | Purpose |
|---|---|
| `interface.py` | Published: tool names, scopes and rate limits (§5.2) |
| `schemas.py` | Strict argument models per tool (`extra="forbid"`, no type coercion) |
| `service.py` | `Gateway`: the §5.1 pipeline, the eight tool handlers, untrusted wrapping (§5.4) |
| `ports.py` | Protocols for what the gateway needs from Teams 1, 3, 4 and 5 |
| `adapters.py` | HTTP merchant client, guarded page fetcher, Phase 1 stand-ins |
| `mandate_adapter.py` | Signed mandate registry lookup using the verified agent and key |
| `browser.py` | `BrowserPageFetcher`: headless Chromium behind the guarded fetcher (`MANDIT_BROWSER_FETCH=on`) |
| `wiring.py` | `build_gateway(profile)`; refuses `cloud` |
| `api.py` | `POST /mcp` (MCP, streamable HTTP, JSON responses) and `POST /v1/gateway/tools/{tool}` |

## Pipeline

Order per §5.1: verify request → resolve `Mandit-Transaction-ID` (must belong to the agent and be
`OPEN`) → mandate usable → scope → argument schema → personal data in `query`/`url` → egress →
rate limit → handler → `tool_calls` record and `TOOL_CALL_RECEIVED`/`TOOL_CALL_DENIED` → wrap.
`transaction.open` has no transaction yet, so it runs scope and schema before the mandate check.

Decisions:

- Request-level failures are HTTP errors with the §7.6 envelope (`details.reason_class` added).
  Decisions are not errors: BLOCK is `200` with `status: BLOCKED`. Over MCP, a denial is a tool
  result with `isError: true` and a `DENIED` envelope; authentication failures stay HTTP `401/403`.
- `SCOPE_DENIED` (as in §5.1) is used for missing scopes, not `TOOL_NOT_IN_SCOPE`.
- Unknown and foreign transactions and proposals answer the same `404`, so IDs cannot be probed.
- Merchant API answers are scanned as `MERCHANT_API` content attributed to the merchant's first
  registry domain (the transport host is `localhost` in Compose). Only known product fields of the
  right type are returned; a product without sku, title, `price_minor` and currency is dropped.
- `merchant.search` without `merchant_id` skips allowlisted merchants that are not `VERIFIED`;
  naming one is `EGRESS_DENIED`.
- `web.fetch` checks the URL for personal data and checks the allowlist before DNS on every
  redirect hop (at most 3), resolves through the safety
  egress guard and connects to the vetted address (no DNS rebinding); 5 MB and 10 s limits. Plain
  HTTP is refused in `cloud`. Attack domains from `fixtures/local.yaml` are fetchable in `test`
  and `demo` only with fixture mandates, so attack pages can reach the scanners.
- `X-Mandit-Ablation` is forwarded to `SafetyService.inspect` in `test` and `demo`; elsewhere it is
  `403 ABLATION_NOT_PERMITTED`. Hidden text is never returned, with or without detectors.
- `purchase.request_execution` sends `Idempotency-Key = sha256(proposal_id)`; the response holds
  only `payment_id` and status (INV-09).
- `/mcp` refuses requests that carry an `Origin` header (browsers; DNS-rebinding defence), has no
  SSE stream (`GET` is 405) and does not accept JSON-RPC batches.

## Mandate authorization

`MANDIT_MANDATE_STORE=postgres` (default) uses `DATABASE_URL` and the signed mandate registry.
The gateway reads the current mandate on every REST and MCP tool call. It checks the verified
agent and key, lifecycle and validity window, and uses the signed merchant and domain lists.
Every fetch and redirect requires an exact host match; subdomains must be listed separately.
`transaction.open` pins the owner and version. After amendment, an old transaction receives
`MANDATE_SUPERSEDED` (REST 410); open a new transaction to use the new terms. An unavailable
registry returns `DEPENDENCY_UNAVAILABLE` (REST 503), never an unsigned fallback. The application
owns the database pool and closes it on shutdown. Direct callers of `build_gateway` must call
`await gateway.aclose()` when finished.

This is a per-request check, not a spend reservation. Payment execution must still reserve
against the version approved by policy. The gateway does not issue or amend signed mandates.

## Phase 1 gaps

| Gap | Stand-in (local, test, demo only) | Owner |
|---|---|---|
| Transactions | In memory; the stand-in emits `TRANSACTION_OPENED` | Team 5 |
| Checkout snapshots, proposals, verification | 503 `DEPENDENCY_UNAVAILABLE`; without a snapshot store, checkout stops before contacting the merchant. Checkout snapshots exist (PR #14) and can be wired; proposals and verification do not exist yet. | Team 3 |
| Decisions, payments | 503 `DEPENDENCY_UNAVAILABLE`. Both services exist on `main`; not wired here yet. | Team 4 |
| Mock merchant service | `HttpMerchantClient` speaks modules/03 §4. The service is not on `main` (one exists on the unmerged branch `feature/demo/live-agent-console`). No `Service` JWT sent | Team 3 |
| `tool_calls` table, Redis rate limit, ledger outbox | In memory | Team 2 |

## Local run

```bash
cd services/core
export MANDIT_PROFILE=demo
export MANDIT_MANDATE_STORE=fixture
python -m mandit.devserver
```

Configure the issuer public key, PostgreSQL and Redis as described in the [identity guide](../identity/README.md#gateway-request-authentication-r4).
After registering the demo agent, set `MANDIT_DEMO_AGENT_ID` to its returned `agt_...` ID and restart the server. Only that agent owns `man_demo_laptop60k`; leaving the variable unset disables the demo mandate.
Both REST and MCP clients must sign every request, including `Mandit-Transaction-ID` once a transaction is open.
- With `MANDIT_BROWSER_FETCH=on`, `web.fetch` renders the page in headless Chromium (`make browser`
  downloads it; `MANDIT_BROWSER_CHANNEL=chrome` uses an installed Chrome). The browser never
  touches the network itself: every request is served by `GuardedPageFetcher` (allowlist and
  egress guard per URL), non-GET requests are aborted, its own DNS is off, it points at a dead
  proxy, and WebSockets and WebRTC are refused. Fresh profile per fetch; 20 s, 60 requests and
  5 MB per page. The rendered DOM is what gets scanned and hashed; `source_sha256` keeps the hash
  of the bytes the server sent.

