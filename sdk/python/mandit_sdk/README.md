# mandit_sdk

Python SDK for Mandit OS agents (`docs/modules/01-identity-and-mandate.md` R6, section 5.4).

## Usage

```python
from mandit_sdk import Ed25519Signer, ManditClient

signer = Ed25519Signer.from_pem_file("/run/secrets/agent_key.pem", key_id="akey_...")
async with ManditClient(
    base_url="http://localhost:8000",
    agent_id="agt_...",
    signer=signer,
) as client:
    await client.authenticate()
    txn = await client.open_transaction(mandate_id="man_...")
    results = await client.tool("merchant.search", {"query": "gaming laptop"})
```

If `key_id` is omitted on the signer and client, `authenticate()` resolves it once from
`GET /.well-known/mandit/agents/{agent_id}.jwks` using the signer's public key.

Every outgoing request receives:

- `Authorization: KYA <jwt>` (auto-refreshed at 80% of lifetime; reads also retry once on `KYA_TOKEN_EXPIRED`)
- `Content-Digest: sha-256=:...:` over the raw request body
- `Signature-Input` and `Signature` (Ed25519 RFC 9421 over `@method`, `@target-uri`, `content-digest`,
  `authorization`, and `mandit-transaction-id` / `x-mandit-ablation` when present)
- Fresh 128-bit `nonce` per attempt
- `Idempotency-Key` on mutating calls. The SDK never retries writes automatically. If a response is lost, check the outcome before resubmitting.

Pass only paths starting with a single `/` to `request()`. Signed requests do not follow redirects.

Private keys, KYA tokens, and signatures are omitted from `__repr__` and never logged.
