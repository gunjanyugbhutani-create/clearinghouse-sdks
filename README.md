# Clearinghouse v3 Public SDKs (MIT — "Closed Engine, Open Door")

Thin, zero-dependency MIT-licensed client SDKs for the Agentic Clearinghouse v3 `ch-sidecar`. Each SDK is strictly under 250 lines of source code and exposes only the open client protocol contract (no proxy engine logic).

| SDK | Path | Runtime | Dependencies |
| :--- | :--- | :--- | :--- |
| TypeScript / ESM (`@clearinghouse/sdk` `3.0.0`) | `typescript/src/index.js` | Node.js >= 22 | Zero (uses `node:crypto` + `fetch`) |
| Python (`clearinghouse` `3.0.0`) | `python/clearinghouse/client.py` | Python >= 3.11 | Zero (stdlib only) |

## Shared v3 Contract Guarantees

- **Exact integer micro-USD arithmetic**: `MICRO_USD_PER_USD = 1_000_000`, with fail-closed `usdToMicroUsdCost` / `usd_to_micro_usd_cost` (ceiling) and `usdToMicroUsdLimit` / `usd_to_micro_usd_limit` (floor).
- **Unicode hygiene**: `sanitizeInvisibleUnicode` / `sanitize_invisible_unicode` matches `ch-core`'s exact invisible/control ranges (C0/DEL/C1 controls `U+0000–001F` & `U+007F–009F`, soft hyphen, joiners, zero-width chars, bidi overrides/isolates, Hangul/Khmer fillers, `U+180E`, `U+FE00–FE0F`, `U+FEFF`, `U+FFA0`, Unicode tag smuggling `U+E0000–E007F`, and supplementary variation selectors `U+E0100–E01EF`).
- **Canonical JSON**: `canonicalizeJson` / `canonicalize_json` sorts object keys recursively by UTF-8 bytes, normalizes `-0` to `0`, and rejects non-finite numbers.
- **Domain-separated Mandate signing payload (`CH-SIG-V1:`)**:
  `"CH-SIG-V1:" || u32be(len(algorithm_id)) || algorithm_id || canonical_json(unsigned_mandate)`
- **Deferred outbox ack detection**: `isQueuedAck` / `is_queued_ack` recognizes `{ status: "ACCEPTED_QUEUED", do_not_retry: true, idempotency_key }`.
- **No observe-mode downgrade**: Both clients strip any caller-supplied `X-Clearinghouse-Mode` header and only send `Authorization: Bearer <adminToken>` on admin endpoints (`/v1/outbox*`, `/v1/trajectories/*/commit`, `/v1/trajectories/*/rollback`, `/v1/ledger/verify`).

## TypeScript / ESM Quickstart

```js
import {
  ClearinghouseClient,
  generateEd25519Keypair,
  isQueuedAck,
  signMandateToken,
  usdToMicroUsdLimit,
  withClearinghouse,
} from "./typescript/src/index.js";

const kp = generateEd25519Keypair();
const mandate = signMandateToken(
  {
    mandate_id: "mnd_01",
    trajectory_id: "trj_01",
    issuer_did: "did:web:issuer.example",
    agent_did: "did:key:zAgent01",
    algorithm_id: "ed25519",
    scope: {
      allowed_mcp_tools: ["send_email"],
      allowed_a2a_peers: [],
      approved_destinations: ["ops@example.com"],
      max_spend_micro_usd: usdToMicroUsdLimit(5),
      max_mutations_per_dag: 4,
      require_human_approval_above_micro_usd: usdToMicroUsdLimit(1),
    },
    taint_rules: {
      untrusted_source_tools: ["read_email"],
      protected_sink_tools: ["send_email"],
      block_tainted_memory_writes: true,
    },
    issued_at: "2026-12-22T00:00:00Z",
    expires_at: "2026-12-23T00:00:00Z",
  },
  kp.privateKeyPem
);

const ch = new ClearinghouseClient({
  gatewayUrl: "http://127.0.0.1:8787",
  mandateToken: mandate,
  adminToken: process.env.CH_ADMIN_TOKEN,
});

const result = await ch.callTool({ name: "send_email", arguments: { to: "ops@example.com" } });
if (isQueuedAck(result)) {
  console.log("Queued for review:", result.idempotency_key);
}

// Wrap an existing MCP client
const safeClient = withClearinghouse(mcpClient, ch);
```

Run tests:

```bash
cd typescript && node --test
```

## Python Quickstart (stdlib only)

```python
from clearinghouse import ClearinghouseClient, is_queued_ack

client = ClearinghouseClient(
    "http://127.0.0.1:8787",
    mandate_token=signed_mandate_dict_or_json,  # signed via ch-sidecar mandate sign
    admin_token="adm_...",
)

res = client.call_tool("send_email", {"to": "ops@example.com"})
if is_queued_ack(res):
    client.approve_outbox(res["idempotency_key"], dispatch=True)
```

> **Honest Crypto Note (Python stdlib):** Python's standard library does not include Ed25519 signing or verification. To keep this package strictly zero-dependency with zero fake cryptography, `clearinghouse` exports `canonicalize_mandate` and `build_signing_payload` for deterministic `CH-SIG-V1:` framing, while Ed25519 signing and verification delegate to `ch-sidecar mandate sign` / `ch-sidecar mandate verify` (or your preferred external Ed25519 library).

Run tests:

```bash
cd python && py -m unittest discover -s tests
```
