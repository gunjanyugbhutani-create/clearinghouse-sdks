# Clearinghouse SDKs

MIT-licensed TypeScript/ESM and Python clients for the Clearinghouse v3 sidecar. Both SDKs have zero runtime dependencies and support tool calls, deferred approvals, trajectory operations, health checks, and ledger verification.

The sidecar runs separately. These examples assume a local instance at `http://127.0.0.1:8787` and an existing signed mandate when the operator requires one. Package-registry publication is separate from this repository.

TypeScript and ESM require Node.js 22 or newer. From your application's directory, install the local checkout.

```bash
npm install /path/to/clearinghouse-sdks/typescript
```

```typescript
import { ClearinghouseClient, isQueuedAck } from "@clearinghouse/sdk";

const client = new ClearinghouseClient({
  gatewayUrl: "http://127.0.0.1:8787",
  mandateToken: process.env.CH_MANDATE_JSON,
});

console.log(await client.health());
const result = await client.callTool({
  name: "send_email",
  arguments: { to: "ops@example.com", subject: "Hello" },
});
if (isQueuedAck(result)) {
  console.log("Awaiting approval", result.idempotency_key);
}
```

Python requires Python 3.11 or newer. Install the Python package from the local checkout.

```bash
python -m pip install /path/to/clearinghouse-sdks/python
```

```python
import os
from clearinghouse import ClearinghouseClient, is_queued_ack

client = ClearinghouseClient(
    "http://127.0.0.1:8787",
    mandate_token=os.environ.get("CH_MANDATE_JSON"),
)

print(client.health())
result = client.call_tool(
    "send_email", {"to": "ops@example.com", "subject": "Hello"}
)
if is_queued_ack(result):
    print("Awaiting approval", result["idempotency_key"])
```

Set `adminToken` in TypeScript or `admin_token` in Python when using approval and other admin methods. Approval remains an explicit operator action. TypeScript includes Ed25519 signing helpers. Python delegates signing to the sidecar CLI or an external implementation to keep its runtime dependency-free.

Run the unit tests from the repository root.

```bash
node --test typescript/test/sdk.test.js
cd python
python -m unittest discover -s tests -v
```

Ubuntu CI also checks the TypeScript declarations, ESLint rules, Python types, and Ruff rules. Its analysis tools are development-only dependencies. See [LICENSE](LICENSE) for the MIT terms.
