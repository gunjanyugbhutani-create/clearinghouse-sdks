# Clearinghouse TypeScript SDK

Node.js 22+ ESM client with TypeScript declarations and zero runtime dependencies.

```typescript
import { ClearinghouseClient } from "@clearinghouse/sdk";

const client = new ClearinghouseClient({ gatewayUrl: "http://127.0.0.1:8787" });
console.log(await client.health());
```

Pass an existing signed mandate through `mandateToken` when the sidecar requires one. Operator approval and admin methods require `adminToken`. See the repository README for tool-call examples and the included LICENSE for MIT terms.
