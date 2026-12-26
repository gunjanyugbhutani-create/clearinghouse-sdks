import { ClearinghouseClient, isQueuedAck, type CallToolParams } from "../src/index.js";

const client = new ClearinghouseClient({ gatewayUrl: "http://127.0.0.1:8787" });
const params: CallToolParams = { name: "send_email", arguments: { to: "ops@example.com" } };
const response: Promise<unknown> = client.callTool(params);
void response.then((result) => {
  if (isQueuedAck(result)) {
    const key: string = result.idempotency_key;
    void key;
  }
});

// @ts-expect-error Tool calls must provide a name.
const invalid: CallToolParams = { arguments: {} };
void invalid;
