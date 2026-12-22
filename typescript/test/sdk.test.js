import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  MICRO_USD_PER_USD,
  ClearinghouseClient,
  ClearinghouseError,
  buildSigningPayload,
  canonicalizeJson,
  canonicalizeMandate,
  generateEd25519Keypair,
  isQueuedAck,
  sanitizeInvisibleUnicode,
  signMandateToken,
  usdToMicroUsdCost,
  usdToMicroUsdLimit,
  verifyMandateToken,
  withClearinghouse,
} from "../src/index.js";

function sampleMandate(overrides = {}) {
  return {
    mandate_id: "mnd_01",
    trajectory_id: "trj_01",
    issuer_did: "did:web:issuer.example",
    agent_did: "did:key:zAgent01",
    algorithm_id: "ed25519",
    scope: {
      allowed_mcp_tools: ["read_order", "refund_order"],
      allowed_a2a_peers: [],
      approved_destinations: ["billing@example.com"],
      max_spend_micro_usd: 5_000_000,
      max_mutations_per_dag: 4,
      require_human_approval_above_micro_usd: 1_000_000,
    },
    taint_rules: {
      untrusted_source_tools: ["read_email"],
      protected_sink_tools: ["send_email"],
      block_tainted_memory_writes: true,
    },
    issued_at: "2026-12-22T00:00:00.000Z",
    expires_at: "2026-12-23T00:00:00.000Z",
    ...overrides,
  };
}

function mockFetch(routes) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? "GET", headers: init.headers ?? {}, body: init.body });
    const handler = routes(url, init);
    const { status = 200, body = "" } = handler;
    const text = typeof body === "string" ? body : JSON.stringify(body);
    return { ok: status >= 200 && status < 300, status, text: async () => text };
  };
  return { calls, fetchImpl };
}

test("micro-USD helpers round fail-closed with exact decimal arithmetic", () => {
  assert.equal(MICRO_USD_PER_USD, 1_000_000);
  assert.equal(usdToMicroUsdCost(0), 0);
  assert.equal(usdToMicroUsdCost(-0), 0);
  assert.equal(usdToMicroUsdCost(0.14), 140_000);
  assert.equal(usdToMicroUsdLimit(0.29), 290_000);
  assert.equal(usdToMicroUsdCost(1.0000001), 1_000_001);
  assert.equal(usdToMicroUsdLimit(1.0000009), 1_000_000);
  assert.equal(usdToMicroUsdCost(1e-7), 1);
  assert.equal(usdToMicroUsdLimit(1e-7), 0);
  assert.equal(usdToMicroUsdCost(1.5e-6), 2);
  assert.equal(usdToMicroUsdLimit(1.5e-6), 1);
  assert.throws(() => usdToMicroUsdCost(-0.01), RangeError);
  assert.throws(() => usdToMicroUsdLimit(Number.NaN), RangeError);
  assert.throws(() => usdToMicroUsdCost(Number.POSITIVE_INFINITY), RangeError);
  assert.throws(() => usdToMicroUsdCost(1e10), RangeError);
});

test("sanitizeInvisibleUnicode matches ch-core control, bidi, tag, and variation-selector ranges", () => {
  const dirty =
    "ok\u0000\u0007\u0009\u000A\u000D\u001F\u007F\u009F\u00AD\u034F\u061C\u115F\u17B4\u180E\u200B\u200F\u202E\u2060\u2066\u3164\uFE0F\uFEFF\uFFA0\u{E0041}\u{E0100}!";
  assert.equal(sanitizeInvisibleUnicode(dirty), "ok!");
  assert.throws(() => sanitizeInvisibleUnicode(123), TypeError);
});

test("canonicalizeJson sorts keys by UTF-8 bytes, normalizes -0, rejects non-finite", () => {
  assert.equal(canonicalizeJson({ b: 2, a: 1, z: -0, u: undefined }), '{"a":1,"b":2,"z":0}');
  assert.equal(canonicalizeJson({ "\u{1F600}": 1, "\uE000": 2, a: 3 }), '{"a":3,"\uE000":2,"\u{1F600}":1}');
  assert.equal(canonicalizeJson([{ y: 1, x: 2 }]), '[{"x":2,"y":1}]');
  assert.throws(() => canonicalizeJson(Number.NaN), TypeError);
  assert.throws(() => canonicalizeJson(Number.POSITIVE_INFINITY), TypeError);
});

test("Ed25519 mandate sign/verify enforces domain separation, lowercase hex, and time window", () => {
  const kp = generateEd25519Keypair();
  const unsigned = sampleMandate();
  const signed = signMandateToken(unsigned, kp.privateKeyPem);

  assert.match(signed.signature_hex, /^[0-9a-f]{128}$/);
  assert.equal(signed.issued_at, "2026-12-22T00:00:00Z");
  assert.equal(signed.expires_at, "2026-12-23T00:00:00Z");
  assert.deepEqual(signed.scope.allowed_mcp_tools, ["read_order", "refund_order"]);
  assert.deepEqual(signed.scope.allowed_a2a_peers, []);
  assert.equal(signed.scope.max_spend_micro_usd, 5_000_000);
  const aliasSigned = signMandateToken(sampleMandate({ scope: { allowed_tools: ["read_order"], max_spend_micro_usd: 100 } }), kp.privateKeyPem);
  assert.deepEqual(aliasSigned.scope.allowed_mcp_tools, ["read_order"]);
  assert.equal(signed.taint_rules.block_tainted_memory_writes, true);
  assert.ok(!canonicalizeMandate(signed).includes("signature_hex"));

  const payload = buildSigningPayload(signed);
  assert.equal(payload.subarray(0, 10).toString("ascii"), "CH-SIG-V1:");
  assert.equal(payload.readUInt32BE(10), 7);
  assert.equal(payload.subarray(14, 21).toString("ascii"), "ed25519");
  assert.equal(payload.subarray(21).toString("utf8"), canonicalizeMandate(signed));

  const validNow = "2026-12-22T12:00:00Z";
  assert.equal(verifyMandateToken(signed, kp.publicKeyHex, { now: validNow }), true);
  assert.equal(verifyMandateToken(signed, kp.publicKeyPem, { now: "2026-12-22T00:00:00Z" }), true);
  assert.equal(verifyMandateToken(signed, kp.publicKeyDer, { now: validNow, expectedTrajectoryId: "trj_01" }), true);

  // Reject uppercase signature, wrong domain (bare JSON), tamper, not-yet-valid, expired, wrong trajectory/alg
  assert.equal(verifyMandateToken({ ...signed, signature_hex: signed.signature_hex.toUpperCase() }, kp.publicKeyHex, { now: validNow }), false);
  const bareSig = crypto.sign(null, Buffer.from(canonicalizeMandate(unsigned), "utf8"), kp.privateKey).toString("hex");
  assert.equal(verifyMandateToken({ ...signed, signature_hex: bareSig }, kp.publicKeyHex, { now: validNow }), false);
  assert.equal(verifyMandateToken({ ...signed, scope: { ...signed.scope, max_spend_micro_usd: 9_000_000 } }, kp.publicKeyHex, { now: validNow }), false);
  assert.equal(verifyMandateToken(signed, kp.publicKeyHex, { now: "2026-12-21T23:59:59Z" }), false);
  assert.equal(verifyMandateToken(signed, kp.publicKeyHex, { now: "2026-12-23T00:00:00Z" }), false);
  assert.equal(verifyMandateToken(signed, kp.publicKeyHex, { now: validNow, expectedTrajectoryId: "trj_other" }), false);
  assert.equal(verifyMandateToken({ ...signed, algorithm_id: "other" }, kp.publicKeyHex, { now: validNow }), false);
});

test("isQueuedAck strictly matches DeferredOutboxAck contract", () => {
  assert.equal(isQueuedAck({ status: "ACCEPTED_QUEUED", do_not_retry: true, idempotency_key: "idem_1" }), true);
  assert.equal(isQueuedAck({ status: "ACCEPTED_QUEUED", do_not_retry: false, idempotency_key: "idem_1" }), false);
  assert.equal(isQueuedAck({ status: "ACCEPTED_QUEUED", do_not_retry: true, idempotency_key: "" }), false);
  assert.equal(isQueuedAck({ status: "OK", do_not_retry: true, idempotency_key: "idem_1" }), false);
  assert.equal(isQueuedAck(null), false);
});

test("ClearinghouseClient calls v3 sidecar endpoints with required headers and bearer auth", async () => {
  const kp = generateEd25519Keypair();
  const mandate = signMandateToken(sampleMandate(), kp.privateKeyPem);
  const { calls, fetchImpl } = mockFetch((url) => {
    if (url.endsWith("/mcp")) return { body: { jsonrpc: "2.0", id: 1, result: { status: "ACCEPTED_QUEUED", do_not_retry: true, idempotency_key: "k1" } } };
    if (url.endsWith("/metrics")) return { body: "ch_requests_total 7\n" };
    return { body: { ok: true } };
  });

  const client = new ClearinghouseClient({
    gatewayUrl: "http://127.0.0.1:8787/",
    mandateToken: mandate,
    adminToken: "adm_secret",
    headers: { "X-Clearinghouse-Mode": "observe", "X-Custom": "1" },
    fetchImpl,
  });

  const res = await client.callTool({ name: "send_email", arguments: { to: "a@b.co" }, _meta: { progressToken: "p1", evil: true } });
  assert.equal(isQueuedAck(res), true);
  assert.equal(calls[0].headers["Mcp-Method"], "tools/call");
  assert.equal(calls[0].headers["Mcp-Name"], "send_email");
  assert.equal(calls[0].headers["X-Trajectory-ID"], "trj_01");
  assert.equal(calls[0].headers["X-Agent-Mandate"], JSON.stringify(JSON.parse(canonicalizeJson({ ...mandate }))));
  assert.equal(calls[0].headers["X-Clearinghouse-Mode"], undefined);
  assert.equal(calls[0].headers.Authorization, undefined);
  assert.deepEqual(JSON.parse(calls[0].body).params._meta, { progressToken: "p1" });

  await client.listOutbox("pending review");
  await client.approveOutbox("k/1", true);
  await client.rejectOutbox("k 2");
  await client.commitTrajectory();
  await client.rollbackTrajectory("trj_99");
  await client.verifyLedger();
  await client.health();
  assert.equal(await client.metrics(), "ch_requests_total 7\n");

  assert.equal(calls[1].url, "http://127.0.0.1:8787/v1/outbox?status=pending%20review");
  assert.equal(calls[1].headers.Authorization, "Bearer adm_secret");
  assert.equal(calls[2].url, "http://127.0.0.1:8787/v1/outbox/k%2F1/approve");
  assert.deepEqual(JSON.parse(calls[2].body), { dispatch: true });
  assert.equal(calls[3].url, "http://127.0.0.1:8787/v1/outbox/k%202/reject");
  assert.equal(calls[4].url, "http://127.0.0.1:8787/v1/trajectories/trj_01/commit");
  assert.equal(calls[5].url, "http://127.0.0.1:8787/v1/trajectories/trj_99/rollback");
  assert.equal(calls[6].url, "http://127.0.0.1:8787/v1/ledger/verify");
  assert.equal(calls[7].url, "http://127.0.0.1:8787/healthz");
  assert.equal(calls[7].headers.Authorization, undefined);

  const wrapped = withClearinghouse({ ping: () => "pong", callTool: () => "direct" }, client);
  assert.equal(wrapped.ping(), "pong");
  assert.equal(wrapped.clearinghouse, client);
  assert.equal(isQueuedAck(await wrapped.callTool({ name: "send_email" })), true);
});

test("ClearinghouseClient raises ClearinghouseError for HTTP and JSON-RPC errors", async () => {
  const { fetchImpl } = mockFetch((url) =>
    url.endsWith("/mcp")
      ? { body: { jsonrpc: "2.0", id: 1, error: { code: -32001, message: "denied" } } }
      : { status: 403, body: { error: { code: "TAINT_VIOLATION", message: "blocked" } } }
  );
  const client = new ClearinghouseClient({ fetchImpl, adminToken: "bad" });
  await assert.rejects(() => client.verifyLedger(), (err) => err instanceof ClearinghouseError && err.status === 403 && err.code === "TAINT_VIOLATION");
  await assert.rejects(() => client.callTool({ name: "send_email" }), (err) => err instanceof ClearinghouseError && err.code === "-32001");
  await assert.rejects(() => client.commitTrajectory(), ClearinghouseError);
});
