import crypto from "node:crypto";

export const MICRO_USD_PER_USD = 1_000_000;
const SIG_DOMAIN = Buffer.from("CH-SIG-V1:", "ascii");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ALLOWED_META_KEYS = new Set([
  "progressToken", "traceparent", "io.modelcontextprotocol/protocolVersion",
  "io.modelcontextprotocol/clientInfo", "io.modelcontextprotocol/clientCapabilities",
]);
const LOWER_HEX_SIG_RE = /^[0-9a-f]{128}$/;
const INVISIBLE_UNICODE_RE =
  /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

export class ClearinghouseError extends Error {
  constructor(message, { status = 0, code = "CLEARINGHOUSE_ERROR", body = null } = {}) {
    super(message);
    this.name = "ClearinghouseError";
    Object.assign(this, { status, code, body });
  }
}

function usdToMicroUsd(usd, roundUp) {
  if (typeof usd !== "number" || !Number.isFinite(usd) || usd < 0) throw new RangeError("USD amount must be a finite non-negative number");
  if (usd === 0) return 0;
  const match = usd.toString().match(/^(\d+)(?:\.(\d+))?(?:e([+-]?\d+))?$/i);
  if (!match) throw new RangeError(`Invalid USD amount: ${usd}`);
  const [, whole, frac = "", expStr = "0"] = match;
  const digits = BigInt(whole + frac);
  const shift = Number(expStr) - frac.length + 6;
  const micro = shift >= 0
    ? digits * 10n ** BigInt(shift)
    : (() => { const d = 10n ** BigInt(-shift); return digits / d + (roundUp && digits % d !== 0n ? 1n : 0n); })();
  if (micro > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("USD amount exceeds safe micro-USD integer range");
  return Number(micro);
}

export const usdToMicroUsdCost = (usd) => usdToMicroUsd(usd, true);
export const usdToMicroUsdLimit = (usd) => usdToMicroUsd(usd, false);

export function sanitizeInvisibleUnicode(str) {
  if (typeof str !== "string") throw new TypeError("Expected a string");
  return str.replace(INVISIBLE_UNICODE_RE, "");
}

export function canonicalizeJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("JSON numbers must be finite");
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalizeJson).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined)
      .sort((a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(",")}}`;
  }
  throw new TypeError(`Unsupported value in canonical JSON: ${typeof value}`);
}

export function normalizeRfc3339Utc(timestamp) {
  const parsed = timestamp instanceof Date ? timestamp : new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) throw new TypeError(`Invalid RFC-3339 timestamp: ${timestamp}`);
  return parsed.toISOString().replace(/\.000Z$/, "Z");
}

function nonNegInt(value, field) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new RangeError(`${field} must be a non-negative safe integer`);
  return value;
}

function requireStr(value, field) {
  if (typeof value !== "string" || value.length === 0) throw new TypeError(`${field} must be a non-empty string`);
  return value;
}

function normalizeUnsignedMandate(mandate) {
  if (!mandate || typeof mandate !== "object") throw new TypeError("mandate must be an object");
  const scope = mandate.scope ?? {};
  const taint = mandate.taint_rules ?? {};
  const maxSpend = nonNegInt(scope.max_spend_micro_usd ?? 0, "scope.max_spend_micro_usd");
  return {
    mandate_id: requireStr(mandate.mandate_id, "mandate_id"),
    trajectory_id: requireStr(mandate.trajectory_id, "trajectory_id"),
    issuer_did: requireStr(mandate.issuer_did, "issuer_did"),
    agent_did: requireStr(mandate.agent_did, "agent_did"),
    algorithm_id: requireStr(mandate.algorithm_id ?? "ed25519", "algorithm_id"),
    scope: {
      allowed_mcp_tools: Array.from(scope.allowed_mcp_tools ?? scope.allowed_tools ?? [], String),
      allowed_a2a_peers: Array.from(scope.allowed_a2a_peers ?? [], String),
      approved_destinations: Array.from(scope.approved_destinations ?? [], String),
      max_spend_micro_usd: maxSpend,
      max_mutations_per_dag: nonNegInt(scope.max_mutations_per_dag ?? 0, "scope.max_mutations_per_dag"),
      require_human_approval_above_micro_usd: nonNegInt(scope.require_human_approval_above_micro_usd ?? maxSpend, "scope.require_human_approval_above_micro_usd"),
    },
    taint_rules: {
      untrusted_source_tools: Array.from(taint.untrusted_source_tools ?? [], String),
      protected_sink_tools: Array.from(taint.protected_sink_tools ?? [], String),
      block_tainted_memory_writes: Boolean(taint.block_tainted_memory_writes ?? true),
    },
    issued_at: normalizeRfc3339Utc(mandate.issued_at),
    expires_at: normalizeRfc3339Utc(mandate.expires_at),
  };
}

export const canonicalizeMandate = (mandate) => canonicalizeJson(normalizeUnsignedMandate(mandate));

export function buildSigningPayload(mandate) {
  const normalized = normalizeUnsignedMandate(mandate);
  const algBytes = Buffer.from(normalized.algorithm_id, "utf8");
  const lenBuf = Buffer.allocUnsafe(4);
  lenBuf.writeUInt32BE(algBytes.length, 0);
  return Buffer.concat([SIG_DOMAIN, lenBuf, algBytes, Buffer.from(canonicalizeJson(normalized), "utf8")]);
}

function toKey(input, kind) {
  if (input instanceof crypto.KeyObject) return input;
  const isPriv = kind === "private";
  const prefix = isPriv ? ED25519_PKCS8_PREFIX : ED25519_SPKI_PREFIX;
  const type = isPriv ? "pkcs8" : "spki";
  const create = isPriv ? crypto.createPrivateKey : crypto.createPublicKey;
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (trimmed.includes("BEGIN")) return create(trimmed);
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) return create({ key: Buffer.concat([prefix, Buffer.from(trimmed, "hex")]), format: "der", type });
  }
  if (input instanceof Uint8Array) {
    const buf = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
    return create({ key: buf.length === 32 ? Buffer.concat([prefix, buf]) : buf, format: "der", type });
  }
  throw new TypeError(`Unsupported Ed25519 ${kind} key format`);
}

export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyDer = publicKey.export({ type: "spki", format: "der" });
  const privateKeyDer = privateKey.export({ type: "pkcs8", format: "der" });
  return {
    publicKey, privateKey,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }),
    publicKeyDer, privateKeyDer,
    publicKeyHex: publicKeyDer.subarray(ED25519_SPKI_PREFIX.length).toString("hex"),
    privateKeyHex: privateKeyDer.subarray(ED25519_PKCS8_PREFIX.length).toString("hex"),
  };
}

export function signMandateToken(unsignedMandate, privateKeyInput) {
  const normalized = normalizeUnsignedMandate(unsignedMandate);
  if (normalized.algorithm_id !== "ed25519") throw new TypeError(`Unsupported algorithm_id: ${normalized.algorithm_id}`);
  return { ...normalized, signature_hex: crypto.sign(null, buildSigningPayload(normalized), toKey(privateKeyInput, "private")).toString("hex") };
}

export function verifyMandateToken(mandate, publicKeyInput, options = {}) {
  if (!mandate || typeof mandate !== "object" || mandate.algorithm_id !== "ed25519") return false;
  if (typeof mandate.signature_hex !== "string" || !LOWER_HEX_SIG_RE.test(mandate.signature_hex)) return false;
  if (options.expectedTrajectoryId && mandate.trajectory_id !== options.expectedTrajectoryId) return false;
  const nowMs = options.now !== undefined ? new Date(options.now).getTime() : Date.now();
  const [issuedMs, expiresMs] = [Date.parse(mandate.issued_at), Date.parse(mandate.expires_at)];
  if (![nowMs, issuedMs, expiresMs].every(Number.isFinite) || nowMs < issuedMs || nowMs >= expiresMs) return false;
  try {
    return crypto.verify(null, buildSigningPayload(mandate), toKey(publicKeyInput, "public"), Buffer.from(mandate.signature_hex, "hex"));
  } catch { return false; }
}

export const isQueuedAck = (result) =>
  result !== null && typeof result === "object" && result.status === "ACCEPTED_QUEUED" &&
  result.do_not_retry === true && typeof result.idempotency_key === "string" && result.idempotency_key.length > 0;

export class ClearinghouseClient {
  constructor(options = {}) {
    this.gatewayUrl = String(options.gatewayUrl ?? options.url ?? "http://127.0.0.1:8787").replace(/\/+$/, "");
    this.mandateToken = options.mandateToken ?? null;
    this.trajectoryId = options.trajectoryId ?? (typeof this.mandateToken === "object" ? this.mandateToken?.trajectory_id ?? null : null);
    this.adminToken = options.adminToken ?? null;
    this.headers = Object.fromEntries(Object.entries(options.headers ?? {}).filter(([k]) => k.toLowerCase() !== "x-clearinghouse-mode"));
    this._fetch = options.fetchImpl ?? globalThis.fetch;
    this._rpcSeq = 0;
  }
  _requireTrajectoryId(id) {
    const resolved = id ?? this.trajectoryId;
    if (!resolved) throw new ClearinghouseError("trajectoryId is required for trajectory operations");
    return resolved;
  }
  _adminHeaders() { return this.adminToken ? { Authorization: `Bearer ${this.adminToken}` } : {}; }
  _mandateHeaderValue() {
    if (!this.mandateToken) return undefined;
    if (typeof this.mandateToken === "string") return this.mandateToken;
    return canonicalizeJson({ ...normalizeUnsignedMandate(this.mandateToken), signature_hex: this.mandateToken.signature_hex });
  }
  async _request(method, path, body, extraHeaders = {}) {
    const headers = { Accept: "application/json", ...this.headers, ...extraHeaders };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const res = await this._fetch(`${this.gatewayUrl}${path}`, {
      method, headers, body: body !== undefined ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined,
    });
    const text = await res.text();
    let parsed = null;
    if (text) { try { parsed = JSON.parse(text); } catch { parsed = text; } }
    if (!res.ok) {
      const code = parsed?.error?.code ?? parsed?.code ?? `HTTP_${res.status}`;
      const msg = parsed?.error?.message ?? parsed?.message ?? `Gateway HTTP ${res.status} on ${method} ${path}`;
      throw new ClearinghouseError(String(msg), { status: res.status, code: String(code), body: parsed });
    }
    return parsed;
  }
  async callTool({ name, arguments: args = {}, _meta } = {}) {
    requireStr(name, "name");
    const params = { name, arguments: args };
    if (_meta && typeof _meta === "object") {
      params._meta = Object.fromEntries(Object.entries(_meta).filter(([k]) => ALLOWED_META_KEYS.has(k)));
    }
    const headers = { "Mcp-Method": "tools/call", "Mcp-Name": name };
    if (this.trajectoryId) headers["X-Trajectory-ID"] = this.trajectoryId;
    const mandateHdr = this._mandateHeaderValue();
    if (mandateHdr) headers["X-Agent-Mandate"] = mandateHdr;
    const envelope = await this._request("POST", "/mcp", { jsonrpc: "2.0", id: ++this._rpcSeq, method: "tools/call", params }, headers);
    if (envelope && typeof envelope === "object" && envelope.error) {
      throw new ClearinghouseError(envelope.error.message ?? "MCP JSON-RPC error", { status: 200, code: String(envelope.error.code ?? "JSONRPC_ERROR"), body: envelope });
    }
    return envelope && typeof envelope === "object" && "result" in envelope ? envelope.result : envelope;
  }
  listOutbox(status) { return this._request("GET", `/v1/outbox${status ? `?status=${encodeURIComponent(status)}` : ""}`, undefined, this._adminHeaders()); }
  async approveOutbox(key, dispatch = false) { return this._request("POST", `/v1/outbox/${encodeURIComponent(requireStr(key, "key"))}/approve`, { dispatch: Boolean(dispatch) }, this._adminHeaders()); }
  async rejectOutbox(key) { return this._request("POST", `/v1/outbox/${encodeURIComponent(requireStr(key, "key"))}/reject`, {}, this._adminHeaders()); }
  async commitTrajectory(id) { return this._request("POST", `/v1/trajectories/${encodeURIComponent(this._requireTrajectoryId(id))}/commit`, {}, this._adminHeaders()); }
  async rollbackTrajectory(id) { return this._request("POST", `/v1/trajectories/${encodeURIComponent(this._requireTrajectoryId(id))}/rollback`, {}, this._adminHeaders()); }
  verifyLedger() { return this._request("GET", "/v1/ledger/verify", undefined, this._adminHeaders()); }
  health() { return this._request("GET", "/healthz"); }
  metrics() { return this._request("GET", "/metrics"); }
}

export function withClearinghouse(mcpClient, options = {}) {
  const ch = options instanceof ClearinghouseClient ? options : new ClearinghouseClient(options);
  if (!mcpClient) return ch;
  return new Proxy(mcpClient, {
    get(target, prop, receiver) {
      if (prop === "clearinghouse") return ch;
      if (prop === "callTool") return (params) => ch.callTool(params);
      if (!(prop in target) && prop in ch && typeof ch[prop] === "function") return ch[prop].bind(ch);
      const val = Reflect.get(target, prop, receiver);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });
}
