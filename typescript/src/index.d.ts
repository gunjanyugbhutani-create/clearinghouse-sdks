import type { KeyObject } from "node:crypto";

export declare const MICRO_USD_PER_USD: 1_000_000;

export interface ClearinghouseErrorOptions {
  status?: number;
  code?: string;
  body?: unknown;
}

export declare class ClearinghouseError extends Error {
  status: number;
  code: string;
  body: unknown;
  constructor(message: string, options?: ClearinghouseErrorOptions);
}

export interface MandateScope {
  allowed_mcp_tools?: string[];
  /** Alias accepted during normalization; emitted canonically as `allowed_mcp_tools`. */
  allowed_tools?: string[];
  allowed_a2a_peers?: string[];
  approved_destinations?: string[];
  max_spend_micro_usd?: number;
  max_mutations_per_dag?: number;
  require_human_approval_above_micro_usd?: number;
}

export interface TaintRules {
  untrusted_source_tools?: string[];
  protected_sink_tools?: string[];
  block_tainted_memory_writes?: boolean;
}

export interface UnsignedMandateToken {
  mandate_id: string;
  trajectory_id: string;
  issuer_did: string;
  agent_did: string;
  algorithm_id?: "ed25519" | string;
  scope?: MandateScope;
  taint_rules?: TaintRules;
  issued_at: string | Date;
  expires_at: string | Date;
}

export interface CanonicalMandateScope {
  allowed_mcp_tools: string[];
  allowed_a2a_peers: string[];
  approved_destinations: string[];
  max_spend_micro_usd: number;
  max_mutations_per_dag: number;
  require_human_approval_above_micro_usd: number;
}

export interface MandateToken extends Omit<UnsignedMandateToken, "algorithm_id" | "issued_at" | "expires_at" | "scope"> {
  algorithm_id: string;
  scope: CanonicalMandateScope;
  taint_rules: Required<TaintRules>;
  issued_at: string;
  expires_at: string;
  signature_hex: string;
}

export interface Ed25519Keypair {
  publicKey: KeyObject;
  privateKey: KeyObject;
  publicKeyPem: string;
  privateKeyPem: string;
  publicKeyDer: Buffer;
  privateKeyDer: Buffer;
  publicKeyHex: string;
  privateKeyHex: string;
}

export interface VerifyMandateOptions {
  now?: string | number | Date;
  expectedTrajectoryId?: string;
}

export interface DeferredOutboxAck {
  status: "ACCEPTED_QUEUED";
  do_not_retry: true;
  idempotency_key: string;
  [key: string]: unknown;
}

export interface CallToolParams {
  name: string;
  arguments?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

export interface ClearinghouseClientOptions {
  gatewayUrl?: string;
  url?: string;
  mandateToken?: MandateToken | string | null;
  trajectoryId?: string | null;
  adminToken?: string | null;
  headers?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export type KeyInput = KeyObject | string | Buffer | Uint8Array;

export declare function usdToMicroUsdCost(usd: number): number;
export declare function usdToMicroUsdLimit(usd: number): number;
export declare function sanitizeInvisibleUnicode(str: string): string;
export declare function canonicalizeJson(value: unknown): string;
export declare function normalizeRfc3339Utc(timestamp: string | number | Date): string;
export declare function canonicalizeMandate(mandate: UnsignedMandateToken | MandateToken): string;
export declare function buildSigningPayload(mandate: UnsignedMandateToken | MandateToken): Buffer;
export declare function generateEd25519Keypair(): Ed25519Keypair;
export declare function signMandateToken(unsignedMandate: UnsignedMandateToken, privateKeyInput: KeyInput): MandateToken;
export declare function verifyMandateToken(
  mandate: MandateToken | Record<string, unknown>,
  publicKeyInput: KeyInput,
  options?: VerifyMandateOptions
): boolean;
export declare function isQueuedAck(result: unknown): result is DeferredOutboxAck;

export declare class ClearinghouseClient {
  gatewayUrl: string;
  mandateToken: MandateToken | string | null;
  trajectoryId: string | null;
  adminToken: string | null;
  headers: Record<string, string>;
  constructor(options?: ClearinghouseClientOptions);
  callTool(params: CallToolParams): Promise<unknown>;
  listOutbox(status?: string): Promise<unknown>;
  approveOutbox(key: string, dispatch?: boolean): Promise<unknown>;
  rejectOutbox(key: string): Promise<unknown>;
  commitTrajectory(id?: string): Promise<unknown>;
  rollbackTrajectory(id?: string): Promise<unknown>;
  verifyLedger(): Promise<unknown>;
  health(): Promise<unknown>;
  metrics(): Promise<unknown>;
}

export declare function withClearinghouse<T extends object>(
  mcpClient: T,
  options?: ClearinghouseClient | ClearinghouseClientOptions
): T & { clearinghouse: ClearinghouseClient; callTool: ClearinghouseClient["callTool"] } & Partial<ClearinghouseClient>;
