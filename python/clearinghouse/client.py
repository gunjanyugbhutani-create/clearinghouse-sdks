"""Zero-dependency Python stdlib client for Agentic Clearinghouse v3 (ch-sidecar).

Python's stdlib lacks Ed25519 primitives; delegate signing/verification to
``ch-sidecar mandate sign/verify`` (or an external crypto library) — no fake crypto.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR
import json, math, re, struct
from typing import Any, Callable, Mapping
from urllib import error as urllib_error, parse as urllib_parse, request as urllib_request

MICRO_USD_PER_USD = 1_000_000
_U64_MAX = (1 << 64) - 1
_SIG_DOMAIN = b"CH-SIG-V1:"
_ALLOWED_META_KEYS = frozenset({
    "progressToken", "traceparent", "io.modelcontextprotocol/protocolVersion",
    "io.modelcontextprotocol/clientInfo", "io.modelcontextprotocol/clientCapabilities",
})
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E"
    r"\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0"
    r"\U000E0000-\U000E007F\U000E0100-\U000E01EF]"
)

class ClearinghouseError(RuntimeError):
    def __init__(self, message: str, *, status: int = 0, code: str = "CLEARINGHOUSE_ERROR", body: Any = None) -> None:
        super().__init__(message)
        self.status, self.code, self.body = status, code, body

@dataclass(slots=True)
class MandateScope:
    allowed_mcp_tools: list[str] = field(default_factory=list)
    allowed_a2a_peers: list[str] = field(default_factory=list)
    approved_destinations: list[str] = field(default_factory=list)
    max_spend_micro_usd: int = 0
    max_mutations_per_dag: int = 0
    require_human_approval_above_micro_usd: int | None = None

@dataclass(slots=True)
class TaintRules:
    untrusted_source_tools: list[str] = field(default_factory=list)
    protected_sink_tools: list[str] = field(default_factory=list)
    block_tainted_memory_writes: bool = True

@dataclass(slots=True)
class MandateToken:
    mandate_id: str
    trajectory_id: str
    issuer_did: str
    agent_did: str
    issued_at: str | datetime
    expires_at: str | datetime
    scope: MandateScope = field(default_factory=MandateScope)
    taint_rules: TaintRules = field(default_factory=TaintRules)
    algorithm_id: str = "ed25519"
    signature_hex: str | None = None

def _usd_to_micro_usd(usd: int | float | Decimal, rounding: str) -> int:
    if isinstance(usd, bool) or not isinstance(usd, (int, float, Decimal)):
        raise TypeError("USD amount must be int, float, or Decimal")
    dec = usd if isinstance(usd, Decimal) else Decimal(str(usd))
    if not dec.is_finite() or dec < 0:
        raise ValueError("USD amount must be finite and non-negative")
    micro = int((dec * MICRO_USD_PER_USD).to_integral_value(rounding=rounding))
    if micro > _U64_MAX:
        raise ValueError("USD amount exceeds uint64 micro-USD range")
    return micro

def usd_to_micro_usd_cost(usd: int | float | Decimal) -> int: return _usd_to_micro_usd(usd, ROUND_CEILING)
def usd_to_micro_usd_limit(usd: int | float | Decimal) -> int: return _usd_to_micro_usd(usd, ROUND_FLOOR)

def sanitize_invisible_unicode(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError("Expected a str")
    return _INVISIBLE_UNICODE_RE.sub("", text)

def canonicalize_json(value: Any) -> str:
    if value is None: return "null"
    if isinstance(value, bool): return "true" if value else "false"
    if isinstance(value, int): return str(value)
    if isinstance(value, float):
        if not math.isfinite(value): raise ValueError("JSON numbers must be finite")
        if value == 0.0: return "0"
        return str(int(value)) if value.is_integer() and abs(value) < 1e21 else json.dumps(value)
    if isinstance(value, str): return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)): return "[" + ",".join(canonicalize_json(x) for x in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value): raise TypeError("JSON object keys must be strings")
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-8"))
        return "{" + ",".join(f"{json.dumps(k, ensure_ascii=False)}:{canonicalize_json(value[k])}" for k in keys) + "}"
    raise TypeError(f"Unsupported value in canonical JSON: {type(value).__name__}")

def normalize_rfc3339_utc(timestamp: str | datetime) -> str:
    dt = timestamp if isinstance(timestamp, datetime) else datetime.fromisoformat(timestamp)
    dt = (dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt).astimezone(UTC)
    base = dt.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}Z" if dt.microsecond == 0 else f"{base}.{dt.microsecond:06d}".rstrip("0") + "Z"

def _non_neg_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > _U64_MAX:
        raise ValueError(f"{field_name} must be a non-negative uint64 integer")
    return val

def _req_str(val: Any, field_name: str) -> str:
    if not isinstance(val, str) or not val:
        raise ValueError(f"{field_name} must be a non-empty str")
    return val

def _normalize_unsigned_mandate(mandate: MandateToken | Mapping[str, Any]) -> dict[str, Any]:
    raw = asdict(mandate) if isinstance(mandate, MandateToken) else dict(mandate)
    scope, taint = raw.get("scope") or {}, raw.get("taint_rules") or {}
    max_spend = _non_neg_int(scope.get("max_spend_micro_usd", 0), "scope.max_spend_micro_usd")
    approval = scope.get("require_human_approval_above_micro_usd")
    return {
        "mandate_id": _req_str(raw.get("mandate_id"), "mandate_id"),
        "trajectory_id": _req_str(raw.get("trajectory_id"), "trajectory_id"),
        "issuer_did": _req_str(raw.get("issuer_did"), "issuer_did"),
        "agent_did": _req_str(raw.get("agent_did"), "agent_did"),
        "algorithm_id": _req_str(raw.get("algorithm_id") or "ed25519", "algorithm_id"),
        "scope": {
            "allowed_mcp_tools": [str(x) for x in scope.get("allowed_mcp_tools", scope.get("allowed_tools", []))],
            "allowed_a2a_peers": [str(x) for x in scope.get("allowed_a2a_peers", [])],
            "approved_destinations": [str(x) for x in scope.get("approved_destinations", [])],
            "max_spend_micro_usd": max_spend,
            "max_mutations_per_dag": _non_neg_int(scope.get("max_mutations_per_dag", 0), "scope.max_mutations_per_dag"),
            "require_human_approval_above_micro_usd": _non_neg_int(max_spend if approval is None else approval, "scope.require_human_approval_above_micro_usd"),
        },
        "taint_rules": {
            "untrusted_source_tools": [str(x) for x in taint.get("untrusted_source_tools", [])],
            "protected_sink_tools": [str(x) for x in taint.get("protected_sink_tools", [])],
            "block_tainted_memory_writes": bool(taint.get("block_tainted_memory_writes", True)),
        },
        "issued_at": normalize_rfc3339_utc(raw["issued_at"]),
        "expires_at": normalize_rfc3339_utc(raw["expires_at"]),
    }

def canonicalize_mandate(mandate: MandateToken | Mapping[str, Any]) -> str:
    return canonicalize_json(_normalize_unsigned_mandate(mandate))

def build_signing_payload(mandate: MandateToken | Mapping[str, Any]) -> bytes:
    """Build CH-SIG-V1 domain-separated bytes matching ch-core."""
    normalized = _normalize_unsigned_mandate(mandate)
    alg_bytes = normalized["algorithm_id"].encode("utf-8")
    return _SIG_DOMAIN + struct.pack(">I", len(alg_bytes)) + alg_bytes + canonicalize_json(normalized).encode("utf-8")

def is_queued_ack(result: Any) -> bool:
    return (
        isinstance(result, dict) and result.get("status") == "ACCEPTED_QUEUED"
        and result.get("do_not_retry") is True
        and isinstance(result.get("idempotency_key"), str) and bool(result["idempotency_key"])
    )

class ClearinghouseClient:
    def __init__(
        self, gateway_url: str = "http://127.0.0.1:8787", *,
        mandate_token: MandateToken | Mapping[str, Any] | str | None = None,
        trajectory_id: str | None = None, admin_token: str | None = None,
        headers: Mapping[str, str] | None = None, timeout: float = 30.0,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.mandate_token = mandate_token
        inferred = mandate_token.trajectory_id if isinstance(mandate_token, MandateToken) else (
            mandate_token.get("trajectory_id") if isinstance(mandate_token, Mapping) else None
        )
        self.trajectory_id = trajectory_id or inferred
        self.admin_token = admin_token
        self.headers = {k: v for k, v in (headers or {}).items() if k.lower() != "x-clearinghouse-mode"}
        self.timeout = timeout
        self._opener = opener or urllib_request.urlopen
        self._rpc_seq = 0

    def _require_trajectory_id(self, trajectory_id: str | None) -> str:
        resolved = trajectory_id or self.trajectory_id
        if not resolved: raise ClearinghouseError("trajectory_id is required for trajectory operations")
        return resolved

    def _admin_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.admin_token}"} if self.admin_token else {}

    def _mandate_header_value(self) -> str | None:
        if self.mandate_token is None: return None
        if isinstance(self.mandate_token, str): return self.mandate_token
        unsigned = _normalize_unsigned_mandate(self.mandate_token)
        sig = self.mandate_token.signature_hex if isinstance(self.mandate_token, MandateToken) else self.mandate_token.get("signature_hex")
        if sig is not None: unsigned["signature_hex"] = sig
        return canonicalize_json(unsigned)

    @staticmethod
    def _decode(text: str) -> Any:
        if not text: return None
        try: return json.loads(text)
        except json.JSONDecodeError: return text

    def _request(self, method: str, path: str, body: Any = None, extra_headers: Mapping[str, str] | None = None) -> Any:
        headers = {"Accept": "application/json", **self.headers, **(extra_headers or {})}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
        req = urllib_request.Request(f"{self.gateway_url}{path}", data=data, headers=headers, method=method)
        try:
            with self._opener(req, timeout=self.timeout) as resp:
                return self._decode(resp.read().decode("utf-8", errors="replace"))
        except urllib_error.HTTPError as exc:
            parsed = self._decode(exc.read().decode("utf-8", errors="replace"))
            err = parsed.get("error", {}) if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict) else {}
            code = str(err.get("code") or (parsed.get("code") if isinstance(parsed, dict) else None) or f"HTTP_{exc.code}")
            msg = str(err.get("message") or (parsed.get("message") if isinstance(parsed, dict) else None) or f"Gateway HTTP {exc.code} on {method} {path}")
            raise ClearinghouseError(msg, status=exc.code, code=code, body=parsed) from exc
        except urllib_error.URLError as exc:
            raise ClearinghouseError(str(exc.reason), status=0, code="NETWORK_ERROR") from exc

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None, *, meta: Mapping[str, Any] | None = None) -> Any:
        _req_str(name, "name")
        self._rpc_seq += 1
        params: dict[str, Any] = {"name": name, "arguments": dict(arguments or {})}
        if meta: params["_meta"] = {k: v for k, v in meta.items() if k in _ALLOWED_META_KEYS}
        headers = {"Mcp-Method": "tools/call", "Mcp-Name": name}
        if self.trajectory_id: headers["X-Trajectory-ID"] = self.trajectory_id
        mandate_hdr = self._mandate_header_value()
        if mandate_hdr: headers["X-Agent-Mandate"] = mandate_hdr
        env = self._request("POST", "/mcp", {"jsonrpc": "2.0", "id": self._rpc_seq, "method": "tools/call", "params": params}, headers)
        if isinstance(env, dict) and env.get("error"):
            err = env["error"]
            raise ClearinghouseError(str(err.get("message", "MCP JSON-RPC error")), status=200, code=str(err.get("code", "JSONRPC_ERROR")), body=env)
        return env["result"] if isinstance(env, dict) and "result" in env else env

    def list_outbox(self, status: str | None = None) -> Any:
        query = "?status=" + urllib_parse.quote(status, safe="") if status else ""
        return self._request("GET", f"/v1/outbox{query}", extra_headers=self._admin_headers())
    def approve_outbox(self, key: str, dispatch: bool = False) -> Any:
        return self._request("POST", f"/v1/outbox/{urllib_parse.quote(_req_str(key, 'key'), safe='')}/approve", {"dispatch": bool(dispatch)}, self._admin_headers())
    def reject_outbox(self, key: str) -> Any:
        return self._request("POST", f"/v1/outbox/{urllib_parse.quote(_req_str(key, 'key'), safe='')}/reject", {}, self._admin_headers())
    def commit_trajectory(self, trajectory_id: str | None = None) -> Any:
        return self._request("POST", f"/v1/trajectories/{urllib_parse.quote(self._require_trajectory_id(trajectory_id), safe='')}/commit", {}, self._admin_headers())
    def rollback_trajectory(self, trajectory_id: str | None = None) -> Any:
        return self._request("POST", f"/v1/trajectories/{urllib_parse.quote(self._require_trajectory_id(trajectory_id), safe='')}/rollback", {}, self._admin_headers())
    def verify_ledger(self) -> Any: return self._request("GET", "/v1/ledger/verify", extra_headers=self._admin_headers())
    def health(self) -> Any: return self._request("GET", "/healthz")
    def metrics(self) -> Any: return self._request("GET", "/metrics")
