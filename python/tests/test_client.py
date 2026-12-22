from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import struct
import threading
import unittest
from urllib.error import HTTPError

from clearinghouse import (
    MICRO_USD_PER_USD,
    ClearinghouseClient,
    ClearinghouseError,
    MandateScope,
    MandateToken,
    TaintRules,
    build_signing_payload,
    canonicalize_json,
    canonicalize_mandate,
    is_queued_ack,
    sanitize_invisible_unicode,
    usd_to_micro_usd_cost,
    usd_to_micro_usd_limit,
)


def _sample_mandate() -> MandateToken:
    return MandateToken(
        mandate_id="mnd_01",
        trajectory_id="trj_01",
        issuer_did="did:web:issuer.example",
        agent_did="did:key:zAgent01",
        scope=MandateScope(
            allowed_mcp_tools=["read_order", "send_email"],
            allowed_a2a_peers=[],
            approved_destinations=["ops@example.com"],
            max_spend_micro_usd=5_000_000,
            max_mutations_per_dag=3,
            require_human_approval_above_micro_usd=1_000_000,
        ),
        taint_rules=TaintRules(
            untrusted_source_tools=["read_email"],
            protected_sink_tools=["send_email"],
            block_tainted_memory_writes=True,
        ),
        issued_at="2026-12-22T00:00:00+00:00",
        expires_at="2026-12-23T00:00:00Z",
        signature_hex="a" * 128,
    )


class _FakeResponse:
    def __init__(self, body: str) -> None:
        self._data = body.encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> bool:
        return False


class ClearinghouseSdkTests(unittest.TestCase):
    def test_micro_usd_exact_fail_closed_rounding(self) -> None:
        self.assertEqual(MICRO_USD_PER_USD, 1_000_000)
        self.assertEqual(usd_to_micro_usd_cost(0), 0)
        self.assertEqual(usd_to_micro_usd_cost(-0.0), 0)
        self.assertEqual(usd_to_micro_usd_cost(0.14), 140_000)
        self.assertEqual(usd_to_micro_usd_limit(0.29), 290_000)
        self.assertEqual(usd_to_micro_usd_cost(1.0000001), 1_000_001)
        self.assertEqual(usd_to_micro_usd_limit(1.0000009), 1_000_000)
        self.assertEqual(usd_to_micro_usd_cost(1e-7), 1)
        self.assertEqual(usd_to_micro_usd_limit(1e-7), 0)
        with self.assertRaises(ValueError):
            usd_to_micro_usd_cost(-0.01)
        with self.assertRaises(ValueError):
            usd_to_micro_usd_limit(float("nan"))
        with self.assertRaises(TypeError):
            usd_to_micro_usd_cost(True)

    def test_sanitize_invisible_unicode(self) -> None:
        dirty = "hi\x00\x07\x09\x0a\x0d\x1f\x7f\x9f\xad\u034f\u061c\u115f\u17b4\u180e\u200b\u200f\u202e\u2060\u2066\u3164\ufe0f\ufeff\uffa0\U000e0041\U000e0100!"
        self.assertEqual(sanitize_invisible_unicode(dirty), "hi!")
        with self.assertRaises(TypeError):
            sanitize_invisible_unicode(42)  # type: ignore[arg-type]

    def test_canonical_json_and_signing_payload(self) -> None:
        self.assertEqual(canonicalize_json({"b": 2, "a": 1, "z": -0.0, "f": 1.0}), '{"a":1,"b":2,"f":1,"z":0}')
        self.assertEqual(canonicalize_json({"\U0001f600": 1, "\ue000": 2, "a": 3}), '{"a":3,"\ue000":2,"\U0001f600":1}')
        with self.assertRaises(ValueError):
            canonicalize_json(float("inf"))

        mandate = _sample_mandate()
        canon = canonicalize_mandate(mandate)
        self.assertNotIn("signature_hex", canon)
        self.assertIn('"allowed_mcp_tools":["read_order","send_email"]', canon)
        self.assertIn('"allowed_a2a_peers":[]', canon)
        payload = build_signing_payload(mandate)
        self.assertEqual(payload[:10], b"CH-SIG-V1:")
        self.assertEqual(struct.unpack(">I", payload[10:14])[0], 7)
        self.assertEqual(payload[14:21], b"ed25519")
        self.assertEqual(payload[21:].decode("utf-8"), canon)

    def test_is_queued_ack(self) -> None:
        self.assertTrue(is_queued_ack({"status": "ACCEPTED_QUEUED", "do_not_retry": True, "idempotency_key": "k1"}))
        self.assertFalse(is_queued_ack({"status": "ACCEPTED_QUEUED", "do_not_retry": 1, "idempotency_key": "k1"}))
        self.assertFalse(is_queued_ack({"status": "ACCEPTED_QUEUED", "do_not_retry": True, "idempotency_key": ""}))
        self.assertFalse(is_queued_ack({"status": "OK", "do_not_retry": True, "idempotency_key": "k1"}))

    def test_client_endpoints_and_headers_with_mock_opener(self) -> None:
        recorded: list[tuple[str, str, dict[str, str], bytes | None]] = []

        def fake_opener(req, timeout=30.0):
            headers = {k.lower(): v for k, v in req.header_items()}
            recorded.append((req.get_method(), req.full_url, headers, req.data))
            if req.full_url.endswith("/mcp"):
                return _FakeResponse(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"status": "ACCEPTED_QUEUED", "do_not_retry": True, "idempotency_key": "k1"}}))
            if req.full_url.endswith("/metrics"):
                return _FakeResponse("ch_up 1\n")
            return _FakeResponse(json.dumps({"ok": True}))

        client = ClearinghouseClient(
            "http://127.0.0.1:8787/",
            mandate_token=_sample_mandate(),
            admin_token="adm_secret",
            headers={"X-Clearinghouse-Mode": "observe"},
            opener=fake_opener,
        )
        ack = client.call_tool("send_email", {"to": "ops@example.com"}, meta={"progressToken": "p1", "evil": True})
        self.assertTrue(is_queued_ack(ack))
        self.assertEqual(recorded[0][2]["mcp-method"], "tools/call")
        self.assertEqual(recorded[0][2]["mcp-name"], "send_email")
        self.assertEqual(recorded[0][2]["x-trajectory-id"], "trj_01")
        self.assertNotIn("x-clearinghouse-mode", recorded[0][2])
        self.assertNotIn("authorization", recorded[0][2])
        self.assertEqual(json.loads(recorded[0][3].decode("utf-8"))["params"]["_meta"], {"progressToken": "p1"})

        client.list_outbox("pending review")
        client.approve_outbox("k/1", dispatch=True)
        client.reject_outbox("k 2")
        client.commit_trajectory()
        client.rollback_trajectory("trj_99")
        client.verify_ledger()
        client.health()
        self.assertEqual(client.metrics(), "ch_up 1\n")

        self.assertEqual(recorded[1][1], "http://127.0.0.1:8787/v1/outbox?status=pending%20review")
        self.assertEqual(recorded[1][2]["authorization"], "Bearer adm_secret")
        self.assertEqual(recorded[2][1], "http://127.0.0.1:8787/v1/outbox/k%2F1/approve")
        self.assertEqual(json.loads(recorded[2][3].decode("utf-8")), {"dispatch": True})
        self.assertEqual(recorded[3][1], "http://127.0.0.1:8787/v1/outbox/k%202/reject")
        self.assertEqual(recorded[4][1], "http://127.0.0.1:8787/v1/trajectories/trj_01/commit")
        self.assertEqual(recorded[5][1], "http://127.0.0.1:8787/v1/trajectories/trj_99/rollback")
        self.assertEqual(recorded[6][1], "http://127.0.0.1:8787/v1/ledger/verify")
        self.assertEqual(recorded[7][1], "http://127.0.0.1:8787/healthz")
        self.assertNotIn("authorization", recorded[7][2])

    def test_error_handling_and_loopback_http_server(self) -> None:
        def failing_opener(req, timeout=30.0):
            if req.full_url.endswith("/mcp"):
                return _FakeResponse(json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "denied"}}))
            raise HTTPError(req.full_url, 401, "Unauthorized", hdrs=None, fp=io.BytesIO(b'{"error":{"code":"UNAUTHORIZED","message":"bad token"}}'))

        bad_client = ClearinghouseClient(opener=failing_opener)
        with self.assertRaises(ClearinghouseError) as ctx:
            bad_client.verify_ledger()
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(ctx.exception.code, "UNAUTHORIZED")
        with self.assertRaises(ClearinghouseError):
            bad_client.call_tool("send_email")
        with self.assertRaises(ClearinghouseError):
            bad_client.commit_trajectory()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                payload = json.dumps({"status": "ok"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = ClearinghouseClient(f"http://127.0.0.1:{server.server_port}")
            self.assertEqual(client.health(), {"status": "ok"})
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
