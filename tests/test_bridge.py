"""Tests for ExternalBridgeBackend (live IDE HTTP bridge & two-way annotation sync)."""

from __future__ import annotations

import json
import socket
import threading
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from rikune.backends.base import DecompilerBackend
from rikune.backends.bridge import ExternalBridgeBackend
from rikune.core.models import AnnotationRecord
from rikune.core.store import SQLiteStore

SHA_A = "a" * 64
SHA_B = "b" * 64


@dataclass
class MockBridgeState:
    api_key: str | None = "secret-token-123"
    health_mode: str = "health"  # "health" | "status" | "functions_only"
    raw_functions_list: bool = False
    enable_disassemble: bool = True
    request_counts: Counter[str] = field(default_factory=Counter)
    received_headers: list[dict[str, str]] = field(default_factory=list)
    pushed_annotations: list[dict[str, Any]] = field(default_factory=list)
    functions_by_sha: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.functions_by_sha:
            self.functions_by_sha = {
                SHA_A: [
                    {
                        "address": "0x401000",
                        "name": "sym._main",
                        "size": 120,
                        "calling_convention": "amd64",
                        "signature": "int main(int argc, char **argv)",
                        "callers_count": 1,
                        "callees_count": 2,
                        "is_import": False,
                    },
                    {
                        "address": "0x401100",
                        "name": "decrypt_cfg",
                        "size": 80,
                        "callers_count": 1,
                        "callees_count": 1,
                        "is_import": False,
                    },
                    {
                        "address": "0x401200",
                        "name": "old_helper",
                        "size": 40,
                        "callers_count": 1,
                        "callees_count": 0,
                        "is_import": False,
                    },
                    {
                        "address": "0x400800",
                        "name": "sym.imp.puts",
                        "size": 16,
                        "callers_count": 2,
                        "callees_count": 0,
                        "is_import": True,
                    },
                ],
                SHA_B: [
                    {
                        "address": "0x401000",
                        "name": "main",
                        "size": 120,
                        "callers_count": 1,
                        "callees_count": 2,
                        "is_import": False,
                    },
                    {
                        "address": "0x401100",
                        "name": "decrypt_cfg",
                        "size": 112,
                        "callers_count": 1,
                        "callees_count": 2,
                        "is_import": False,
                    },
                    {
                        "address": "0x401300",
                        "name": "new_beacon",
                        "size": 64,
                        "callers_count": 1,
                        "callees_count": 1,
                        "is_import": False,
                    },
                    {
                        "address": "0x400800",
                        "name": "puts",
                        "size": 16,
                        "callers_count": 2,
                        "callees_count": 0,
                        "is_import": True,
                    },
                ],
            }


@contextmanager
def run_mock_bridge(state: MockBridgeState | None = None) -> Iterator[tuple[str, MockBridgeState]]:
    bridge_state = state or MockBridgeState()

    class BridgeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if not bridge_state.api_key:
                return True
            auth = self.headers.get("Authorization", "")
            x_key = self.headers.get("X-API-Key", "")
            expected_bearer = f"Bearer {bridge_state.api_key}"
            if auth == expected_bearer and x_key == bridge_state.api_key:
                return True
            self._send_json(401, {"error": "unauthorized"})
            return False

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            assert isinstance(data, dict)
            return data

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            bridge_state.request_counts[f"GET {path}"] += 1
            bridge_state.received_headers.append(dict(self.headers.items()))
            if not self._check_auth():
                return

            if path == "/health":
                if bridge_state.health_mode == "health":
                    self._send_json(200, {"ok": True, "ide": "ida-pro"})
                else:
                    self._send_json(404, {"error": "not found"})
                return

            if path == "/status":
                if bridge_state.health_mode == "status":
                    self._send_json(200, {"status": "ready"})
                else:
                    self._send_json(404, {"error": "not found"})
                return

            if path == "/functions":
                sha = self.headers.get("X-Rikune-Sample-SHA256", SHA_A)
                fns = bridge_state.functions_by_sha.get(sha, bridge_state.functions_by_sha[SHA_A])
                if bridge_state.raw_functions_list:
                    self._send_json(200, fns)
                else:
                    self._send_json(200, {"functions": fns})
                return

            self._send_json(404, {"error": f"unknown GET {path}"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            bridge_state.request_counts[f"POST {path}"] += 1
            bridge_state.received_headers.append(dict(self.headers.items()))
            if not self._check_auth():
                return

            body = self._read_json()

            if path == "/decompile":
                target = str(body.get("target", "0x401000"))
                include_disasm = bool(body.get("include_disasm", False))
                self._send_json(
                    200,
                    {
                        "address": "0x401000" if target in ("main", "0x401000") else target,
                        "name": "main",
                        "signature": "int main(int argc, char **argv)",
                        "pseudocode": "int main(int argc, char **argv) {\n  return decrypt_cfg();\n}",
                        "disassembly": (
                            "0x401000: push rbp\n0x401001: call decrypt_cfg\n0x401006: ret"
                            if include_disasm
                            else None
                        ),
                        "callers": [{"address": "0x400f00", "name": "_start", "type": "call"}],
                        "callees": [{"address": "0x401100", "name": "decrypt_cfg", "type": "call"}],
                    },
                )
                return

            if path == "/disassemble":
                if not bridge_state.enable_disassemble:
                    self._send_json(404, {"error": "disassemble endpoint not implemented"})
                    return
                self._send_json(
                    200,
                    {
                        "disassembly": "0x401000: push rbp\n0x401001: mov rbp, rsp\n0x401004: ret",
                    },
                )
                return

            if path == "/xrefs":
                self._send_json(
                    200,
                    {
                        "address": "0x401000",
                        "name": "main",
                        "callers": [
                            {"address": "0x400f00", "name": "_start", "type": "CALL"},
                            {"address": "0x400f00", "name": "_start", "type": "CALL"},
                        ],
                        "callees": [
                            {
                                "from_addr": "0x401000",
                                "to_addr": "0x401100",
                                "xref_type": "call",
                                "from_name": "main",
                                "to_name": "decrypt_cfg",
                            }
                        ],
                    },
                )
                return

            if path == "/cfg":
                self._send_json(
                    200,
                    {
                        "address": "0x401000",
                        "name": "main",
                        "blocks": [
                            {
                                "address": "0x401000",
                                "size": 16,
                                "instructions": ["push rbp", "cmp edi, 1", "jz 0x401020"],
                                "jump_target": "0x401020",
                                "fail_target": "0x401010",
                            },
                            {
                                "address": "0x401010",
                                "size": 8,
                                "instructions": ["call decrypt_cfg", "ret"],
                                "jump_target": None,
                                "fail_target": None,
                            },
                        ],
                    },
                )
                return

            if path == "/annotations":
                anns = body.get("annotations", [])
                assert isinstance(anns, list)
                bridge_state.pushed_annotations.extend(anns)
                self._send_json(200, {"ok": True, "applied": len(anns)})
                return

            self._send_json(404, {"error": f"unknown POST {path}"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), BridgeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", bridge_state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_protocol_compliance() -> None:
    backend = ExternalBridgeBackend()
    assert isinstance(backend, DecompilerBackend)
    assert backend.name == "bridge"

    custom = ExternalBridgeBackend("http://127.0.0.1:9999", name="ida-bridge")
    assert isinstance(custom, DecompilerBackend)
    assert custom.name == "ida-bridge"


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "FILE:///etc/hosts",
        "ftp://127.0.0.1:21/functions",
        "gopher://127.0.0.1:70/",
        "javascript:alert(1)",
        "http://",
        "https:///no-host",
        "http://127.0.0.1:8080\r\nX-Injected: 1",
    ],
)
def test_rejects_non_http_and_invalid_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        ExternalBridgeBackend(bad_url)


def test_is_available_unconfigured_unreachable_and_live() -> None:
    # Unconfigured
    assert ExternalBridgeBackend(None).is_available() is False
    assert ExternalBridgeBackend("").is_available() is False
    assert ExternalBridgeBackend("   ").is_available() is False

    # Unreachable loopback port must return False cleanly without raising.
    dead_port = _unused_loopback_port()
    dead_backend = ExternalBridgeBackend(f"http://127.0.0.1:{dead_port}", timeout_s=0.5)
    assert dead_backend.is_available() is False

    # Live server with auth check.
    with run_mock_bridge() as (url, state):
        live = ExternalBridgeBackend(url, api_key=state.api_key)
        assert live.is_available() is True

        wrong_key = ExternalBridgeBackend(url, api_key="wrong-token")
        assert wrong_key.is_available() is False

    # Fallback health probe: /status when /health returns 404.
    with run_mock_bridge(MockBridgeState(health_mode="status")) as (url, state):
        live_status = ExternalBridgeBackend(url, api_key=state.api_key)
        assert live_status.is_available() is True
        assert state.request_counts["GET /health"] == 1
        assert state.request_counts["GET /status"] == 1

    # Fallback health probe: /functions?limit=1 when /health and /status return 404.
    with run_mock_bridge(MockBridgeState(health_mode="functions_only")) as (url, state):
        live_fn_probe = ExternalBridgeBackend(url, api_key=state.api_key)
        assert live_fn_probe.is_available() is True
        assert state.request_counts["GET /functions"] == 1


def test_core_endpoints_and_raw_function_list(tmp_path: Path) -> None:
    sample_path = tmp_path / "crackme.bin"
    sample_path.write_bytes(b"\x7fELF" + b"\x00" * 16)

    with run_mock_bridge() as (url, state):
        backend = ExternalBridgeBackend(url, api_key=state.api_key)

        # list_functions
        fns = backend.list_functions(sample_path, SHA_A)
        assert len(fns) == 4
        assert fns[0].address == 0x401000
        assert fns[0].name == "sym._main"
        assert fns[0].size == 120
        assert fns[0].callers_count == 1
        assert fns[0].callees_count == 2
        assert fns[0].is_import is False
        assert fns[3].is_import is True

        # decompile without and with disassembly
        dec = backend.decompile(sample_path, SHA_A, "0x401000", include_disasm=False)
        assert dec.backend == "bridge"
        assert dec.address == 0x401000
        assert dec.name == "main"
        assert "decrypt_cfg()" in dec.pseudocode
        assert dec.disassembly is None
        assert len(dec.callers) == 1
        assert dec.callers[0].from_addr == 0x400F00
        assert len(dec.callees) == 1
        assert dec.callees[0].to_addr == 0x401100

        dec_dis = backend.decompile(sample_path, SHA_A, "0x401000", include_disasm=True)
        assert dec_dis.disassembly is not None
        assert "call decrypt_cfg" in dec_dis.disassembly

        # disassemble_function direct endpoint
        dis = backend.disassemble_function(sample_path, SHA_A, "0x401000")
        assert "mov rbp, rsp" in dis

        # xrefs (deduplicated callers + full-form callees)
        xrefs = backend.xrefs(sample_path, SHA_A, "0x401000")
        assert len(xrefs["callers"]) == 1
        assert xrefs["callers"][0].from_addr == 0x400F00
        assert xrefs["callers"][0].to_addr == 0x401000
        assert len(xrefs["callees"]) == 1
        assert xrefs["callees"][0].to_addr == 0x401100
        assert xrefs["callees"][0].to_name == "decrypt_cfg"

        # cfg
        cfg = backend.cfg(sample_path, SHA_A, "0x401000")
        assert cfg.backend == "bridge"
        assert cfg.address == 0x401000
        assert cfg.name == "main"
        assert len(cfg.blocks) == 2
        assert cfg.blocks[0].jump_target == 0x401020
        assert cfg.blocks[0].fail_target == 0x401010
        assert cfg.blocks[1].instructions == ["call decrypt_cfg", "ret"]

    # Raw JSON list response for /functions & fallback /disassemble -> /decompile
    raw_state = MockBridgeState(raw_functions_list=True, enable_disassemble=False)
    with run_mock_bridge(raw_state) as (url, state):
        backend = ExternalBridgeBackend(url, api_key=state.api_key)
        fns = backend.list_functions(sample_path, SHA_A)
        assert len(fns) == 4
        dis = backend.disassemble_function(sample_path, SHA_A, "0x401000")
        assert "call decrypt_cfg" in dis
        assert state.request_counts["POST /disassemble"] == 1
        assert state.request_counts["POST /decompile"] == 1


def test_diff_matches_rizin_semantics(tmp_path: Path) -> None:
    sample_a = tmp_path / "v1.bin"
    sample_b = tmp_path / "v2.bin"
    sample_a.write_bytes(b"v1")
    sample_b.write_bytes(b"v2")

    with run_mock_bridge() as (url, state):
        backend = ExternalBridgeBackend(url, api_key=state.api_key)
        diff = backend.diff(sample_a, SHA_A, sample_b, SHA_B)

        assert diff.backend == "bridge"
        assert diff.sample_a == SHA_A
        assert diff.sample_b == SHA_B
        # Imports are excluded; main matched, decrypt_cfg modified, old_helper only_a, new_beacon only_b
        assert diff.summary == {"matched": 1, "modified": 1, "only_a": 1, "only_b": 1}

        by_status = {e.status: e for e in diff.entries}
        assert by_status["matched"].name_a == "sym._main"
        assert by_status["matched"].name_b == "main"
        assert by_status["matched"].similarity == 1.0
        assert by_status["modified"].name_a == "decrypt_cfg"
        assert 0.0 < by_status["modified"].similarity < 1.0
        assert by_status["only_a"].name_a == "old_helper"
        assert by_status["only_b"].name_b == "new_beacon"


def test_sqlite_cache_hits_on_second_call_and_new_instance(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "rikune.db")
    sample_path = tmp_path / "cached.bin"
    sample_path.write_bytes(b"MZ" + b"\x00" * 16)

    try:
        with run_mock_bridge() as (url, state):
            b1 = ExternalBridgeBackend(url, api_key=state.api_key, store=store)

            fns1 = b1.list_functions(sample_path, SHA_A)
            dec1 = b1.decompile(sample_path, SHA_A, "0x401000", include_disasm=False)
            xrefs1 = b1.xrefs(sample_path, SHA_A, "0x401000")
            cfg1 = b1.cfg(sample_path, SHA_A, "0x401000")

            assert state.request_counts["GET /functions"] == 1
            assert state.request_counts["POST /decompile"] == 1
            assert state.request_counts["POST /xrefs"] == 1
            assert state.request_counts["POST /cfg"] == 1

            # Second calls on same instance hit SQLite cache — zero additional HTTP requests.
            assert b1.list_functions(sample_path, SHA_A) == fns1
            assert b1.decompile(sample_path, SHA_A, "0X401000", include_disasm=False) == dec1
            assert b1.xrefs(sample_path, SHA_A, "0X401000") == xrefs1
            assert b1.cfg(sample_path, SHA_A, "0X401000") == cfg1

            # Fresh backend instance sharing the same SQLiteStore also hits cache.
            b2 = ExternalBridgeBackend(url, api_key=state.api_key, store=store)
            assert b2.list_functions(sample_path, SHA_A) == fns1
            assert b2.decompile(sample_path, SHA_A, "0x401000", include_disasm=False) == dec1
            assert b2.xrefs(sample_path, SHA_A, "0x401000") == xrefs1
            assert b2.cfg(sample_path, SHA_A, "0x401000") == cfg1

            assert state.request_counts["GET /functions"] == 1
            assert state.request_counts["POST /decompile"] == 1
            assert state.request_counts["POST /xrefs"] == 1
            assert state.request_counts["POST /cfg"] == 1
    finally:
        store.close()


def test_push_annotations_two_way_sync(tmp_path: Path) -> None:
    annotations = [
        AnnotationRecord(
            id="ann-1",
            sample_sha256=SHA_A,
            address=0x401100,
            kind="rename",
            value="rc4_decrypt_c2_config",
            verified=True,
            source="unicorn",
        ),
        AnnotationRecord(
            id="ann-2",
            sample_sha256=SHA_A,
            address=0x401124,
            kind="decoded_value",
            value="https://c2.example.invalid/gate",
            verified=True,
            source="unicorn",
        ),
        AnnotationRecord(
            id="ann-3",
            sample_sha256=SHA_A,
            address=0x401140,
            kind="comment",
            value="Key schedule verified via Z3 solver",
            verified=True,
            source="angr",
        ),
        AnnotationRecord(
            id="ann-4",
            sample_sha256=SHA_A,
            address=0x401000,
            kind="tag",
            value="anti-debug",
            verified=False,
            source="analyst",
        ),
    ]

    with run_mock_bridge() as (url, state):
        backend = ExternalBridgeBackend(url, api_key=state.api_key)

        # Empty list is a clean no-op without hitting the network.
        empty_resp = backend.push_annotations([])
        assert empty_resp["ok"] is True
        assert empty_resp["pushed"] == 0
        assert state.request_counts["POST /annotations"] == 0

        resp = backend.push_annotations(annotations)
        assert resp == {"ok": True, "applied": 4}
        assert state.request_counts["POST /annotations"] == 1
        assert state.pushed_annotations == [
            {
                "address": "0x401100",
                "kind": "rename",
                "value": "rc4_decrypt_c2_config",
                "verified": True,
                "source": "unicorn",
            },
            {
                "address": "0x401124",
                "kind": "decoded_value",
                "value": "https://c2.example.invalid/gate",
                "verified": True,
                "source": "unicorn",
            },
            {
                "address": "0x401140",
                "kind": "comment",
                "value": "Key schedule verified via Z3 solver",
                "verified": True,
                "source": "angr",
            },
            {
                "address": "0x401000",
                "kind": "tag",
                "value": "anti-debug",
                "verified": False,
                "source": "analyst",
            },
        ]
