"""Rikune optional Frida runtime observation bridge.

Standalone drop-in script (zero mandatory third-party dependencies) that:
  1. Attaches to or spawns a target process via ``frida`` (optional runtime import)
     to observe hooked function calls, decrypted buffers, and HTTP/TLS plaintext.
  2. Converts captured runtime observations directly into Rikune-compatible
     annotations (``decoded_value``, ``comment``, ``rename``, ``tag``) for JSON
     export (``--out-annotations``) or live bridge push (``--push-to-rikune``).
  3. Exposes a localhost-only HTTP JSON server (matching ``ida_rikune_bridge.py``
     and ``ghidra_rikune_bridge.py`` security and header conventions) for live
     polling or event ingestion.
  4. Provides a zero-dependency ``--self-test`` / ``--dry-run`` mode that works
     even when ``frida`` is not installed.

Environment variables:
  RIKUNE_BRIDGE_HOST     Bind address (default: 127.0.0.1)
  RIKUNE_BRIDGE_PORT     Bind port    (default: 18767)
  RIKUNE_BRIDGE_API_KEY  Optional shared secret checked via Bearer / X-API-Key
  RIKUNE_BRIDGE_URL      Optional default URL for --push-to-rikune
"""

from __future__ import annotations

import argparse
import contextlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BRIDGE_VERSION = "2.3.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18767
MAX_REQUEST_BYTES = 10 * 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _parse_int_address(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = str(value).strip()
    if not text:
        return None
    lower = text.lower()
    if lower.startswith(("sub_", "fun_")):
        text = "0x" + lower[4:]
    try:
        parsed = int(text, 16) if text.lower().startswith("0x") else int(text, 0)
        return parsed if parsed >= 0 else None
    except ValueError:
        return None


def _printable_preview(data: bytes, *, max_bytes: int = 256) -> str | None:
    if not data:
        return None
    sample = data[:max_bytes].rstrip(b"\x00")
    if not sample:
        return None
    ok = sum(1 for b in sample if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if ok / len(sample) >= 0.85:
        return sample.decode("utf-8", errors="replace")
    return None


def has_frida() -> bool:
    """Return True if the optional ``frida`` Python binding is importable."""
    try:
        import frida  # noqa: F401
    except ImportError:
        return False
    return True


def require_frida() -> Any:
    """Import and return ``frida`` or raise a clear installation error."""
    try:
        import frida
    except ImportError as exc:
        raise RuntimeError(
            "The optional 'frida' package is not installed. Install it with "
            "'pip install frida' to attach to live processes, or run with "
            "--self-test / --dry-run to validate offline export and HTTP bridge workflows."
        ) from exc
    return frida


# ---------------------------------------------------------------------------
# Runtime event normalization & Rikune annotation conversion
# ---------------------------------------------------------------------------


def normalize_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw Frida agent or collector event into a canonical dict."""
    event_type = str(raw.get("event_type") or raw.get("type") or "hook_call").strip().lower()
    addr = _parse_int_address(raw.get("address"))
    symbol = str(raw.get("symbol") or raw.get("name") or "").strip() or None
    module = str(raw.get("module") or "").strip() or None

    buffer_hex: str | None = None
    buffer_ascii: str | None = None

    raw_hex = raw.get("buffer_hex")
    raw_bytes = raw.get("buffer")
    if isinstance(raw_hex, str) and raw_hex.strip():
        clean_hex = raw_hex.strip().replace(" ", "")
        try:
            decoded = bytes.fromhex(clean_hex)
            buffer_hex = decoded.hex()
            buffer_ascii = (
                str(raw["buffer_ascii"])
                if raw.get("buffer_ascii") is not None
                else _printable_preview(decoded)
            )
        except ValueError:
            buffer_hex = clean_hex
            buffer_ascii = str(raw["buffer_ascii"]) if raw.get("buffer_ascii") is not None else None
    elif isinstance(raw_bytes, (bytes, bytearray)):
        buf = bytes(raw_bytes)
        buffer_hex = buf.hex()
        buffer_ascii = _printable_preview(buf)
    elif isinstance(raw.get("plaintext"), str):
        pt = str(raw["plaintext"])
        buffer_ascii = pt
        buffer_hex = pt.encode("utf-8", errors="replace").hex()
    elif raw.get("buffer_ascii") is not None:
        buffer_ascii = str(raw["buffer_ascii"])

    args = raw.get("args")
    if not isinstance(args, list):
        args = [] if args is None else [args]

    return {
        "timestamp": str(raw.get("timestamp") or _utc_now_iso()),
        "event_type": event_type,
        "address": addr if addr is not None else 0,
        "address_hex": hex(addr if addr is not None else 0),
        "symbol": symbol,
        "module": module,
        "args": args,
        "retval": raw.get("retval"),
        "buffer_hex": buffer_hex,
        "buffer_ascii": buffer_ascii,
        "direction": str(raw["direction"]).strip() if raw.get("direction") else None,
        "endpoint": str(raw["endpoint"]).strip() if raw.get("endpoint") else None,
        "details": str(raw["details"]).strip() if raw.get("details") else None,
    }


def event_to_annotation(
    event: dict[str, Any],
    *,
    sample_sha256: str = "",
    source: str = "frida-bridge",
) -> dict[str, Any]:
    """Convert a normalized runtime event into a Rikune-compatible annotation dict."""
    norm = normalize_event(event)
    etype = norm["event_type"]
    addr = int(norm["address"])
    symbol = norm["symbol"]
    module = norm["module"]
    target_label = f"{module}!{symbol}" if (module and symbol) else (symbol or hex(addr))

    kind = "comment"
    value = ""

    if etype in ("decrypted_buffer", "tls_plaintext", "http_capture", "buffer"):
        kind = "decoded_value"
        preview = norm["buffer_ascii"] or (
            f"hex:{norm['buffer_hex'][:128]}" if norm["buffer_hex"] else "<empty>"
        )
        prefix_parts = [etype]
        if norm["direction"]:
            prefix_parts.append(norm["direction"])
        if norm["endpoint"]:
            prefix_parts.append(norm["endpoint"])
        if symbol:
            prefix_parts.append(target_label)
        value = f"[{' | '.join(prefix_parts)}] {preview}"
    elif etype == "symbol_resolve" and symbol:
        kind = "rename"
        value = symbol
    elif etype == "hook_call":
        kind = "comment"
        arg_text = ", ".join(str(a) for a in norm["args"])
        ret_text = f" -> {norm['retval']}" if norm["retval"] is not None else ""
        detail_text = f" ({norm['details']})" if norm["details"] else ""
        value = f"{target_label}({arg_text}){ret_text}{detail_text}"
    else:
        kind = "tag" if etype == "tag" else "comment"
        value = norm["details"] or norm["buffer_ascii"] or f"{etype} @ {target_label}"

    return {
        "address": addr,
        "address_hex": hex(addr),
        "kind": kind,
        "value": value,
        "verified": True,
        "source": source,
        "sample_sha256": sample_sha256,
        "event_type": etype,
        "timestamp": norm["timestamp"],
    }


def events_to_rikune_payload(
    events: list[dict[str, Any]],
    *,
    sample_sha256: str = "",
    target: str = "",
    source: str = "frida-bridge",
) -> dict[str, Any]:
    """Build a Rikune-compatible annotation export bundle from runtime events."""
    normalized = [normalize_event(ev) for ev in events]
    annotations = [
        event_to_annotation(ev, sample_sha256=sample_sha256, source=source) for ev in normalized
    ]
    return {
        "schema_version": 1,
        "bridge": "frida",
        "bridge_version": BRIDGE_VERSION,
        "generated_at": _utc_now_iso(),
        "target": target,
        "sample_sha256": sample_sha256,
        "event_count": len(normalized),
        "annotation_count": len(annotations),
        "annotations": annotations,
        "events": normalized,
    }


def export_annotations_json(
    events: list[dict[str, Any]],
    out_path: str | Path,
    *,
    sample_sha256: str = "",
    target: str = "",
    source: str = "frida-bridge",
) -> Path:
    """Write captured runtime events and Rikune annotations to a JSON file."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = events_to_rikune_payload(
        events,
        sample_sha256=sample_sha256,
        target=target,
        source=source,
    )
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def push_annotations_to_rikune(
    events: list[dict[str, Any]],
    bridge_url: str,
    *,
    api_key: str | None = None,
    sample_sha256: str = "",
    source: str = "frida-bridge",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Push converted runtime annotations to a Rikune-compatible bridge ``POST /annotations``."""
    parsed = urllib.parse.urlsplit(bridge_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported Rikune bridge URL (expected http/https): {bridge_url!r}")

    annotations = [
        {
            "address": ann["address_hex"],
            "kind": ann["kind"],
            "value": ann["value"],
            "verified": ann["verified"],
            "source": ann["source"],
        }
        for ann in (
            event_to_annotation(ev, sample_sha256=sample_sha256, source=source) for ev in events
        )
    ]

    endpoint = bridge_url.rstrip("/") + "/annotations"
    body = json.dumps({"annotations": annotations}).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
        headers["X-API-Key"] = api_key
    if sample_sha256:
        headers["X-Rikune-Sample-SHA256"] = sample_sha256

    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    hostname = (parsed.hostname or "").lower()
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if hostname in _LOOPBACK_HOSTS
        else urllib.request.build_opener()
    )
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310
        raw = resp.read().decode("utf-8", errors="replace")
        parsed_resp = json.loads(raw) if raw.strip() else {"ok": True}
        if isinstance(parsed_resp, dict):
            return parsed_resp
        return {"ok": True, "pushed": len(annotations), "response": parsed_resp}


# ---------------------------------------------------------------------------
# Frida JS instrumentation script builder
# ---------------------------------------------------------------------------


def build_frida_agent_script(
    hooks: list[str] | None = None,
    *,
    capture_tls: bool = True,
    max_buffer_bytes: int = 512,
) -> str:
    """Generate a Frida JavaScript agent script for function & TLS/HTTP observation."""
    hook_list = json.dumps(hooks or [])
    tls_flag = "true" if capture_tls else "false"
    max_buf = max(16, int(max_buffer_bytes))
    return f"""'use strict';
const HOOKS = {hook_list};
const CAPTURE_TLS = {tls_flag};
const MAX_BUF = {max_buf};

function bytesToHex(ptrVal, len) {{
  if (!ptrVal || ptrVal.isNull() || len <= 0) return '';
  const n = Math.min(len, MAX_BUF);
  const raw = ptrVal.readByteArray(n);
  if (!raw) return '';
  const u8 = new Uint8Array(raw);
  let out = '';
  for (let i = 0; i < u8.length; i++) {{
    out += u8[i].toString(16).padStart(2, '0');
  }}
  return out;
}}

function attachSymbol(spec) {{
  let addr = null;
  if (spec.startsWith('0x') || spec.startsWith('0X')) {{
    addr = ptr(spec);
  }} else {{
    addr = Module.findExportByName(null, spec);
  }}
  if (!addr) return;
  Interceptor.attach(addr, {{
    onEnter(args) {{
      this._args = [args[0].toString(), args[1].toString(), args[2].toString()];
    }},
    onLeave(retval) {{
      send({{
        event_type: 'hook_call',
        address: addr.toString(),
        symbol: spec,
        args: this._args,
        retval: retval ? retval.toString() : null
      }});
    }}
  }});
}}

for (const spec of HOOKS) {{
  try {{ attachSymbol(spec); }} catch (_e) {{}}
}}

if (CAPTURE_TLS) {{
  for (const api of ['SSL_write', 'SSL_read', 'PR_Write', 'PR_Read']) {{
    const addr = Module.findExportByName(null, api);
    if (!addr) continue;
    const isWrite = api.toLowerCase().includes('write');
    Interceptor.attach(addr, {{
      onEnter(args) {{
        this._buf = args[1];
        this._len = args[2].toInt32();
      }},
      onLeave(retval) {{
        const n = retval.toInt32();
        if (n > 0) {{
          send({{
            event_type: 'tls_plaintext',
            address: addr.toString(),
            symbol: api,
            direction: isWrite ? 'outbound' : 'inbound',
            buffer_hex: bytesToHex(this._buf, n)
          }});
        }}
      }}
    }});
  }}
}}
"""


# ---------------------------------------------------------------------------
# Thread-safe observation store & localhost HTTP JSON server
# ---------------------------------------------------------------------------


def _authorize_request(headers: Any, api_key: str | None) -> bool:
    if not api_key:
        return True
    auth = headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[len("Bearer ") :].strip()
        if hmac.compare_digest(token, api_key):
            return True
    x_key = headers.get("X-API-Key", "")
    return bool(x_key and hmac.compare_digest(x_key.strip(), api_key))


class ObservationStore:
    """Thread-safe in-memory buffer of runtime observations and derived annotations."""

    def __init__(self, *, sample_sha256: str = "", target: str = "") -> None:
        self._lock = threading.Lock()
        self._events: list[dict[str, Any]] = []
        self._extra_annotations: list[dict[str, Any]] = []
        self.sample_sha256 = sample_sha256
        self.target = target

    def record_event(self, raw_event: dict[str, Any]) -> dict[str, Any]:
        norm = normalize_event(raw_event)
        with self._lock:
            self._events.append(norm)
        return norm

    def list_events(self, *, limit: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._events)
        if limit is not None:
            return items[: max(0, limit)]
        return items

    def list_annotations(self, *, sample_sha256: str | None = None) -> list[dict[str, Any]]:
        sha = sample_sha256 if sample_sha256 is not None else self.sample_sha256
        with self._lock:
            events_copy = list(self._events)
            extras = list(self._extra_annotations)
        derived = [event_to_annotation(ev, sample_sha256=sha) for ev in events_copy]
        return derived + extras

    def apply_annotations(self, annotations: list[dict[str, Any]]) -> dict[str, Any]:
        applied = 0
        with self._lock:
            for item in annotations:
                if isinstance(item, dict):
                    self._extra_annotations.append(dict(item))
                    applied += 1
        return {"ok": True, "applied": applied, "total": len(self._extra_annotations)}


def make_request_handler(
    store: ObservationStore,
    *,
    api_key: str | None = None,
) -> type[BaseHTTPRequestHandler]:
    """Create a localhost HTTP JSON handler matching Rikune's bridge conventions."""

    class RikuneFridaBridgeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status_code: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if _authorize_request(self.headers, api_key):
                return True
            self._send_json(401, {"ok": False, "error": "unauthorized"})
            return False

        def _read_json_body(self) -> dict[str, Any] | None:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                return None
            if length < 0 or length > MAX_REQUEST_BYTES:
                self._send_json(413, {"ok": False, "error": "request body too large"})
                return None
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"ok": False, "error": f"invalid JSON: {exc}"})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"ok": False, "error": "JSON body must be an object"})
                return None
            return data

        def do_GET(self) -> None:
            if not self._check_auth():
                return

            parsed = urllib.parse.urlsplit(self.path)
            route = parsed.path.rstrip("/") or "/"
            query = urllib.parse.parse_qs(parsed.query)

            if route == "/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "backend": "frida",
                        "version": BRIDGE_VERSION,
                        "frida_available": has_frida(),
                        "event_count": len(store.list_events()),
                    },
                )
                return

            if route == "/events":
                limit: int | None = None
                if "limit" in query:
                    try:
                        limit = max(0, int(query["limit"][0]))
                    except ValueError:
                        self._send_json(400, {"ok": False, "error": "invalid limit parameter"})
                        return
                self._send_json(200, {"events": store.list_events(limit=limit)})
                return

            if route == "/annotations":
                sha = query["sample_sha256"][0] if "sample_sha256" in query else None
                self._send_json(200, {"annotations": store.list_annotations(sample_sha256=sha)})
                return

            self._send_json(404, {"ok": False, "error": f"unknown route GET {route}"})

        def do_POST(self) -> None:
            if not self._check_auth():
                return

            parsed = urllib.parse.urlsplit(self.path)
            route = parsed.path.rstrip("/") or "/"
            body = self._read_json_body()
            if body is None:
                return

            if route == "/events":
                items: list[Any] = []
                if isinstance(body.get("events"), list):
                    items = body["events"]
                elif isinstance(body.get("event"), dict):
                    items = [body["event"]]
                else:
                    self._send_json(
                        400,
                        {"ok": False, "error": "expected 'event' object or 'events' list"},
                    )
                    return
                recorded = [
                    store.record_event(item) for item in items if isinstance(item, dict)
                ]
                self._send_json(200, {"ok": True, "recorded": len(recorded), "events": recorded})
                return

            if route == "/annotations":
                anns = body.get("annotations")
                if not isinstance(anns, list):
                    self._send_json(
                        400,
                        {"ok": False, "error": "field 'annotations' must be a list"},
                    )
                    return
                result = store.apply_annotations(anns)
                self._send_json(200, result)
                return

            self._send_json(404, {"ok": False, "error": f"unknown route POST {route}"})

    return RikuneFridaBridgeHandler


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class FridaBridgeServer:
    """Lifecycle wrapper around the threaded localhost Frida observation HTTP server."""

    def __init__(
        self,
        store: ObservationStore,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        api_key: str | None = None,
    ) -> None:
        self.store = store
        self.host = host
        self.api_key = api_key if api_key else None
        handler_cls = make_request_handler(store, api_key=self.api_key)
        self._httpd = _ReusableThreadingHTTPServer((host, port), handler_cls)
        self._thread: threading.Thread | None = None

    @property
    def server_address(self) -> tuple[str, int]:
        addr = self._httpd.server_address
        return (str(addr[0]), int(addr[1]))

    @property
    def port(self) -> int:
        return self.server_address[1]

    @property
    def url(self) -> str:
        return f"http://{self.server_address[0]}:{self.server_address[1]}"

    def start(self) -> FridaBridgeServer:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(
                target=self._httpd.serve_forever,
                name="rikune-frida-bridge",
                daemon=True,
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> FridaBridgeServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Live Frida attachment & zero-dependency self-test mode
# ---------------------------------------------------------------------------


def _synthetic_self_test_events() -> list[dict[str, Any]]:
    return [
        {
            "event_type": "hook_call",
            "address": "0x401200",
            "module": "sample.exe",
            "symbol": "decrypt_config",
            "args": ["0x7ffe0100", "0x40"],
            "retval": "0x0",
            "details": "config block decrypted",
        },
        {
            "event_type": "decrypted_buffer",
            "address": "0x401288",
            "module": "sample.exe",
            "symbol": "decrypt_config",
            "plaintext": "c2=https://beacon.example.invalid/api/v1;sleep=30",
        },
        {
            "event_type": "tls_plaintext",
            "address": "0x7ff812340000",
            "module": "libssl.so",
            "symbol": "SSL_write",
            "direction": "outbound",
            "endpoint": "beacon.example.invalid:443",
            "plaintext": "POST /api/v1/checkin HTTP/1.1\r\nHost: beacon.example.invalid\r\n\r\n",
        },
    ]


def run_self_test(
    *,
    out_annotations: str | None = None,
    push_url: str | None = None,
    api_key: str | None = None,
    sample_sha256: str = "",
) -> dict[str, Any]:
    """Run an offline self-test exercising event normalization, HTTP server, and export."""
    store = ObservationStore(sample_sha256=sample_sha256, target="self-test")
    for raw in _synthetic_self_test_events():
        store.record_event(raw)

    test_key = api_key or "rikune-selftest-token"
    with FridaBridgeServer(store, host=DEFAULT_HOST, port=0, api_key=test_key) as server:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            f"{server.url}/health",
            headers={"Authorization": f"Bearer {test_key}"},
            method="GET",
        )
        with opener.open(req, timeout=5.0) as resp:  # noqa: S310
            health = json.loads(resp.read().decode("utf-8"))

    events = store.list_events()
    payload = events_to_rikune_payload(events, sample_sha256=sample_sha256, target="self-test")

    exported_path: str | None = None
    if out_annotations:
        exported_path = str(
            export_annotations_json(
                events,
                out_annotations,
                sample_sha256=sample_sha256,
                target="self-test",
            )
        )

    push_result: dict[str, Any] | None = None
    if push_url:
        push_result = push_annotations_to_rikune(
            events,
            push_url,
            api_key=api_key,
            sample_sha256=sample_sha256,
        )

    return {
        "ok": bool(health.get("ok")),
        "mode": "self-test",
        "frida_available": has_frida(),
        "event_count": payload["event_count"],
        "annotation_count": payload["annotation_count"],
        "exported_annotations": exported_path,
        "push_result": push_result,
        "health": health,
    }


def attach_and_observe(
    target: str,
    *,
    spawn: bool = False,
    hooks: list[str] | None = None,
    script_path: str | None = None,
    capture_tls: bool = True,
    duration_seconds: float = 0.0,
    store: ObservationStore | None = None,
) -> ObservationStore:
    """Attach to or spawn *target* via Frida and record runtime observations."""
    frida = require_frida()
    obs_store = store if store is not None else ObservationStore(target=target)

    device = frida.get_local_device()
    pid: int | None = None
    if spawn:
        pid = int(device.spawn([target]))
        session = device.attach(pid)
    else:
        proc_target: int | str = int(target) if target.isdigit() else target
        session = device.attach(proc_target)

    js_source = (
        Path(script_path).read_text(encoding="utf-8")
        if script_path
        else build_frida_agent_script(hooks, capture_tls=capture_tls)
    )
    script = session.create_script(js_source)

    def _on_message(message: dict[str, Any], data: bytes | None) -> None:
        if message.get("type") != "send":
            return
        payload = message.get("payload")
        if isinstance(payload, dict):
            if data and "buffer_hex" not in payload:
                payload = {**payload, "buffer": data}
            obs_store.record_event(payload)

    script.on("message", _on_message)
    script.load()
    if spawn and pid is not None:
        device.resume(pid)

    try:
        if duration_seconds > 0:
            time.sleep(duration_seconds)
        else:
            while True:
                time.sleep(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        with contextlib.suppress(Exception):
            script.unload()
        with contextlib.suppress(Exception):
            session.detach()

    return obs_store


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frida_rikune_bridge.py",
        description="Rikune optional Frida runtime observation bridge.",
    )
    parser.add_argument("-t", "--target", help="Target PID, process name, or binary path")
    parser.add_argument("--spawn", action="store_true", help="Spawn target instead of attaching")
    parser.add_argument(
        "--hook",
        action="append",
        default=[],
        help="Symbol name or hex address to hook (repeatable)",
    )
    parser.add_argument("--script", help="Custom Frida JS instrumentation script path")
    parser.add_argument(
        "--no-tls",
        action="store_true",
        help="Disable automatic TLS/HTTP plaintext hooks",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Observation duration in seconds (0 = until Ctrl+C)",
    )
    parser.add_argument(
        "--sample-sha256",
        default="",
        help="Sample SHA-256 to tag exported Rikune annotations",
    )
    parser.add_argument(
        "--out-annotations",
        help="Write captured runtime events and Rikune annotations to this JSON file",
    )
    parser.add_argument(
        "--push-to-rikune",
        default=os.environ.get("RIKUNE_BRIDGE_URL") or None,
        help="Push captured annotations to a Rikune bridge URL (POST /annotations)",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Expose captured observations over a localhost HTTP JSON server",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("RIKUNE_BRIDGE_HOST", DEFAULT_HOST),
        help=f"HTTP bridge bind host (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("RIKUNE_BRIDGE_PORT", str(DEFAULT_PORT))),
        help=f"HTTP bridge bind port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("RIKUNE_BRIDGE_API_KEY") or None,
        help="Optional shared API key for Bearer / X-API-Key authentication",
    )
    parser.add_argument(
        "--self-test",
        "--dry-run",
        dest="self_test",
        action="store_true",
        help="Run offline self-test without requiring Frida to be installed",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        summary = run_self_test(
            out_annotations=args.out_annotations,
            push_url=args.push_to_rikune,
            api_key=args.api_key,
            sample_sha256=args.sample_sha256,
        )
        print(json.dumps(summary, indent=2))
        return 0 if summary.get("ok") else 1

    store = ObservationStore(sample_sha256=args.sample_sha256, target=args.target or "")
    server: FridaBridgeServer | None = None
    if args.serve:
        server = FridaBridgeServer(store, host=args.host, port=args.port, api_key=args.api_key)
        server.start()
        auth_state = "enabled" if server.api_key else "disabled"
        print(f"[rikune-frida-bridge] Listening on {server.url} (auth={auth_state})")

    try:
        if args.target:
            attach_and_observe(
                args.target,
                spawn=args.spawn,
                hooks=args.hook,
                script_path=args.script,
                capture_tls=not args.no_tls,
                duration_seconds=args.duration,
                store=store,
            )
        elif server is not None:
            while True:
                time.sleep(0.25)
        else:
            parser.print_help()
            return 2
    except KeyboardInterrupt:
        pass
    except RuntimeError as exc:
        print(f"[rikune-frida-bridge] Error: {exc}", file=sys.stderr)
        return 1
    finally:
        if server is not None:
            server.stop()

    events = store.list_events()
    if args.out_annotations:
        out_file = export_annotations_json(
            events,
            args.out_annotations,
            sample_sha256=args.sample_sha256,
            target=args.target or "",
        )
        print(f"[rikune-frida-bridge] Exported {len(events)} event(s) to {out_file}")

    if args.push_to_rikune and events:
        resp = push_annotations_to_rikune(
            events,
            args.push_to_rikune,
            api_key=args.api_key,
            sample_sha256=args.sample_sha256,
        )
        print(f"[rikune-frida-bridge] Pushed annotations: {json.dumps(resp)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
