"""Rikune live HTTP JSON bridge for IDA Pro (IDAPython 3).

Exposes the active IDA database over a localhost-only HTTP JSON server matching
``rikune.backends.bridge.ExternalBridgeBackend`` with zero third-party
dependencies.

Usage inside IDA Pro:
  - One-shot: ``File -> Script file...`` and select ``ida_rikune_bridge.py``.
  - Plugin:   Copy ``ida_rikune_bridge.py`` into IDA's ``plugins/`` directory.

Environment variables:
  RIKUNE_BRIDGE_HOST     Bind address (default: 127.0.0.1)
  RIKUNE_BRIDGE_PORT     Bind port    (default: 18765)
  RIKUNE_BRIDGE_API_KEY  Optional shared secret checked via Bearer / X-API-Key
"""

from __future__ import annotations

import hmac
import json
import os
import threading
import urllib.parse
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol, TypeVar

BRIDGE_VERSION = "2.0.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18765
MAX_REQUEST_BYTES = 10 * 1024 * 1024

_T = TypeVar("_T")


class BridgeAdapter(Protocol):
    """Protocol implemented by ``_IDAAdapter`` and testable fake adapters."""

    def version(self) -> str: ...

    def list_functions(self) -> list[dict[str, Any]]: ...

    def decompile(self, target: str, *, include_disasm: bool = False) -> dict[str, Any]: ...

    def disassemble(self, target: str) -> dict[str, Any]: ...

    def xrefs(self, target: str) -> dict[str, Any]: ...

    def cfg(self, target: str) -> dict[str, Any]: ...

    def apply_annotations(self, annotations: list[dict[str, Any]]) -> dict[str, Any]: ...


def _parse_int_address(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = str(value).strip()
    if not text:
        return None
    lower = text.lower()
    if lower.startswith("sub_"):
        text = "0x" + lower[4:]
    try:
        parsed = int(text, 16) if text.lower().startswith("0x") else int(text, 0)
        return parsed if parsed >= 0 else None
    except ValueError:
        return None


def _merge_comment(existing: str | None, addition: str) -> str:
    clean_existing = (existing or "").strip()
    clean_addition = addition.strip()
    if not clean_existing:
        return clean_addition
    if clean_addition in clean_existing:
        return clean_existing
    return f"{clean_existing}\n{clean_addition}"


def _format_annotation_comment(kind: str, value: str, *, verified: bool, source: str) -> str:
    badge = "verified" if verified else "unverified"
    src = source.strip() or "rikune"
    if kind == "decoded_value":
        return f"[rikune:decoded ({src}, {badge})] {value}"
    if kind == "tag":
        return f"[rikune:tag ({src})] {value}"
    return f"[rikune:{src} ({badge})] {value}"


def _has_ida() -> bool:
    try:
        import ida_kernwin  # type: ignore[import-not-found]  # noqa: F401
        import idaapi  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        return False
    return True


def _run_in_ida_main_thread(fn: Callable[[], _T], *, write: bool = False) -> _T:
    """Execute *fn* on IDA's main UI thread via ``ida_kernwin.execute_sync``."""
    import ida_kernwin  # type: ignore[import-not-found]

    result_box: list[_T] = []
    error_box: list[BaseException] = []

    def _runner() -> int:
        try:
            result_box.append(fn())
        except BaseException as exc:  # noqa: BLE001
            error_box.append(exc)
        return 1

    flag = ida_kernwin.MFF_WRITE if write else ida_kernwin.MFF_READ
    ida_kernwin.execute_sync(_runner, flag)
    if error_box:
        raise error_box[0]
    return result_box[0]


class _IDAAdapter:
    """Live IDAPython adapter executing all database access safely on IDA's main thread."""

    def version(self) -> str:
        def _impl() -> str:
            import ida_kernwin  # type: ignore[import-not-found]

            getter = getattr(ida_kernwin, "get_kernel_version", None)
            if callable(getter):
                ver = str(getter())
                if ver:
                    return f"ida-{ver}"
            return BRIDGE_VERSION

        return _run_in_ida_main_thread(_impl, write=False)

    @staticmethod
    def _resolve_ea(target: str) -> int | None:
        import ida_name  # type: ignore[import-not-found]
        import idaapi  # type: ignore[import-not-found]

        ea = _parse_int_address(target)
        if ea is not None:
            return ea
        name_ea = ida_name.get_name_ea(idaapi.BADADDR, target.strip())
        if name_ea != idaapi.BADADDR:
            return int(name_ea)
        return None

    def _resolve_function(self, target: str) -> Any:
        import ida_funcs  # type: ignore[import-not-found]

        ea = self._resolve_ea(target)
        if ea is None:
            raise LookupError(f"Function not found: {target}")
        func = ida_funcs.get_func(ea)
        if func is None:
            raise LookupError(f"No function at target: {target}")
        return func

    @staticmethod
    def _disassemble_func_body(func: Any) -> str:
        import ida_lines  # type: ignore[import-not-found]
        import idautils  # type: ignore[import-not-found]

        lines: list[str] = []
        for item_ea in idautils.FuncItems(func.start_ea):
            raw_line = ida_lines.generate_disasm_line(item_ea, 0) or ""
            clean_line = ida_lines.tag_remove(raw_line).strip()
            lines.append(f"0x{item_ea:x}: {clean_line}")
        return "\n".join(lines)

    @staticmethod
    def _collect_xrefs_for_ea(ea: int, func: Any | None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        import ida_funcs  # type: ignore[import-not-found]
        import ida_name  # type: ignore[import-not-found]
        import idautils  # type: ignore[import-not-found]

        callers: list[dict[str, Any]] = []
        seen_callers: set[int] = set()
        for ref_ea in idautils.CodeRefsTo(ea, False):
            caller_fn = ida_funcs.get_func(ref_ea)
            caller_addr = int(caller_fn.start_ea) if caller_fn is not None else int(ref_ea)
            if caller_addr in seen_callers or caller_addr == ea:
                continue
            seen_callers.add(caller_addr)
            caller_name = (
                ida_funcs.get_func_name(caller_addr)
                or ida_name.get_name(caller_addr)
                or f"sub_{caller_addr:x}"
            )
            callers.append({"address": hex(caller_addr), "name": caller_name, "type": "call"})

        callees: list[dict[str, Any]] = []
        seen_callees: set[int] = set()
        if func is not None:
            for item_ea in idautils.FuncItems(func.start_ea):
                for target_ea in idautils.CodeRefsFrom(item_ea, False):
                    if func.start_ea <= target_ea < func.end_ea:
                        continue
                    callee_fn = ida_funcs.get_func(target_ea)
                    callee_addr = int(callee_fn.start_ea) if callee_fn is not None else int(target_ea)
                    if callee_addr in seen_callees or callee_addr == func.start_ea:
                        continue
                    seen_callees.add(callee_addr)
                    callee_name = (
                        ida_funcs.get_func_name(callee_addr)
                        or ida_name.get_name(callee_addr)
                        or f"sub_{callee_addr:x}"
                    )
                    callees.append({"address": hex(callee_addr), "name": callee_name, "type": "call"})

        return callers, callees

    def list_functions(self) -> list[dict[str, Any]]:
        def _impl() -> list[dict[str, Any]]:
            import ida_funcs  # type: ignore[import-not-found]
            import ida_segment  # type: ignore[import-not-found]
            import idautils  # type: ignore[import-not-found]
            import idc  # type: ignore[import-not-found]

            items: list[dict[str, Any]] = []
            for start_ea in idautils.Functions():
                func = ida_funcs.get_func(start_ea)
                if func is None:
                    continue
                name = ida_funcs.get_func_name(start_ea) or f"sub_{start_ea:x}"
                seg = ida_segment.getseg(start_ea)
                is_extern_seg = seg is not None and seg.type == ida_segment.SEG_XTRN
                is_import = bool(is_extern_seg or name.startswith("__imp_"))
                is_thunk = bool(func.flags & ida_funcs.FUNC_THUNK)
                callers, callees = self._collect_xrefs_for_ea(int(start_ea), func)
                signature = idc.get_type(start_ea) or None
                items.append(
                    {
                        "address": hex(int(start_ea)),
                        "name": name,
                        "size": max(0, int(func.end_ea - func.start_ea)),
                        "signature": signature,
                        "callers_count": len(callers),
                        "callees_count": len(callees),
                        "is_import": is_import,
                        "is_thunk": is_thunk,
                    }
                )
            return items

        return _run_in_ida_main_thread(_impl, write=False)

    def decompile(self, target: str, *, include_disasm: bool = False) -> dict[str, Any]:
        def _impl() -> dict[str, Any]:
            import ida_funcs  # type: ignore[import-not-found]
            import ida_lines  # type: ignore[import-not-found]
            import idc  # type: ignore[import-not-found]

            func = self._resolve_function(target)
            ea = int(func.start_ea)
            name = ida_funcs.get_func_name(ea) or f"sub_{ea:x}"
            signature = idc.get_type(ea) or None
            pseudocode = ""

            try:
                import ida_hexrays  # type: ignore[import-not-found]

                if ida_hexrays.init_hexrays_plugin():
                    cfunc = ida_hexrays.decompile(ea)
                    if cfunc is not None:
                        pseudocode = ida_lines.tag_remove(str(cfunc))
            except Exception:  # noqa: BLE001
                pseudocode = ""

            disassembly = self._disassemble_func_body(func) if include_disasm else None
            if not pseudocode:
                fallback = disassembly if disassembly is not None else self._disassemble_func_body(func)
                pseudocode = f"// Hex-Rays unavailable for {name} ({hex(ea)})\n{fallback}"

            callers, callees = self._collect_xrefs_for_ea(ea, func)
            return {
                "address": hex(ea),
                "name": name,
                "signature": signature,
                "pseudocode": pseudocode,
                "disassembly": disassembly,
                "callers": callers,
                "callees": callees,
            }

        return _run_in_ida_main_thread(_impl, write=False)

    def disassemble(self, target: str) -> dict[str, Any]:
        def _impl() -> dict[str, Any]:
            import ida_funcs  # type: ignore[import-not-found]

            func = self._resolve_function(target)
            ea = int(func.start_ea)
            name = ida_funcs.get_func_name(ea) or f"sub_{ea:x}"
            return {
                "address": hex(ea),
                "name": name,
                "disassembly": self._disassemble_func_body(func),
            }

        return _run_in_ida_main_thread(_impl, write=False)

    def xrefs(self, target: str) -> dict[str, Any]:
        def _impl() -> dict[str, Any]:
            import ida_funcs  # type: ignore[import-not-found]
            import ida_name  # type: ignore[import-not-found]

            ea = self._resolve_ea(target)
            if ea is None:
                raise LookupError(f"Target not found: {target}")
            func = ida_funcs.get_func(ea)
            anchor_ea = int(func.start_ea) if func is not None else ea
            name = (
                ida_funcs.get_func_name(anchor_ea)
                or ida_name.get_name(anchor_ea)
                or f"sub_{anchor_ea:x}"
            )
            callers, callees = self._collect_xrefs_for_ea(anchor_ea, func)
            return {
                "address": hex(anchor_ea),
                "name": name,
                "callers": callers,
                "callees": callees,
            }

        return _run_in_ida_main_thread(_impl, write=False)

    def cfg(self, target: str) -> dict[str, Any]:
        def _impl() -> dict[str, Any]:
            import ida_funcs  # type: ignore[import-not-found]
            import ida_gdl  # type: ignore[import-not-found]
            import ida_lines  # type: ignore[import-not-found]
            import idautils  # type: ignore[import-not-found]

            func = self._resolve_function(target)
            ea = int(func.start_ea)
            name = ida_funcs.get_func_name(ea) or f"sub_{ea:x}"
            blocks: list[dict[str, Any]] = []

            for block in ida_gdl.FlowChart(func):
                instructions: list[str] = []
                for head_ea in idautils.Heads(block.start_ea, block.end_ea):
                    raw_line = ida_lines.generate_disasm_line(head_ea, 0) or ""
                    clean_line = ida_lines.tag_remove(raw_line).strip()
                    if clean_line:
                        instructions.append(clean_line)

                succs = [int(succ.start_ea) for succ in block.succs()]
                jump_target: str | None = None
                fail_target: str | None = None
                if len(succs) == 1:
                    jump_target = hex(succs[0])
                elif len(succs) >= 2:
                    fallthrough = int(block.end_ea)
                    if fallthrough in succs:
                        fail_target = hex(fallthrough)
                        others = [s for s in succs if s != fallthrough]
                        jump_target = hex(others[0]) if others else hex(succs[0])
                    else:
                        jump_target = hex(succs[0])
                        fail_target = hex(succs[1])

                blocks.append(
                    {
                        "address": hex(int(block.start_ea)),
                        "size": max(0, int(block.end_ea - block.start_ea)),
                        "instructions": instructions,
                        "jump_target": jump_target,
                        "fail_target": fail_target,
                    }
                )

            return {
                "address": hex(ea),
                "name": name,
                "blocks": blocks,
            }

        return _run_in_ida_main_thread(_impl, write=False)

    def apply_annotations(self, annotations: list[dict[str, Any]]) -> dict[str, Any]:
        def _impl() -> dict[str, Any]:
            import ida_bytes  # type: ignore[import-not-found]
            import ida_funcs  # type: ignore[import-not-found]
            import ida_kernwin  # type: ignore[import-not-found]
            import ida_name  # type: ignore[import-not-found]
            import idc  # type: ignore[import-not-found]

            applied = 0
            failed = 0
            errors: list[str] = []

            for idx, item in enumerate(annotations):
                if not isinstance(item, dict):
                    failed += 1
                    errors.append(f"annotation[{idx}]: expected JSON object")
                    continue

                ea = _parse_int_address(item.get("address"))
                kind = str(item.get("kind", "")).strip().lower()
                value = str(item.get("value", "")).strip()
                verified = bool(item.get("verified", False))
                source = str(item.get("source", "rikune"))

                if ea is None or not value:
                    failed += 1
                    errors.append(f"annotation[{idx}]: invalid address or empty value")
                    continue

                try:
                    if kind == "rename":
                        flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE
                        ok = bool(ida_name.set_name(ea, value, flags))
                        if not ok:
                            raise RuntimeError(f"ida_name.set_name failed at {hex(ea)}")
                    elif kind in ("comment", "decoded_value"):
                        note = _format_annotation_comment(
                            kind, value, verified=verified, source=source
                        )
                        existing = ida_bytes.get_cmt(ea, True)
                        merged = _merge_comment(existing, note)
                        ida_bytes.set_cmt(ea, merged, True)
                    elif kind == "tag":
                        note = _format_annotation_comment(
                            kind, value, verified=verified, source=source
                        )
                        func = ida_funcs.get_func(ea)
                        if func is not None:
                            existing_fn = ida_funcs.get_func_cmt(func, True)
                            ida_funcs.set_func_cmt(func, _merge_comment(existing_fn, note), True)
                        else:
                            existing = ida_bytes.get_cmt(ea, True)
                            ida_bytes.set_cmt(ea, _merge_comment(existing, note), True)
                    elif kind == "type":
                        decl = value if value.endswith(";") else f"{value};"
                        ok = bool(idc.SetType(ea, decl))
                        if not ok:
                            raise RuntimeError(f"idc.SetType failed at {hex(ea)}: {value}")
                    else:
                        failed += 1
                        errors.append(f"annotation[{idx}]: unsupported kind '{kind}'")
                        continue
                    applied += 1
                except Exception as exc:  # noqa: BLE001
                    failed += 1
                    errors.append(f"annotation[{idx}] ({kind}@{hex(ea)}): {exc}")

            if applied > 0:
                for widget_id in (
                    getattr(ida_kernwin, "IWID_DISASM", None),
                    getattr(ida_kernwin, "IWID_FUNCS", None),
                ):
                    if widget_id is not None:
                        ida_kernwin.request_refresh(widget_id)

            return {
                "ok": failed == 0,
                "applied": applied,
                "failed": failed,
                "errors": errors,
            }

        return _run_in_ida_main_thread(_impl, write=True)


def _authorize_request(headers: Any, api_key: str | None) -> bool:
    """Validate optional Bearer and/or X-API-Key authentication in constant time."""
    if not api_key:
        return True

    auth = (headers.get("Authorization") or "").strip()
    x_key = (headers.get("X-API-Key") or "").strip()
    bearer_token = ""
    if auth.lower().startswith("bearer "):
        bearer_token = auth[7:].strip()

    if bearer_token and x_key:
        return hmac.compare_digest(bearer_token, api_key) and hmac.compare_digest(x_key, api_key)
    if bearer_token:
        return hmac.compare_digest(bearer_token, api_key)
    if x_key:
        return hmac.compare_digest(x_key, api_key)
    return False


def make_request_handler(
    adapter: BridgeAdapter,
    *,
    api_key: str | None = None,
    backend_name: str = "ida",
) -> type[BaseHTTPRequestHandler]:
    """Create an HTTP request handler class bound to *adapter* and optional *api_key*."""

    class RikuneIDABridgeHandler(BaseHTTPRequestHandler):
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

            try:
                if route == "/health":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "backend": backend_name,
                            "version": adapter.version(),
                        },
                    )
                    return

                if route == "/functions":
                    functions = list(adapter.list_functions())
                    limit_vals = query.get("limit")
                    if limit_vals:
                        try:
                            limit = max(0, int(limit_vals[0]))
                            functions = functions[:limit]
                        except ValueError:
                            self._send_json(400, {"ok": False, "error": "invalid limit parameter"})
                            return
                    self._send_json(200, {"functions": functions})
                    return

                self._send_json(404, {"ok": False, "error": f"unknown route GET {route}"})
            except LookupError as exc:
                self._send_json(404, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"ok": False, "error": str(exc)})

        def do_POST(self) -> None:
            if not self._check_auth():
                return

            parsed = urllib.parse.urlsplit(self.path)
            route = parsed.path.rstrip("/") or "/"
            body = self._read_json_body()
            if body is None:
                return

            try:
                if route == "/decompile":
                    target = str(body.get("target", "")).strip()
                    if not target:
                        self._send_json(400, {"ok": False, "error": "missing required field 'target'"})
                        return
                    include_disasm = bool(body.get("include_disasm", False))
                    result = adapter.decompile(target, include_disasm=include_disasm)
                    self._send_json(200, result)
                    return

                if route == "/disassemble":
                    target = str(body.get("target", "")).strip()
                    if not target:
                        self._send_json(400, {"ok": False, "error": "missing required field 'target'"})
                        return
                    result = adapter.disassemble(target)
                    self._send_json(200, result)
                    return

                if route == "/xrefs":
                    target = str(body.get("target", "")).strip()
                    if not target:
                        self._send_json(400, {"ok": False, "error": "missing required field 'target'"})
                        return
                    result = adapter.xrefs(target)
                    self._send_json(200, result)
                    return

                if route == "/cfg":
                    target = str(body.get("target", "")).strip()
                    if not target:
                        self._send_json(400, {"ok": False, "error": "missing required field 'target'"})
                        return
                    result = adapter.cfg(target)
                    self._send_json(200, result)
                    return

                if route == "/annotations":
                    anns = body.get("annotations")
                    if not isinstance(anns, list):
                        self._send_json(
                            400,
                            {"ok": False, "error": "field 'annotations' must be a list"},
                        )
                        return
                    result = adapter.apply_annotations(anns)
                    self._send_json(200, result)
                    return

                self._send_json(404, {"ok": False, "error": f"unknown route POST {route}"})
            except LookupError as exc:
                self._send_json(404, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"ok": False, "error": str(exc)})

    return RikuneIDABridgeHandler


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class BridgeServer:
    """Lifecycle wrapper around the threaded HTTP bridge server."""

    def __init__(
        self,
        adapter: BridgeAdapter,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        api_key: str | None = None,
        backend_name: str = "ida",
    ) -> None:
        self.adapter = adapter
        self.host = host
        self.api_key = api_key if api_key else None
        handler_cls = make_request_handler(
            adapter,
            api_key=self.api_key,
            backend_name=backend_name,
        )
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

    def start(self) -> BridgeServer:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(
                target=self._httpd.serve_forever,
                name="rikune-ida-bridge",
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

    def __enter__(self) -> BridgeServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


_ACTIVE_SERVER: BridgeServer | None = None


def create_bridge_server(
    adapter: BridgeAdapter | None = None,
    *,
    host: str | None = None,
    port: int | None = None,
    api_key: str | None = None,
) -> BridgeServer:
    """Instantiate a ``BridgeServer`` using env defaults and an optional injectable adapter."""
    resolved_host = host if host is not None else os.environ.get("RIKUNE_BRIDGE_HOST", DEFAULT_HOST)
    resolved_port = (
        port
        if port is not None
        else int(os.environ.get("RIKUNE_BRIDGE_PORT", str(DEFAULT_PORT)))
    )
    resolved_key = api_key if api_key is not None else (os.environ.get("RIKUNE_BRIDGE_API_KEY") or None)
    resolved_adapter = adapter if adapter is not None else _IDAAdapter()
    return BridgeServer(
        resolved_adapter,
        host=resolved_host,
        port=resolved_port,
        api_key=resolved_key,
        backend_name="ida",
    )


def start_bridge(
    adapter: BridgeAdapter | None = None,
    *,
    host: str | None = None,
    port: int | None = None,
    api_key: str | None = None,
) -> BridgeServer:
    """Start (or restart) the global Rikune IDA bridge server in a background thread."""
    global _ACTIVE_SERVER
    stop_bridge()
    server = create_bridge_server(adapter=adapter, host=host, port=port, api_key=api_key)
    server.start()
    _ACTIVE_SERVER = server
    auth_state = "enabled" if server.api_key else "disabled"
    print(f"[rikune-ida-bridge] Listening on {server.url} (auth={auth_state})")
    return server


def stop_bridge() -> None:
    """Stop the active global Rikune IDA bridge server if running."""
    global _ACTIVE_SERVER
    if _ACTIVE_SERVER is not None:
        _ACTIVE_SERVER.stop()
        _ACTIVE_SERVER = None
        print("[rikune-ida-bridge] Stopped")


if _has_ida():
    import idaapi  # type: ignore[import-not-found]

    class RikuneBridgePlugin(idaapi.plugin_t):
        flags = idaapi.PLUGIN_KEEP
        comment = "Rikune live HTTP JSON bridge for IDA Pro"
        help = "Expose the active IDA database to Rikune over localhost HTTP JSON"
        wanted_name = "Rikune Bridge"
        wanted_hotkey = ""

        def init(self) -> int:
            try:
                start_bridge()
            except Exception as exc:  # noqa: BLE001
                print(f"[rikune-ida-bridge] Failed to start on init: {exc}")
            return idaapi.PLUGIN_KEEP

        def run(self, arg: int) -> None:
            if _ACTIVE_SERVER is None:
                start_bridge()
            else:
                print(f"[rikune-ida-bridge] Already running at {_ACTIVE_SERVER.url}")

        def term(self) -> None:
            stop_bridge()

    def PLUGIN_ENTRY() -> Any:
        return RikuneBridgePlugin()


if __name__ == "__main__":
    if _has_ida():
        start_bridge()
    else:
        raise SystemExit(
            "ida_rikune_bridge.py must be run inside IDA Pro (or imported with a custom adapter for testing)."
        )
