"""Rikune live HTTP JSON bridge for Ghidra GUI (PyGhidra / Python 3).

# @category Rikune
# @runtime PyGhidra
# @description Expose the active Ghidra program to Rikune over a localhost HTTP JSON bridge.

Implements the exact HTTP JSON contract expected by
``rikune.backends.bridge.ExternalBridgeBackend`` with zero third-party
dependencies. Supports both live PyGhidra execution inside the Ghidra GUI and
standalone Python 3 testing via an injectable ``adapter`` object.

Environment variables:
  RIKUNE_BRIDGE_HOST     Bind address (default: 127.0.0.1)
  RIKUNE_BRIDGE_PORT     Bind port    (default: 18766)
  RIKUNE_BRIDGE_API_KEY  Optional shared secret checked via Bearer / X-API-Key
"""

from __future__ import annotations

import builtins
import hmac
import json
import os
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol

BRIDGE_VERSION = "2.0.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18766
MAX_REQUEST_BYTES = 10 * 1024 * 1024


class BridgeAdapter(Protocol):
    """Protocol implemented by ``_GhidraAdapter`` and testable fake adapters."""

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
    if lower.startswith(("fun_", "sub_")):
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


def _get_ghidra_global(name: str) -> Any:
    if name in globals():
        return globals()[name]
    return getattr(builtins, name, None)


def _has_ghidra() -> bool:
    return _get_ghidra_global("currentProgram") is not None


class _GhidraAdapter:
    """Live PyGhidra adapter backed by the active Ghidra ``Program``."""

    def __init__(self, program: Any | None = None, monitor: Any | None = None) -> None:
        self._program = program if program is not None else _get_ghidra_global("currentProgram")
        if self._program is None:
            raise RuntimeError("No active Ghidra program (currentProgram is None).")
        self._monitor = monitor if monitor is not None else _get_ghidra_global("monitor")
        if self._monitor is None:
            from ghidra.util.task import TaskMonitor  # type: ignore[import-not-found]

            self._monitor = TaskMonitor.DUMMY
        self._lock = threading.RLock()

    def version(self) -> str:
        try:
            from ghidra.framework import Application  # type: ignore[import-not-found]

            app_ver = str(Application.getApplicationVersion())
            if app_ver:
                return f"ghidra-{app_ver}"
        except Exception:  # noqa: BLE001
            pass
        return BRIDGE_VERSION

    def _to_ghidra_address(self, value: Any) -> Any | None:
        addr_factory = self._program.getAddressFactory()
        int_addr = _parse_int_address(value)
        if int_addr is not None:
            default_space = addr_factory.getDefaultAddressSpace()
            try:
                return default_space.getAddress(int_addr)
            except Exception:  # noqa: BLE001
                pass
            try:
                return addr_factory.getAddress(f"{int_addr:x}")
            except Exception:  # noqa: BLE001
                return None

        text = str(value).strip()
        if not text:
            return None
        try:
            return addr_factory.getAddress(text)
        except Exception:  # noqa: BLE001
            return None

    def _resolve_function(self, target: str) -> Any:
        func_mgr = self._program.getFunctionManager()
        addr = self._to_ghidra_address(target)
        if addr is not None:
            fn = func_mgr.getFunctionAt(addr)
            if fn is not None:
                return fn
            fn = func_mgr.getFunctionContaining(addr)
            if fn is not None:
                return fn

        cleaned = target.strip()
        sym_table = self._program.getSymbolTable()
        symbols = sym_table.getSymbols(cleaned)
        while symbols.hasNext():
            sym = symbols.next()
            fn = func_mgr.getFunctionAt(sym.getAddress())
            if fn is not None:
                return fn
            fn = func_mgr.getFunctionContaining(sym.getAddress())
            if fn is not None:
                return fn

        fn_iter = func_mgr.getFunctions(True)
        while fn_iter.hasNext():
            fn = fn_iter.next()
            if fn.getName() == cleaned:
                return fn

        raise LookupError(f"Function not found: {target}")

    def _disassemble_function(self, func: Any) -> str:
        listing = self._program.getListing()
        lines: list[str] = []
        ins_iter = listing.getInstructions(func.getBody(), True)
        while ins_iter.hasNext():
            ins = ins_iter.next()
            ins_addr = int(ins.getAddress().getOffset())
            lines.append(f"0x{ins_addr:x}: {ins}")
        return "\n".join(lines)

    def _collect_xrefs(self, func: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        callers: list[dict[str, Any]] = []
        seen_callers: set[int] = set()
        for caller in func.getCallingFunctions(self._monitor):
            caller_addr = int(caller.getEntryPoint().getOffset())
            if caller_addr in seen_callers:
                continue
            seen_callers.add(caller_addr)
            callers.append(
                {
                    "address": hex(caller_addr),
                    "name": str(caller.getName()),
                    "type": "call",
                }
            )

        callees: list[dict[str, Any]] = []
        seen_callees: set[int] = set()
        for callee in func.getCalledFunctions(self._monitor):
            callee_addr = int(callee.getEntryPoint().getOffset())
            if callee_addr in seen_callees:
                continue
            seen_callees.add(callee_addr)
            callees.append(
                {
                    "address": hex(callee_addr),
                    "name": str(callee.getName()),
                    "type": "call",
                }
            )

        return callers, callees

    def list_functions(self) -> list[dict[str, Any]]:
        with self._lock:
            func_mgr = self._program.getFunctionManager()
            items: list[dict[str, Any]] = []
            fn_iter = func_mgr.getFunctions(True)
            while fn_iter.hasNext():
                fn = fn_iter.next()
                entry = int(fn.getEntryPoint().getOffset())
                callers = fn.getCallingFunctions(self._monitor)
                callees = fn.getCalledFunctions(self._monitor)
                items.append(
                    {
                        "address": hex(entry),
                        "name": str(fn.getName()),
                        "size": int(fn.getBody().getNumAddresses()),
                        "calling_convention": str(fn.getCallingConventionName())
                        if fn.getCallingConventionName()
                        else None,
                        "signature": str(fn.getPrototypeString(False, False)),
                        "callers_count": int(callers.size()) if hasattr(callers, "size") else len(callers),
                        "callees_count": int(callees.size()) if hasattr(callees, "size") else len(callees),
                        "is_import": bool(fn.isExternal()),
                        "is_thunk": bool(fn.isThunk()),
                    }
                )
            return items

    def decompile(self, target: str, *, include_disasm: bool = False) -> dict[str, Any]:
        from ghidra.app.decompiler import (  # type: ignore[import-not-found]
            DecompileOptions,
            DecompInterface,
        )

        with self._lock:
            func = self._resolve_function(target)
            entry = int(func.getEntryPoint().getOffset())
            name = str(func.getName())
            signature = str(func.getPrototypeString(False, False))

            decomp = DecompInterface()
            decomp.setOptions(DecompileOptions())
            decomp.openProgram(self._program)
            try:
                result = decomp.decompileFunction(func, 30, self._monitor)
                if result is None or not result.decompileCompleted():
                    err = "decompilation failed" if result is None else str(result.getErrorMessage())
                    raise RuntimeError(f"Ghidra decompilation failed for {name}: {err}")
                dec_fn = result.getDecompiledFunction()
                pseudocode = str(dec_fn.getC()) if dec_fn is not None else ""
            finally:
                decomp.dispose()

            callers, callees = self._collect_xrefs(func)
            disassembly = self._disassemble_function(func) if include_disasm else None
            return {
                "address": hex(entry),
                "name": name,
                "signature": signature,
                "pseudocode": pseudocode,
                "disassembly": disassembly,
                "callers": callers,
                "callees": callees,
            }

    def disassemble(self, target: str) -> dict[str, Any]:
        with self._lock:
            func = self._resolve_function(target)
            entry = int(func.getEntryPoint().getOffset())
            return {
                "address": hex(entry),
                "name": str(func.getName()),
                "disassembly": self._disassemble_function(func),
            }

    def xrefs(self, target: str) -> dict[str, Any]:
        with self._lock:
            func = self._resolve_function(target)
            entry = int(func.getEntryPoint().getOffset())
            callers, callees = self._collect_xrefs(func)
            return {
                "address": hex(entry),
                "name": str(func.getName()),
                "callers": callers,
                "callees": callees,
            }

    def cfg(self, target: str) -> dict[str, Any]:
        from ghidra.program.model.block import BasicBlockModel  # type: ignore[import-not-found]

        with self._lock:
            func = self._resolve_function(target)
            entry = int(func.getEntryPoint().getOffset())
            name = str(func.getName())
            listing = self._program.getListing()
            body = func.getBody()
            block_model = BasicBlockModel(self._program)

            blocks: list[dict[str, Any]] = []
            block_iter = block_model.getCodeBlocksContaining(body, self._monitor)
            while block_iter.hasNext():
                block = block_iter.next()
                start_addr = block.getFirstStartAddress()
                start_int = int(start_addr.getOffset())
                size = int(block.getNumAddresses())

                instructions: list[str] = []
                ins_iter = listing.getInstructions(block, True)
                while ins_iter.hasNext():
                    instructions.append(str(ins_iter.next()))

                succs: list[int] = []
                fallthrough_addr: int | None = None
                dest_iter = block.getDestinations(self._monitor)
                while dest_iter.hasNext():
                    ref = dest_iter.next()
                    dest = ref.getDestinationAddress()
                    if dest is None or not body.contains(dest):
                        continue
                    dest_int = int(dest.getOffset())
                    flow_type = ref.getFlowType()
                    if flow_type is not None and flow_type.isFallthrough():
                        fallthrough_addr = dest_int
                    if dest_int not in succs:
                        succs.append(dest_int)

                jump_target: str | None = None
                fail_target: str | None = None
                if len(succs) == 1:
                    jump_target = hex(succs[0])
                elif len(succs) >= 2:
                    if fallthrough_addr is not None and fallthrough_addr in succs:
                        fail_target = hex(fallthrough_addr)
                        branches = [s for s in succs if s != fallthrough_addr]
                        jump_target = hex(branches[0]) if branches else hex(succs[0])
                    else:
                        jump_target = hex(succs[0])
                        fail_target = hex(succs[1])

                blocks.append(
                    {
                        "address": hex(start_int),
                        "size": size,
                        "instructions": instructions,
                        "jump_target": jump_target,
                        "fail_target": fail_target,
                    }
                )

            return {
                "address": hex(entry),
                "name": name,
                "blocks": blocks,
            }

    def _apply_type_annotation(self, addr: Any, value: str) -> None:
        from ghidra.app.cmd.function import (  # type: ignore[import-not-found]
            ApplyFunctionSignatureCmd,
        )
        from ghidra.app.util.cparser.C import CParserUtils  # type: ignore[import-not-found]
        from ghidra.program.model.data import DataUtilities  # type: ignore[import-not-found]
        from ghidra.program.model.symbol import SourceType  # type: ignore[import-not-found]
        from ghidra.util.data import DataTypeParser  # type: ignore[import-not-found]

        func_mgr = self._program.getFunctionManager()
        func = func_mgr.getFunctionAt(addr)
        if func is not None and "(" in value:
            sig = CParserUtils.parseSignature(None, self._program, value)
            if sig is None:
                raise RuntimeError(f"Failed to parse function signature: {value}")
            cmd = ApplyFunctionSignatureCmd(
                func.getEntryPoint(),
                sig,
                SourceType.USER_DEFINED,
            )
            if not cmd.applyTo(self._program, self._monitor):
                raise RuntimeError(f"ApplyFunctionSignatureCmd failed: {cmd.getStatusMsg()}")
            return

        dtm = self._program.getDataTypeManager()
        parser = DataTypeParser(dtm, dtm, None, DataTypeParser.AllowedDataTypes.ALL)
        data_type = parser.parse(value.rstrip(";").strip())
        if data_type is None:
            raise RuntimeError(f"Failed to parse data type: {value}")
        DataUtilities.createData(
            self._program,
            addr,
            data_type,
            -1,
            False,
            DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA,
        )

    def apply_annotations(self, annotations: list[dict[str, Any]]) -> dict[str, Any]:
        from ghidra.program.model.listing import CodeUnit  # type: ignore[import-not-found]
        from ghidra.program.model.symbol import SourceType  # type: ignore[import-not-found]

        with self._lock:
            tx_id = self._program.startTransaction("Rikune Sync Annotations")
            applied = 0
            failed = 0
            errors: list[str] = []
            commit = False
            try:
                func_mgr = self._program.getFunctionManager()
                listing = self._program.getListing()
                sym_table = self._program.getSymbolTable()

                for idx, item in enumerate(annotations):
                    if not isinstance(item, dict):
                        failed += 1
                        errors.append(f"annotation[{idx}]: expected JSON object")
                        continue

                    raw_addr = item.get("address")
                    addr = self._to_ghidra_address(raw_addr)
                    kind = str(item.get("kind", "")).strip().lower()
                    value = str(item.get("value", "")).strip()
                    verified = bool(item.get("verified", False))
                    source = str(item.get("source", "rikune"))

                    if addr is None or not value:
                        failed += 1
                        errors.append(f"annotation[{idx}]: invalid address or empty value")
                        continue

                    try:
                        if kind == "rename":
                            func = func_mgr.getFunctionAt(addr)
                            if func is not None:
                                func.setName(value, SourceType.USER_DEFINED)
                            else:
                                sym_table.createLabel(addr, value, SourceType.USER_DEFINED)
                        elif kind in ("comment", "decoded_value"):
                            note = _format_annotation_comment(
                                kind, value, verified=verified, source=source
                            )
                            existing = listing.getComment(CodeUnit.EOL_COMMENT, addr)
                            listing.setComment(
                                addr,
                                CodeUnit.EOL_COMMENT,
                                _merge_comment(existing, note),
                            )
                        elif kind == "tag":
                            func = func_mgr.getFunctionAt(addr) or func_mgr.getFunctionContaining(addr)
                            if func is not None:
                                func.addTag(value)
                            else:
                                note = _format_annotation_comment(
                                    kind, value, verified=verified, source=source
                                )
                                existing = listing.getComment(CodeUnit.EOL_COMMENT, addr)
                                listing.setComment(
                                    addr,
                                    CodeUnit.EOL_COMMENT,
                                    _merge_comment(existing, note),
                                )
                        elif kind == "type":
                            self._apply_type_annotation(addr, value)
                        else:
                            failed += 1
                            errors.append(f"annotation[{idx}]: unsupported kind '{kind}'")
                            continue
                        applied += 1
                    except Exception as exc:  # noqa: BLE001
                        failed += 1
                        errors.append(f"annotation[{idx}] ({kind}@{raw_addr}): {exc}")

                commit = applied > 0
            finally:
                self._program.endTransaction(tx_id, commit)

            return {
                "ok": failed == 0,
                "applied": applied,
                "failed": failed,
                "errors": errors,
            }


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
    backend_name: str = "ghidra",
) -> type[BaseHTTPRequestHandler]:
    """Create an HTTP request handler class bound to *adapter* and optional *api_key*."""

    class RikuneGhidraBridgeHandler(BaseHTTPRequestHandler):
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

    return RikuneGhidraBridgeHandler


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
        backend_name: str = "ghidra",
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
                name="rikune-ghidra-bridge",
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
    resolved_adapter = adapter if adapter is not None else _GhidraAdapter()
    return BridgeServer(
        resolved_adapter,
        host=resolved_host,
        port=resolved_port,
        api_key=resolved_key,
        backend_name="ghidra",
    )


def start_bridge(
    adapter: BridgeAdapter | None = None,
    *,
    host: str | None = None,
    port: int | None = None,
    api_key: str | None = None,
) -> BridgeServer:
    """Start (or restart) the global Rikune Ghidra bridge server in a background thread."""
    global _ACTIVE_SERVER
    stop_bridge()
    server = create_bridge_server(adapter=adapter, host=host, port=port, api_key=api_key)
    server.start()
    _ACTIVE_SERVER = server
    auth_state = "enabled" if server.api_key else "disabled"
    print(f"[rikune-ghidra-bridge] Listening on {server.url} (auth={auth_state})")
    return server


def stop_bridge() -> None:
    """Stop the active global Rikune Ghidra bridge server if running."""
    global _ACTIVE_SERVER
    if _ACTIVE_SERVER is not None:
        _ACTIVE_SERVER.stop()
        _ACTIVE_SERVER = None
        print("[rikune-ghidra-bridge] Stopped")


def _serve_until_cancelled() -> None:
    """Run the bridge while the Ghidra Script Manager task monitor remains active."""
    server = start_bridge()
    monitor = _get_ghidra_global("monitor")
    if monitor is None:
        return
    try:
        while not monitor.isCancelled():
            time.sleep(0.25)
    finally:
        server.stop()


if __name__ == "__main__":
    if _has_ghidra():
        _serve_until_cancelled()
    else:
        raise SystemExit(
            "ghidra_rikune_bridge.py must be run inside Ghidra (PyGhidra) or imported with a custom adapter for testing."
        )
