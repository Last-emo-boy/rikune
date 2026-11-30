"""External IDE/GUI HTTP JSON bridge backend (IDA Pro, Binary Ninja, Ghidra GUI).

Implements ``DecompilerBackend`` over Python stdlib ``urllib.request`` with zero
third-party dependencies and supports two-way annotation sync back into a live
reverse-engineering GUI.

Bridge HTTP JSON Contract
-------------------------
Optional authentication headers sent whenever ``api_key`` is configured:
    ``Authorization: Bearer <api_key>`` and ``X-API-Key: <api_key>``

Optional sample-context headers sent on sample-scoped requests:
    ``X-Rikune-Sample-SHA256: <sha256>`` and ``X-Rikune-Sample-Name: <filename>``

Endpoints:
    GET  /health  (fallback: GET /status, GET /functions?limit=1)
        -> HTTP 200 when the GUI companion plugin is ready.

    GET  /functions
        -> {"functions": [{"address": "0x401000", "name": "main", "size": 64,
                           "callers_count": 1, "callees_count": 2,
                           "is_import": false, "is_thunk": false}]}
           (a raw JSON list of function objects is also accepted)

    POST /decompile
        req:  {"target": "0x401000", "include_disasm": false}
        resp: {"address": "0x401000", "name": "main", "signature": "int main()",
               "pseudocode": "int main() { return 0; }", "disassembly": "...",
               "callers": [...], "callees": [...]}

    POST /disassemble  (optional; 404/405 falls back to POST /decompile with include_disasm=true)
        req:  {"target": "0x401000"}
        resp: {"disassembly": "0x401000: push rbp\\n..."}

    POST /xrefs
        req:  {"target": "0x401000"}
        resp: {"callers": [...], "callees": [...]}

    POST /cfg
        req:  {"target": "0x401000"}
        resp: {"address": "0x401000", "name": "main", "blocks": [
                  {"address": "0x401000", "size": 16,
                   "instructions": ["push rbp", "ret"],
                   "jump_target": "0x401010", "fail_target": null}]}

    POST /annotations  (two-way sync back into the live GUI)
        req:  {"annotations": [{"address": "0x401000", "kind": "rename",
                                "value": "decrypt_config", "verified": true,
                                "source": "unicorn"}]}
        resp: {"ok": true, "applied": 1}
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Literal

from rikune.backends.rizin import _dedup_xrefs, _strip_symbol_prefix, parse_address
from rikune.core.models import (
    AnnotationRecord,
    BasicBlock,
    BinaryDiffEntry,
    BinaryDiffResult,
    CfgResult,
    DecompileResult,
    FunctionInfo,
    XrefEntry,
)
from rikune.core.store import SQLiteStore

_ALLOWED_SCHEMES = frozenset({"http", "https"})


class _BridgeHTTPError(RuntimeError):
    """Internal RuntimeError subclass carrying the HTTP status code."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


class _SafeHTTPRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent HTTP redirects from switching to non-HTTP(S) schemes such as file://."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme.lower() not in _ALLOWED_SCHEMES or not parsed.hostname:
            raise urllib.error.HTTPError(
                newurl,
                code,
                f"Blocked redirect to disallowed URL scheme '{parsed.scheme}'",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_base_url(base_url: str | None) -> str | None:
    if base_url is None:
        return None
    cleaned = base_url.strip()
    if not cleaned:
        return None
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError("Bridge base_url must not contain control characters.")
    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(
            f"Bridge base_url scheme '{parsed.scheme}' is not allowed; "
            "only http:// and https:// are supported."
        )
    if not parsed.hostname:
        raise ValueError(f"Bridge base_url '{base_url}' must include a valid hostname.")
    return cleaned.rstrip("/")


def _is_loopback_url(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _build_opener(is_loopback: bool) -> urllib.request.OpenerDirector:
    """Build an HTTP/HTTPS-only opener (no FileHandler/FTPHandler/DataHandler)."""
    opener = urllib.request.OpenerDirector()
    # Bypass environment proxies for loopback hosts so local IDE bridges stay reachable.
    opener.add_handler(urllib.request.ProxyHandler({}) if is_loopback else urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_SafeHTTPRedirectHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def _normalize_target(target: str) -> str:
    addr = parse_address(target)
    if addr is not None:
        return hex(addr)
    return target.strip()


def _parse_addr(value: Any, *, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    parsed = parse_address(str(value))
    return parsed if parsed is not None else default


def _parse_optional_addr(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return parse_address(str(value))


def _parse_xrefs(
    raw_items: Any,
    *,
    direction: Literal["callers", "callees"],
    target_addr: int,
    target_name: str | None,
) -> list[XrefEntry]:
    if not isinstance(raw_items, list):
        return []
    entries: list[XrefEntry] = []
    for item in raw_items:
        if isinstance(item, (int, str)):
            peer_addr = _parse_addr(item)
            if direction == "callers":
                entries.append(
                    XrefEntry(
                        from_addr=peer_addr,
                        to_addr=target_addr,
                        xref_type="call",
                        to_name=target_name,
                    )
                )
            else:
                entries.append(
                    XrefEntry(
                        from_addr=target_addr,
                        to_addr=peer_addr,
                        xref_type="call",
                        from_name=target_name,
                    )
                )
            continue
        if not isinstance(item, dict):
            continue
        xref_type = str(item.get("xref_type", item.get("type", "call"))).lower()
        if direction == "callers":
            if "from_addr" in item:
                from_addr = _parse_addr(item["from_addr"])
                to_addr = _parse_addr(item.get("to_addr"), default=target_addr)
                from_name = item.get("from_name")
                to_name = item.get("to_name", target_name)
            else:
                from_addr = _parse_addr(item.get("address", item.get("offset", 0)))
                to_addr = target_addr
                from_name = item.get("name")
                to_name = target_name
        else:
            if "to_addr" in item:
                from_addr = _parse_addr(item.get("from_addr"), default=target_addr)
                to_addr = _parse_addr(item["to_addr"])
                from_name = item.get("from_name", target_name)
                to_name = item.get("to_name")
            else:
                from_addr = target_addr
                to_addr = _parse_addr(item.get("address", item.get("offset", 0)))
                from_name = target_name
                to_name = item.get("name")
        entries.append(
            XrefEntry(
                from_addr=from_addr,
                to_addr=to_addr,
                xref_type=xref_type,
                from_name=str(from_name) if from_name is not None else None,
                to_name=str(to_name) if to_name is not None else None,
            )
        )
    return _dedup_xrefs(entries)


class ExternalBridgeBackend:
    """Decompiler backend speaking JSON over HTTP(S) to a live IDE companion bridge."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        api_key: str | None = None,
        timeout_s: float = 30.0,
        store: SQLiteStore | None = None,
        name: str = "bridge",
    ) -> None:
        self.name = name
        self.base_url: str | None = _validate_base_url(base_url)
        self.api_key: str | None = api_key if api_key else None
        self.timeout_s: float = float(timeout_s)
        self.store: SQLiteStore | None = store
        self._opener: urllib.request.OpenerDirector | None = (
            _build_opener(_is_loopback_url(self.base_url)) if self.base_url else None
        )

    def _require_base_url(self) -> str:
        if not self.base_url or self._opener is None:
            raise RuntimeError(
                f"External bridge backend '{self.name}' is not configured (base_url is empty)."
            )
        return self.base_url

    def _headers(
        self,
        *,
        has_body: bool = False,
        sample_sha256: str | None = None,
        sample_path: Path | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "rikune-bridge/2",
        }
        if has_body:
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
            headers["X-API-Key"] = self.api_key
        if sample_sha256:
            headers["X-Rikune-Sample-SHA256"] = sample_sha256
        if sample_path is not None:
            headers["X-Rikune-Sample-Name"] = sample_path.name
        return headers

    def _request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        sample_sha256: str | None = None,
        sample_path: Path | None = None,
    ) -> Any:
        base = self._require_base_url()
        assert self._opener is not None
        url = f"{base}/{path.lstrip('/')}"
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url=url,
            data=body_bytes,
            headers=self._headers(
                has_body=body_bytes is not None,
                sample_sha256=sample_sha256,
                sample_path=sample_path,
            ),
            method=method.upper(),
        )
        try:
            with self._opener.open(req, timeout=timeout or self.timeout_s) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read().decode("utf-8", errors="replace").strip()[:500]
            except Exception:
                detail = str(exc.reason)
            raise _BridgeHTTPError(
                exc.code,
                f"Bridge {method.upper()} {url} failed with HTTP {exc.code}: {detail}",
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise RuntimeError(f"Bridge {method.upper()} {url} failed: {exc}") from exc

        if not raw.strip():
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Bridge {method.upper()} {url} returned invalid JSON: {exc}"
            ) from exc

    # ------------------------------------------------------------------
    # DecompilerBackend protocol
    # ------------------------------------------------------------------

    def is_available(self) -> bool:
        """Fast non-raising health probe against /health, /status, or /functions?limit=1."""
        if not self.base_url or self._opener is None:
            return False
        probe_timeout = min(self.timeout_s, 1.5)
        headers = self._headers()
        for probe_path in ("/health", "/status", "/functions?limit=1"):
            url = f"{self.base_url}{probe_path}"
            req = urllib.request.Request(url=url, headers=headers, method="GET")
            try:
                with self._opener.open(req, timeout=probe_timeout) as resp:
                    status = getattr(resp, "status", None)
                    if status is None:
                        status = resp.getcode()
                    return status == 200
            except urllib.error.HTTPError as exc:
                if exc.code in (404, 405):
                    continue
                return False
            except Exception:
                return False
        return False

    def list_functions(self, sample_path: Path, sample_sha256: str) -> list[FunctionInfo]:
        if self.store is not None:
            cached = self.store.get_cached(sample_sha256, self.name, "list_functions")
            if isinstance(cached, list):
                return [FunctionInfo.model_validate(item) for item in cached]

        data = self._request_json(
            "GET",
            "/functions",
            sample_sha256=sample_sha256,
            sample_path=sample_path,
        )
        if isinstance(data, list):
            raw_fns = data
        elif isinstance(data, dict) and isinstance(data.get("functions"), list):
            raw_fns = data["functions"]
        else:
            raw_fns = []

        functions: list[FunctionInfo] = []
        for item in raw_fns:
            if not isinstance(item, dict):
                continue
            addr = _parse_addr(item.get("address", item.get("offset", 0)))
            name = str(item.get("name") or f"sub_{addr:x}")
            size = int(item.get("size", 0))
            if "callers_count" in item:
                callers_count = int(item["callers_count"])
            elif isinstance(item.get("callers"), list):
                callers_count = len(item["callers"])
            else:
                callers_count = 0

            if "callees_count" in item:
                callees_count = int(item["callees_count"])
            elif isinstance(item.get("callees"), list):
                callees_count = len(item["callees"])
            else:
                callees_count = 0

            is_import = bool(item.get("is_import", item.get("is_external", False)))
            is_thunk = bool(item.get("is_thunk", is_import))
            functions.append(
                FunctionInfo(
                    address=addr,
                    name=name,
                    size=size,
                    calling_convention=item.get("calling_convention"),
                    signature=item.get("signature"),
                    callers_count=callers_count,
                    callees_count=callees_count,
                    is_import=is_import,
                    is_thunk=is_thunk,
                    display_name=item.get("display_name"),
                    tags=list(item.get("tags") or []),
                )
            )

        if self.store is not None:
            self.store.set_cached(
                sample_sha256,
                self.name,
                "list_functions",
                [fn.model_dump(mode="json") for fn in functions],
            )
        return functions

    def decompile(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
        *,
        include_disasm: bool = False,
    ) -> DecompileResult:
        cache_target = f"{_normalize_target(target)}:disasm={int(include_disasm)}"
        if self.store is not None:
            cached = self.store.get_cached(
                sample_sha256, self.name, "decompile", target=cache_target
            )
            if isinstance(cached, dict):
                return DecompileResult.model_validate(cached)

        data = self._request_json(
            "POST",
            "/decompile",
            {"target": target, "include_disasm": include_disasm},
            sample_sha256=sample_sha256,
            sample_path=sample_path,
        )
        if not isinstance(data, dict):
            raise RuntimeError("Bridge /decompile response must be a JSON object.")

        addr = _parse_addr(data.get("address", target))
        name = str(data.get("name") or target)
        disasm_val = data.get("disassembly")
        disassembly = str(disasm_val) if include_disasm and disasm_val is not None else None
        callers = _parse_xrefs(
            data.get("callers") or [],
            direction="callers",
            target_addr=addr,
            target_name=name,
        )
        callees = _parse_xrefs(
            data.get("callees") or [],
            direction="callees",
            target_addr=addr,
            target_name=name,
        )

        raw_pseudocode = str(data.get("pseudocode") or data.get("code") or "")
        raw_disasm = str(disasm_val) if disasm_val is not None else ""
        output_kind: Literal["pseudocode", "disassembly_fallback"] = "pseudocode"
        if not raw_pseudocode.strip() and raw_disasm.strip():
            raw_pseudocode = raw_disasm
            output_kind = "disassembly_fallback"
        elif data.get("output_kind") in ("pseudocode", "disassembly_fallback"):
            output_kind = data["output_kind"]

        result = DecompileResult(
            backend=self.name,
            address=addr,
            name=name,
            signature=data.get("signature"),
            output_kind=output_kind,
            pseudocode=raw_pseudocode,
            disassembly=disassembly,
            callers=callers,
            callees=callees,
        )
        if self.store is not None:
            self.store.set_cached(
                sample_sha256,
                self.name,
                "decompile",
                result.model_dump(mode="json"),
                target=cache_target,
            )
        return result

    def disassemble_function(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> str:
        try:
            data = self._request_json(
                "POST",
                "/disassemble",
                {"target": target},
                sample_sha256=sample_sha256,
                sample_path=sample_path,
            )
        except _BridgeHTTPError as exc:
            if exc.status_code in (404, 405):
                res = self.decompile(sample_path, sample_sha256, target, include_disasm=True)
                return res.disassembly or res.pseudocode
            raise

        if isinstance(data, str):
            return data
        if isinstance(data, dict):
            if data.get("disassembly") is not None:
                return str(data["disassembly"])
            if isinstance(data.get("instructions"), list):
                return "\n".join(str(line) for line in data["instructions"])

        res = self.decompile(sample_path, sample_sha256, target, include_disasm=True)
        return res.disassembly or res.pseudocode

    def xrefs(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> dict[str, list[XrefEntry]]:
        cache_target = _normalize_target(target)
        if self.store is not None:
            cached = self.store.get_cached(sample_sha256, self.name, "xrefs", target=cache_target)
            if isinstance(cached, dict):
                return {
                    "callers": [XrefEntry.model_validate(x) for x in cached.get("callers", [])],
                    "callees": [XrefEntry.model_validate(x) for x in cached.get("callees", [])],
                }

        data = self._request_json(
            "POST",
            "/xrefs",
            {"target": target},
            sample_sha256=sample_sha256,
            sample_path=sample_path,
        )
        if not isinstance(data, dict):
            raise RuntimeError("Bridge /xrefs response must be a JSON object.")

        addr = _parse_addr(data.get("address", target))
        raw_name = data.get("name")
        target_name = str(raw_name) if raw_name is not None else None
        callers = _parse_xrefs(
            data.get("callers", data.get("inbound", [])),
            direction="callers",
            target_addr=addr,
            target_name=target_name,
        )
        callees = _parse_xrefs(
            data.get("callees", data.get("outbound", [])),
            direction="callees",
            target_addr=addr,
            target_name=target_name,
        )
        result = {"callers": callers, "callees": callees}
        if self.store is not None:
            self.store.set_cached(
                sample_sha256,
                self.name,
                "xrefs",
                {
                    "callers": [x.model_dump(mode="json") for x in callers],
                    "callees": [x.model_dump(mode="json") for x in callees],
                },
                target=cache_target,
            )
        return result

    def cfg(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> CfgResult:
        cache_target = _normalize_target(target)
        if self.store is not None:
            cached = self.store.get_cached(sample_sha256, self.name, "cfg", target=cache_target)
            if isinstance(cached, dict):
                return CfgResult.model_validate(cached)

        data = self._request_json(
            "POST",
            "/cfg",
            {"target": target},
            sample_sha256=sample_sha256,
            sample_path=sample_path,
        )
        if not isinstance(data, dict):
            raise RuntimeError("Bridge /cfg response must be a JSON object.")

        addr = _parse_addr(data.get("address", target))
        name = str(data.get("name") or target)
        blocks: list[BasicBlock] = []
        for blk in data.get("blocks", data.get("nodes", [])) or []:
            if not isinstance(blk, dict):
                continue
            raw_insns = blk.get("instructions")
            if raw_insns is None and isinstance(blk.get("ops"), list):
                instructions = [
                    str(op.get("opcode", ""))
                    for op in blk["ops"]
                    if isinstance(op, dict) and op.get("opcode")
                ]
            else:
                instructions = [str(ins) for ins in (raw_insns or [])]
            blocks.append(
                BasicBlock(
                    address=_parse_addr(blk.get("address", blk.get("offset", 0))),
                    size=int(blk.get("size", 0)),
                    instructions=instructions,
                    jump_target=_parse_optional_addr(blk.get("jump_target", blk.get("jump"))),
                    fail_target=_parse_optional_addr(blk.get("fail_target", blk.get("fail"))),
                )
            )

        result = CfgResult(backend=self.name, address=addr, name=name, blocks=blocks)
        if self.store is not None:
            self.store.set_cached(
                sample_sha256,
                self.name,
                "cfg",
                result.model_dump(mode="json"),
                target=cache_target,
            )
        return result

    def diff(
        self,
        sample_a_path: Path,
        sample_a_sha256: str,
        sample_b_path: Path,
        sample_b_sha256: str,
    ) -> BinaryDiffResult:
        fns_a = [f for f in self.list_functions(sample_a_path, sample_a_sha256) if not f.is_import]
        fns_b = [f for f in self.list_functions(sample_b_path, sample_b_sha256) if not f.is_import]

        map_a = {_strip_symbol_prefix(f.name): f for f in fns_a}
        map_b = {_strip_symbol_prefix(f.name): f for f in fns_b}

        entries: list[BinaryDiffEntry] = []
        counts = {"matched": 0, "modified": 0, "only_a": 0, "only_b": 0}

        for key in sorted(set(map_a) | set(map_b)):
            fa = map_a.get(key)
            fb = map_b.get(key)
            if fa and fb:
                max_sz = max(fa.size, fb.size, 1)
                size_sim = 1.0 - abs(fa.size - fb.size) / max_sz
                edge_delta = abs(fa.callees_count - fb.callees_count) + abs(
                    fa.callers_count - fb.callers_count
                )
                sim = round(max(0.0, size_sim - 0.05 * edge_delta), 3)
                status: Literal["matched", "modified", "only_a", "only_b"] = (
                    "matched" if sim >= 0.98 and fa.size == fb.size else "modified"
                )
                counts[status] += 1
                entries.append(
                    BinaryDiffEntry(
                        status=status,
                        name_a=fa.name,
                        addr_a=fa.address,
                        name_b=fb.name,
                        addr_b=fb.address,
                        similarity=sim,
                    )
                )
            elif fa:
                counts["only_a"] += 1
                entries.append(
                    BinaryDiffEntry(
                        status="only_a", name_a=fa.name, addr_a=fa.address, similarity=0.0
                    )
                )
            elif fb:
                counts["only_b"] += 1
                entries.append(
                    BinaryDiffEntry(
                        status="only_b", name_b=fb.name, addr_b=fb.address, similarity=0.0
                    )
                )

        return BinaryDiffResult(
            sample_a=sample_a_sha256,
            sample_b=sample_b_sha256,
            backend=self.name,
            summary=counts,
            entries=entries,
        )

    # ------------------------------------------------------------------
    # Two-Way Sync Back (Rikune -> Live IDE GUI)
    # ------------------------------------------------------------------

    def push_annotations(self, annotations: list[AnnotationRecord]) -> dict[str, Any]:
        """Push verified renames, comments, decoded values, and tags back to the live GUI."""
        self._require_base_url()
        if not annotations:
            return {"ok": True, "pushed": 0, "applied": 0}

        payload_items = [
            {
                "address": hex(ann.address),
                "kind": ann.kind,
                "value": ann.value,
                "verified": ann.verified,
                "source": ann.source,
            }
            for ann in annotations
        ]
        sample_sha256 = annotations[0].sample_sha256
        resp = self._request_json(
            "POST",
            "/annotations",
            {"annotations": payload_items},
            sample_sha256=sample_sha256,
        )
        if isinstance(resp, dict):
            return resp
        return {"ok": True, "pushed": len(payload_items), "response": resp}
