"""Token-budgeted call-graph slicing, anchor discovery, and high-value function ranking for LLMs."""

from __future__ import annotations

import re
from collections import deque
from pathlib import Path

from rikune.backends.base import DecompilerBackend
from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    CallGraphEdge,
    CallGraphSlice,
    FunctionInfo,
    ImportEntry,
    XrefEntry,
)
from rikune.graph.overlay import apply_overlay_to_decompile, apply_overlay_to_functions
from rikune.static.crypto_scan import scan_crypto_constants
from rikune.static.disasm import disassemble_bytes, vaddr_to_file_offset
from rikune.static.formats import extract_pe64_pdata, parse_binary_metadata
from rikune.static.heuristics import IMPORT_CATEGORIES
from rikune.static.pattern import find_data_xrefs
from rikune.static.strings import extract_strings

HIGH_VALUE_NAME_HINTS = (
    "main",
    "entry",
    "init",
    "decrypt",
    "decode",
    "encrypt",
    "cipher",
    "crypt",
    "hash",
    "verify",
    "check",
    "validate",
    "auth",
    "gate",
    "key",
    "unpack",
    "load",
    "inject",
    "socket",
    "http",
    "connect",
    "send",
    "recv",
)

_ENTRY_NAMES = frozenset(
    {
        "main",
        "entry0",
        "entry",
        "start",
        "wmain",
        "winmain",
        "wwinmain",
        "dllmain",
    }
)

_EXTRA_SUSPICIOUS_API_PATTERNS: tuple[str, ...] = (
    "getthreadcontext",
    "virtualprotect",
)
_SUSPICIOUS_API_PATTERNS: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *(pat for patterns in IMPORT_CATEGORIES.values() for pat in patterns),
            *_EXTRA_SUSPICIOUS_API_PATTERNS,
        )
    )
)
_CRYPTO_API_PATTERNS: tuple[str, ...] = IMPORT_CATEGORIES["crypto"]
_CRYPTO_CATEGORY_PRIORITY: dict[str, int] = {
    "symmetric_cipher": 0,
    "hash": 1,
    "checksum": 2,
    "encoding": 3,
    "compression": 4,
}

_HEX_ADDR_RE = re.compile(r"^#?(0x[0-9a-fA-F]+)$")
_RIP_REL_RE = re.compile(r"\[\s*rip\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]", re.IGNORECASE)
_BRACKET_REG_OFF_RE = re.compile(
    r"\[\s*([a-zA-Z]\w*)(?:\s*,\s*#?([+-]?(?:0x[0-9a-fA-F]+|\d+)))?\s*\]"
)
_BRACKET_BASE_RE = re.compile(r"\[\s*([a-zA-Z]\w*)\b")
_HEX_TOKEN_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")

_MAX_STATIC_SCAN_FUNCTIONS = 512
_MAX_STATIC_FUNC_BYTES = 8192
_MAX_STATIC_FUNC_INSNS = 2048


def _normalize_symbol_name(name: str) -> str:
    clean = name.strip()
    for prefix in ("sym.imp.", "imp.", "plt.", "sym._", "sym.", "fcn.", "j_"):
        if clean.lower().startswith(prefix):
            clean = clean[len(prefix) :]
            break
    return clean.lstrip("_").lower()


def _fn_label(fn: FunctionInfo) -> str:
    return fn.display_name or fn.name


def _is_entrypoint_function(fn: FunctionInfo) -> bool:
    for candidate in (fn.name, fn.display_name or ""):
        if not candidate:
            continue
        low = candidate.lower()
        if low in ("main", "entry0", "sym._main", "_main", "sym.main", "entry", "start", "_start"):
            return True
        if _normalize_symbol_name(candidate) in _ENTRY_NAMES:
            return True
    return False


def _parse_imm(token: str) -> int | None:
    s = token.strip().lstrip("#").strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _file_offset_to_vaddr(offset: int, metadata: BinaryMetadata | None) -> int | None:
    if metadata is None:
        return None
    for sec in metadata.sections:
        if sec.raw_offset <= offset < sec.raw_offset + sec.raw_size:
            return sec.virtual_address + (offset - sec.raw_offset)
    return None


def _safe_parse_metadata(sample_path: Path) -> BinaryMetadata | None:
    if not sample_path.is_file():
        return None
    try:
        return parse_binary_metadata(sample_path)
    except Exception:  # noqa: BLE001
        return None


def _containing_function(addr: int, functions: list[FunctionInfo], by_addr: dict[int, FunctionInfo]) -> FunctionInfo | None:
    exact = by_addr.get(addr)
    if exact is not None:
        return exact
    for fn in functions:
        if fn.size > 0 and fn.address <= addr < fn.address + fn.size:
            return fn
    return None


class _XrefResolver:
    """Resolves function xrefs via backend first, falling back to Capstone static calls when needed."""

    def __init__(
        self,
        backend: DecompilerBackend,
        sample_path: Path,
        sample_sha256: str,
        functions: list[FunctionInfo],
        metadata: BinaryMetadata | None = None,
    ) -> None:
        self.backend = backend
        self.sample_path = sample_path
        self.sample_sha256 = sample_sha256
        self.functions = functions
        self.by_addr: dict[int, FunctionInfo] = {f.address: f for f in functions}
        self._metadata: BinaryMetadata | None = metadata
        self._metadata_loaded: bool = metadata is not None
        self._cache: dict[int, dict[str, list[XrefEntry]]] = {}
        self._static_callers: dict[int, list[XrefEntry]] | None = None
        self._static_callees: dict[int, list[XrefEntry]] | None = None

    def get_metadata(self) -> BinaryMetadata | None:
        if not self._metadata_loaded:
            self._metadata = _safe_parse_metadata(self.sample_path)
            self._metadata_loaded = True
        return self._metadata

    def _ensure_static_call_graph(self) -> None:
        if self._static_callers is not None and self._static_callees is not None:
            return
        callers: dict[int, list[XrefEntry]] = {}
        callees: dict[int, list[XrefEntry]] = {}
        self._static_callers = callers
        self._static_callees = callees

        meta = self.get_metadata()
        if meta is None or not meta.sections or not self.sample_path.is_file():
            return
        try:
            data = self.sample_path.read_bytes()
        except OSError:
            return

        arch = meta.arch.lower()
        call_mnemonics = {"call", "bl", "blx"}
        tail_mnemonics = {"jmp", "b"}
        seen_edges: set[tuple[int, int]] = set()

        candidates = [f for f in self.functions if not f.is_import and f.size > 0]
        for fn in candidates[:_MAX_STATIC_SCAN_FUNCTIONS]:
            raw_off = vaddr_to_file_offset(fn.address, meta)
            if raw_off is None or raw_off >= len(data):
                continue
            chunk_len = min(fn.size, _MAX_STATIC_FUNC_BYTES)
            chunk = data[raw_off : raw_off + chunk_len]
            if not chunk:
                continue
            try:
                insns = disassemble_bytes(
                    chunk,
                    arch=arch,
                    bits=meta.bits or 64,
                    endianness=meta.endianness,
                    base_address=fn.address,
                    max_instructions=_MAX_STATIC_FUNC_INSNS,
                )
            except Exception:  # noqa: BLE001
                continue

            for insn in insns:
                mnem = insn.mnemonic.lower()
                if mnem not in call_mnemonics and mnem not in tail_mnemonics:
                    continue
                m = _HEX_ADDR_RE.match(insn.op_str.strip())
                if not m:
                    continue
                target = int(m.group(1), 16)
                if target == fn.address or target not in self.by_addr:
                    continue
                if (fn.address, target) in seen_edges:
                    continue
                seen_edges.add((fn.address, target))
                dst_fn = self.by_addr[target]
                entry = XrefEntry(
                    from_addr=fn.address,
                    to_addr=target,
                    xref_type="call",
                    from_name=_fn_label(fn),
                    to_name=_fn_label(dst_fn),
                )
                callees.setdefault(fn.address, []).append(entry)
                callers.setdefault(target, []).append(entry)

    def get_xrefs(self, addr: int) -> dict[str, list[XrefEntry]]:
        cached = self._cache.get(addr)
        if cached is not None:
            return cached

        raw_callers: list[XrefEntry] = []
        raw_callees: list[XrefEntry] = []
        fn = self.by_addr.get(addr)
        had_invalid = False

        for target in (hex(addr), fn.name if fn is not None else ""):
            if not target:
                continue
            try:
                xr = self.backend.xrefs(self.sample_path, self.sample_sha256, target)
            except Exception:  # noqa: BLE001
                continue
            raw_callers = xr.get("callers", [])
            raw_callees = xr.get("callees", [])
            break

        valid_callers: list[XrefEntry] = []
        for entry in raw_callers:
            if entry.from_addr == 0 or entry.to_addr == 0:
                had_invalid = True
                continue
            valid_callers.append(entry)

        valid_callees: list[XrefEntry] = []
        for entry in raw_callees:
            if entry.from_addr == 0 or entry.to_addr == 0:
                had_invalid = True
                continue
            valid_callees.append(entry)

        needs_fallback = had_invalid or (
            fn is not None
            and (
                (not valid_callers and not _is_entrypoint_function(fn))
                or (fn.callees_count > 0 and not valid_callees)
            )
        )
        if needs_fallback:
            self._ensure_static_call_graph()
            if self._static_callers is not None:
                seen_c = {(e.from_addr, e.to_addr) for e in valid_callers}
                for entry in self._static_callers.get(addr, []):
                    if (entry.from_addr, entry.to_addr) not in seen_c:
                        seen_c.add((entry.from_addr, entry.to_addr))
                        valid_callers.append(entry)
            if self._static_callees is not None:
                seen_d = {(e.from_addr, e.to_addr) for e in valid_callees}
                for entry in self._static_callees.get(addr, []):
                    if (entry.from_addr, entry.to_addr) not in seen_d:
                        seen_d.add((entry.from_addr, entry.to_addr))
                        valid_callees.append(entry)

        result = {"callers": valid_callers, "callees": valid_callees}
        self._cache[addr] = result
        return result


def _is_import_candidate(fn: FunctionInfo) -> bool:
    if fn.is_import:
        return True
    low = fn.name.lower()
    return low.startswith(("sym.imp.", "imp.", "plt."))


def _matches_api_name(
    name: str,
    normalized_queries: list[str],
    *,
    display_name: str = "",
) -> bool:
    clean = _normalize_symbol_name(name)
    raw_low = name.lower()
    disp_low = display_name.lower()
    for q in normalized_queries:
        if q == "suspicious":
            if any(pat in clean for pat in _SUSPICIOUS_API_PATTERNS):
                return True
        elif q == "crypto":
            if (
                any(pat in clean for pat in _CRYPTO_API_PATTERNS)
                or "crypto" in clean
                or "crypto" in raw_low
                or (disp_low and "crypto" in disp_low)
            ):
                return True
        elif q in clean or q in raw_low or (disp_low and q in disp_low):
            return True
    return False


def _matches_api_anchor(fn: FunctionInfo, normalized_queries: list[str]) -> bool:
    return _matches_api_name(fn.name, normalized_queries, display_name=fn.display_name or "")


def _matches_import_entry(imp: ImportEntry, normalized_queries: list[str]) -> bool:
    if _matches_api_name(imp.name, normalized_queries):
        return True
    if imp.category:
        cat_low = imp.category.lower()
        for q in normalized_queries:
            if q == "suspicious":
                return True
            if q == "crypto" and cat_low == "crypto":
                return True
    return False


def _import_iat_vaddr(imp_addr: int | None, metadata: BinaryMetadata) -> int | None:
    if imp_addr is None or imp_addr <= 0:
        return None
    if metadata.image_base > 0 and imp_addr < metadata.image_base:
        return metadata.image_base + imp_addr
    return imp_addr


def _find_api_anchor_functions(
    resolver: _XrefResolver,
    api_anchors: list[str],
    *,
    max_results: int = 32,
) -> list[FunctionInfo]:
    queries = [q.strip().lower() for q in api_anchors if q and q.strip()]
    if not queries:
        return []

    found: list[FunctionInfo] = []
    seen_addrs: set[int] = set()

    def _add_caller(fn: FunctionInfo | None) -> bool:
        if fn is None or _is_import_candidate(fn) or fn.address in seen_addrs:
            return False
        seen_addrs.add(fn.address)
        found.append(fn)
        return len(found) >= max_results

    # 1. Existing import-thunk matching (ELF PLT, Mach-O stubs, MinGW PE sym.imp.* thunks).
    matching_imports = [
        fn for fn in resolver.functions if _is_import_candidate(fn) and _matches_api_anchor(fn, queries)
    ]
    for imp in matching_imports:
        xr = resolver.get_xrefs(imp.address)
        for caller in xr.get("callers", []):
            caller_fn = _containing_function(caller.from_addr, resolver.functions, resolver.by_addr)
            if _add_caller(caller_fn):
                return found

    # 2. Direct-IAT matching for MSVC/PE binaries calling [rip + disp] -> IAT slot without thunks.
    if len(found) < max_results:
        meta = resolver.get_metadata()
        if meta is not None and meta.imports:
            iat_addrs: list[int] = []
            iat_ranges: list[tuple[int, int]] = []
            seen_iat: set[int] = set()
            for imp_entry in meta.imports:
                if not _matches_import_entry(imp_entry, queries):
                    continue
                iat_va = _import_iat_vaddr(imp_entry.address, meta)
                if iat_va is not None and iat_va not in seen_iat:
                    seen_iat.add(iat_va)
                    iat_addrs.append(iat_va)
                    iat_ranges.append((iat_va, iat_va + 1))

            if iat_addrs:
                direct_callers = _resolve_functions_referencing_targets(
                    resolver,
                    iat_addrs,
                    iat_ranges,
                    max_results=max_results,
                    check_inline_containment=False,
                    allow_text_fallback=False,
                )
                for caller_fn in direct_callers:
                    if _add_caller(caller_fn):
                        return found

    return found


def find_api_anchor_functions(
    backend: DecompilerBackend,
    sample_path: Path,
    sample_sha256: str,
    api_anchors: list[str],
    *,
    functions: list[FunctionInfo] | None = None,
    metadata: BinaryMetadata | None = None,
    max_results: int = 32,
) -> list[FunctionInfo]:
    """Find non-import functions calling imported APIs that match any anchor query (or 'suspicious')."""
    if not api_anchors:
        return []
    fns = functions if functions is not None else backend.list_functions(sample_path, sample_sha256)
    resolver = _XrefResolver(backend, sample_path, sample_sha256, fns, metadata=metadata)
    return _find_api_anchor_functions(resolver, api_anchors, max_results=max_results)


def _addr_in_ranges(addr: int, ranges: list[tuple[int, int]]) -> bool:
    return any(lo <= addr < hi for lo, hi in ranges)


def _insn_references_any_range(
    arch: str,
    insns: list[tuple[int, int, str, str]],
    target_ranges: list[tuple[int, int]],
) -> bool:
    """Check whether disassembled instructions reference any target address range."""
    if not target_ranges:
        return False

    is_arm64 = arch in ("arm64", "aarch64")
    is_x86 = arch in ("x86_64", "amd64", "x64", "x86", "i386", "ia32")
    reg_page: dict[str, int] = {}

    for addr, size, mnem, op_str in insns:
        if is_arm64:
            if mnem == "adrp":
                parts = [p.strip() for p in op_str.split(",")]
                if len(parts) == 2:
                    imm = _parse_imm(parts[1])
                    if imm is not None:
                        reg_page[parts[0].lower()] = imm
                continue
            if mnem == "adr":
                parts = [p.strip() for p in op_str.split(",")]
                if len(parts) >= 2:
                    imm = _parse_imm(parts[1])
                    if imm is not None and _addr_in_ranges(imm, target_ranges):
                        return True
                    reg_page.pop(parts[0].lower(), None)
                continue
            if mnem == "add":
                parts = [p.strip() for p in op_str.split(",")]
                if len(parts) >= 3:
                    dst = parts[0].lower()
                    src = parts[1].lower()
                    imm = _parse_imm(parts[2])
                    if src in reg_page:
                        if imm is not None:
                            if len(parts) >= 4 and "lsl" in parts[3].lower():
                                shift = _parse_imm(parts[3].lower().replace("lsl", ""))
                                if shift is not None:
                                    imm <<= shift
                            if _addr_in_ranges(reg_page[src] + imm, target_ranges):
                                return True
                        elif _addr_in_ranges(reg_page[src], target_ranges):
                            return True
                    if dst in reg_page:
                        reg_page.pop(dst, None)
                continue
            if mnem.startswith(("ldr", "ldp")):
                m = _BRACKET_REG_OFF_RE.search(op_str)
                if m:
                    base = m.group(1).lower()
                    off = _parse_imm(m.group(2)) if m.group(2) else 0
                    if (
                        base in reg_page
                        and off is not None
                        and _addr_in_ranges(reg_page[base] + off, target_ranges)
                    ):
                        return True
                else:
                    base_m = _BRACKET_BASE_RE.search(op_str)
                    if base_m:
                        base = base_m.group(1).lower()
                        if base in reg_page and _addr_in_ranges(reg_page[base], target_ranges):
                            return True
                    elif "," in op_str:
                        imm = _parse_imm(op_str.split(",", 1)[1])
                        if imm is not None and _addr_in_ranges(imm, target_ranges):
                            return True
                dst = op_str.split(",", 1)[0].strip().lower()
                reg_page.pop(dst, None)
                continue
            if mnem in ("bl", "blr"):
                for idx in range(19):
                    reg_page.pop(f"x{idx}", None)
                continue
            if "," in op_str:
                dst = op_str.split(",", 1)[0].strip().lower()
                reg_page.pop(dst, None)
            continue

        if is_x86:
            rip_m = _RIP_REL_RE.search(op_str)
            if rip_m:
                sign = rip_m.group(1)
                disp_tok = rip_m.group(2)
                disp = _parse_imm(disp_tok) if disp_tok else 0
                if disp is not None:
                    if sign == "-":
                        disp = -disp
                    target = addr + size + disp
                    if _addr_in_ranges(target, target_ranges):
                        return True
                continue
            for tok in _HEX_TOKEN_RE.findall(op_str):
                val = _parse_imm(tok)
                if val is not None and _addr_in_ranges(val, target_ranges):
                    return True
            continue

        # Generic fallback for ARM32 / MIPS / RISC-V: check explicit hex immediates.
        for tok in _HEX_TOKEN_RE.findall(op_str):
            val = _parse_imm(tok)
            if val is not None and _addr_in_ranges(val, target_ranges):
                return True

    return False


def _resolve_functions_referencing_targets(
    resolver: _XrefResolver,
    target_addrs: list[int],
    target_ranges: list[tuple[int, int]],
    *,
    max_results: int = 32,
    text_needles: list[str] | None = None,
    max_candidates_to_inspect: int = 24,
    check_inline_containment: bool = False,
    allow_text_fallback: bool = True,
) -> list[FunctionInfo]:
    """Resolve non-import functions referencing target VAs/offsets via xrefs, Capstone, and bounded fallback."""
    meta = resolver.get_metadata()
    found: list[FunctionInfo] = []
    seen_fn_addrs: set[int] = set()

    def _add_fn(fn: FunctionInfo | None) -> bool:
        if fn is None or _is_import_candidate(fn) or fn.address in seen_fn_addrs:
            return False
        seen_fn_addrs.add(fn.address)
        found.append(fn)
        return len(found) >= max_results

    # 0. Optional inline containment check (e.g., constants embedded directly inside a function's code bytes).
    if check_inline_containment:
        for addr in target_addrs:
            fn = _containing_function(addr, resolver.functions, resolver.by_addr)
            if _add_fn(fn):
                return found

    # 1. Backend xrefs to target virtual addresses / file offsets.
    for addr in target_addrs:
        try:
            xr = resolver.backend.xrefs(resolver.sample_path, resolver.sample_sha256, hex(addr))
        except Exception:  # noqa: BLE001
            continue
        for caller in xr.get("callers", []):
            if caller.from_addr == 0:
                continue
            fn = _containing_function(caller.from_addr, resolver.functions, resolver.by_addr)
            if _add_fn(fn):
                return found

    # 2. Fast in-process Capstone scan for instruction-level references to target VAs/offsets.
    if (
        len(found) < max_results
        and target_ranges
        and meta is not None
        and meta.sections
        and resolver.sample_path.is_file()
    ):
        try:
            data = resolver.sample_path.read_bytes()
        except OSError:
            data = b""
        if data:
            arch = meta.arch.lower()
            candidates = [f for f in resolver.functions if not _is_import_candidate(f) and f.size > 0]
            for fn in candidates[:_MAX_STATIC_SCAN_FUNCTIONS]:
                if fn.address in seen_fn_addrs:
                    continue
                raw_off = vaddr_to_file_offset(fn.address, meta)
                if raw_off is None or raw_off >= len(data):
                    continue
                chunk = data[raw_off : raw_off + min(fn.size, _MAX_STATIC_FUNC_BYTES)]
                if not chunk:
                    continue
                try:
                    raw_insns = disassemble_bytes(
                        chunk,
                        arch=arch,
                        bits=meta.bits or 64,
                        endianness=meta.endianness,
                        base_address=fn.address,
                        max_instructions=_MAX_STATIC_FUNC_INSNS,
                    )
                except Exception:  # noqa: BLE001
                    continue
                packed = [(i.address, i.size, i.mnemonic.lower(), i.op_str) for i in raw_insns]
                if _insn_references_any_range(arch, packed, target_ranges) and _add_fn(fn):
                    return found

    # 2.5 Fast whole-section Capstone data-xref fallback + PE64 .pdata enclosing function recovery
    # (catches string/table refs inside functions whose prologues were hooked/missed by Rizin).
    if (
        len(found) < max_results
        and target_ranges
        and meta is not None
        and meta.sections
        and resolver.sample_path.is_file()
        and meta.arch.lower() in ("x86_64", "amd64", "x64", "x86", "i386", "ia32", "arm64", "aarch64")
    ):
        pdata_ranges: list[tuple[int, int, str]] = []
        if meta.file_format == "pe":
            for pe_fn in meta.extra.get("pdata_functions") or extract_pe64_pdata(resolver.sample_path, meta):
                pa = int(pe_fn.get("address", 0))
                ps = int(pe_fn.get("size", 0))
                if pa and ps > 0:
                    pdata_ranges.append((pa, pa + ps, str(pe_fn.get("name", f"pdata_{pa:x}"))))
        for lo, hi in target_ranges[:8]:
            try:
                dx_hits = find_data_xrefs(
                    resolver.sample_path,
                    lo,
                    metadata=meta,
                    range_size=max(1, hi - lo),
                    limit=16,
                )
            except Exception:  # noqa: BLE001
                continue
            for dx in dx_hits:
                fn = _containing_function(dx.insn_address, resolver.functions, resolver.by_addr)
                if fn is None and pdata_ranges:
                    for p_start, p_end, p_name in pdata_ranges:
                        if p_start <= dx.insn_address < p_end:
                            fn = FunctionInfo(
                                address=p_start,
                                name=p_name,
                                size=p_end - p_start,
                                tags=["pdata", "data_xref"],
                            )
                            resolver.by_addr.setdefault(p_start, fn)
                            break
                if fn is None:
                    fn = FunctionInfo(
                        address=dx.insn_address,
                        name=f"code_{dx.insn_address:x}",
                        size=16,
                        tags=["data_xref"],
                    )
                    resolver.by_addr.setdefault(dx.insn_address, fn)
                if _add_fn(fn):
                    return found

    # 3. Bounded disassembly / decompilation text fallback only when xrefs & Capstone found nothing.
    # Avoid invoking slow per-function Rizin subprocesses on large native binaries already scanned by Capstone.
    is_large_native = (
        meta is not None
        and meta.arch.lower() in ("x86_64", "amd64", "x64", "x86", "i386", "ia32", "arm64", "aarch64")
        and resolver.sample_path.is_file()
        and resolver.sample_path.stat().st_size > 512 * 1024
    )
    needles = text_needles or []
    addr_patterns = [
        re.compile(rf"(?<![0-9a-fA-F])0x{a:x}(?![0-9a-fA-F])", re.IGNORECASE)
        for a in target_addrs[:16]
    ]
    if allow_text_fallback and not found and not is_large_native and (needles or addr_patterns):
        non_imports = [f for f in resolver.functions if not _is_import_candidate(f)]
        bounded = non_imports[: max(1, max_candidates_to_inspect)]
        for fn in bounded:
            text = ""
            try:
                text = resolver.backend.disassemble_function(
                    resolver.sample_path, resolver.sample_sha256, hex(fn.address)
                )
            except Exception:  # noqa: BLE001
                text = ""
            if text:
                low_text = text.lower()
                if (
                    any(n in low_text for n in needles) or any(p.search(text) for p in addr_patterns)
                ) and _add_fn(fn):
                    return found

        if not found:
            for fn in bounded[: min(12, len(bounded))]:
                try:
                    dec = resolver.backend.decompile(
                        resolver.sample_path, resolver.sample_sha256, hex(fn.address)
                    )
                except Exception:  # noqa: BLE001
                    continue
                low_code = dec.pseudocode.lower()
                if (
                    any(n in low_code for n in needles)
                    or any(p.search(dec.pseudocode) for p in addr_patterns)
                ) and _add_fn(fn):
                    return found

    return found


def _find_string_anchor_functions(
    resolver: _XrefResolver,
    string_anchors: list[str],
    *,
    max_results: int = 32,
    max_candidates_to_inspect: int = 24,
) -> list[FunctionInfo]:
    queries = [q.strip() for q in string_anchors if q and q.strip()]
    if not queries:
        return []

    meta = resolver.get_metadata()
    string_addrs: list[int] = []
    seen_str_addrs: set[int] = set()
    target_ranges: list[tuple[int, int]] = []
    matched_values: list[str] = []

    if resolver.sample_path.is_file():
        for q in queries:
            min_len = max(2, min(4, len(q)))
            try:
                hits = extract_strings(
                    resolver.sample_path,
                    metadata=meta,
                    min_length=min_len,
                    query=q,
                    limit=32,
                )
            except Exception:  # noqa: BLE001
                hits = []
            for hit in hits:
                byte_len = max(1, len(hit.value) * (2 if hit.encoding == "utf-16le" else 1))
                matched_values.append(hit.value)
                vaddr = _file_offset_to_vaddr(hit.offset, meta)
                for candidate_addr in (vaddr, hit.offset):
                    if candidate_addr is not None and candidate_addr not in seen_str_addrs:
                        seen_str_addrs.add(candidate_addr)
                        string_addrs.append(candidate_addr)
                range_addr = vaddr if vaddr is not None else hit.offset
                target_ranges.append((range_addr, range_addr + byte_len))

    needles = [q.lower() for q in queries]
    for val in matched_values[:16]:
        low_val = val.lower()
        if low_val not in needles:
            needles.append(low_val)

    return _resolve_functions_referencing_targets(
        resolver,
        string_addrs,
        target_ranges,
        max_results=max_results,
        text_needles=needles,
        max_candidates_to_inspect=max_candidates_to_inspect,
        check_inline_containment=False,
    )


def find_string_anchor_functions(
    backend: DecompilerBackend,
    sample_path: Path,
    sample_sha256: str,
    string_anchors: list[str],
    *,
    functions: list[FunctionInfo] | None = None,
    max_results: int = 32,
    max_candidates_to_inspect: int = 24,
) -> list[FunctionInfo]:
    """Find non-import functions referencing strings matching any anchor query."""
    if not string_anchors:
        return []
    fns = functions if functions is not None else backend.list_functions(sample_path, sample_sha256)
    resolver = _XrefResolver(backend, sample_path, sample_sha256, fns)
    return _find_string_anchor_functions(
        resolver,
        string_anchors,
        max_results=max_results,
        max_candidates_to_inspect=max_candidates_to_inspect,
    )


def _find_crypto_anchor_functions(
    resolver: _XrefResolver,
    *,
    algorithms: list[str] | set[str] | tuple[str, ...] | None = None,
    max_results: int = 32,
    max_candidates_to_inspect: int = 24,
) -> list[FunctionInfo]:
    algo_filter = {a.strip().lower() for a in algorithms if a and a.strip()} if algorithms else None
    meta = resolver.get_metadata()

    target_addrs: list[int] = []
    seen_addrs: set[int] = set()
    target_ranges: list[tuple[int, int]] = []

    if resolver.sample_path.is_file():
        try:
            hits = scan_crypto_constants(resolver.sample_path, metadata=meta)
        except Exception:  # noqa: BLE001
            hits = []
        if algo_filter:
            hits = [h for h in hits if h.algorithm.lower() in algo_filter]
        hits.sort(
            key=lambda h: (
                _CRYPTO_CATEGORY_PRIORITY.get(h.category, 9),
                0 if h.confidence == "high" else 1,
                h.file_offset,
            )
        )
        for hit in hits:
            byte_len = max(1, hit.byte_length)
            vaddr = (
                hit.virtual_address
                if hit.virtual_address is not None
                else _file_offset_to_vaddr(hit.file_offset, meta)
            )
            for candidate_addr in (vaddr, hit.file_offset):
                if candidate_addr is not None and candidate_addr not in seen_addrs:
                    seen_addrs.add(candidate_addr)
                    target_addrs.append(candidate_addr)
            range_addr = vaddr if vaddr is not None else hit.file_offset
            target_ranges.append((range_addr, range_addr + byte_len))

    found: list[FunctionInfo] = []
    seen_fn_addrs: set[int] = set()

    def _add_fn(fn: FunctionInfo) -> bool:
        if _is_import_candidate(fn) or fn.address in seen_fn_addrs:
            return False
        seen_fn_addrs.add(fn.address)
        found.append(fn)
        return len(found) >= max_results

    if target_addrs:
        for fn in _resolve_functions_referencing_targets(
            resolver,
            target_addrs,
            target_ranges,
            max_results=max_results,
            max_candidates_to_inspect=max_candidates_to_inspect,
            check_inline_containment=True,
        ):
            if _add_fn(fn):
                return found

    if len(found) < max_results:
        import_queries = sorted(algo_filter) if algo_filter else ["crypto"]
        for fn in _find_api_anchor_functions(
            resolver,
            import_queries,
            max_results=max_results - len(found),
        ):
            if _add_fn(fn):
                return found

    return found


def find_crypto_anchor_functions(
    backend: DecompilerBackend,
    sample_path: Path,
    sample_sha256: str,
    functions: list[FunctionInfo] | None = None,
    *,
    metadata: BinaryMetadata | None = None,
    algorithms: list[str] | set[str] | tuple[str, ...] | None = None,
    max_results: int = 32,
    max_candidates_to_inspect: int = 24,
) -> list[int]:
    """Find addresses of non-import functions referencing crypto constants or calling crypto APIs."""
    fns = functions if functions is not None else backend.list_functions(sample_path, sample_sha256)
    resolver = _XrefResolver(backend, sample_path, sample_sha256, fns, metadata=metadata)
    matched = _find_crypto_anchor_functions(
        resolver,
        algorithms=algorithms,
        max_results=max_results,
        max_candidates_to_inspect=max_candidates_to_inspect,
    )
    return [fn.address for fn in matched]


def _shortest_path_bfs(
    adj: dict[int, list[int]],
    start: int,
    target: int,
    allowed: set[int],
) -> list[int] | None:
    if start not in allowed or target not in allowed:
        return None
    if start == target:
        return [start]
    visited: set[int] = {start}
    queue: deque[tuple[int, list[int]]] = deque([(start, [start])])
    while queue:
        node, trail = queue.popleft()
        for nxt in adj.get(node, []):
            if nxt not in allowed or nxt in visited:
                continue
            new_trail = [*trail, nxt]
            if nxt == target:
                return new_trail
            visited.add(nxt)
            queue.append((nxt, new_trail))
    return None


def rank_functions(
    functions: list[FunctionInfo],
    annotations: list[AnnotationRecord] | None = None,
) -> list[FunctionInfo]:
    """Score functions by analytical interest so agents inspect high-signal code first."""
    annotated_addrs = {a.address for a in (annotations or [])}
    ranked: list[FunctionInfo] = []
    for fn in functions:
        score = 0.0
        if fn.is_import:
            score -= 50.0
        if fn.is_thunk and not fn.is_import:
            score -= 10.0
        # Sweet spot: non-trivial functions with active call edges.
        if 32 <= fn.size <= 4096:
            score += min(30.0, fn.size / 32.0)
        elif fn.size > 4096:
            score += 20.0
        score += min(25.0, fn.callees_count * 4.0)
        score += min(15.0, fn.callers_count * 2.5)

        lower = (fn.display_name or fn.name).lower()
        if any(hint in lower for hint in HIGH_VALUE_NAME_HINTS):
            score += 20.0
        if fn.address in annotated_addrs:
            score += 15.0

        ranked.append(fn.model_copy(update={"score": round(score, 2)}))

    ranked.sort(key=lambda f: f.score, reverse=True)
    return ranked


def slice_call_graph(
    backend: DecompilerBackend,
    sample_path: Path,
    sample_sha256: str,
    *,
    annotations: list[AnnotationRecord] | None = None,
    seed_targets: list[str] | None = None,
    string_anchors: list[str] | None = None,
    api_anchors: list[str] | None = None,
    crypto_anchors: bool = False,
    max_functions: int = 12,
    max_depth: int = 3,
    include_decompile: bool = True,
    char_budget: int = 16000,
) -> CallGraphSlice:
    """Build a focused call-graph slice connecting entrypoints and anchor/seed targets within a char budget."""
    raw_fns = backend.list_functions(sample_path, sample_sha256)
    enriched = apply_overlay_to_functions(raw_fns, annotations or [])
    ranked = rank_functions(enriched, annotations)

    by_addr: dict[int, FunctionInfo] = {f.address: f for f in ranked}
    non_imports = [f for f in ranked if not f.is_import]
    resolver = _XrefResolver(backend, sample_path, sample_sha256, ranked)

    seed_addrs: list[int] = []
    anchor_addrs: list[int] = []
    explicit_seed_addrs: list[int] = []
    resolved_labels: list[str] = []

    def _register_seed(fn: FunctionInfo, *, is_anchor: bool = False) -> None:
        by_addr.setdefault(fn.address, fn)
        if fn.address not in seed_addrs:
            seed_addrs.append(fn.address)
            resolved_labels.append(_fn_label(fn))
        if is_anchor and fn.address not in anchor_addrs:
            anchor_addrs.append(fn.address)
        if not is_anchor and fn.address not in explicit_seed_addrs:
            explicit_seed_addrs.append(fn.address)

    normalized_api_anchors = [q.strip().lower() for q in (api_anchors or []) if q and q.strip()]
    wants_crypto_anchors = crypto_anchors or ("crypto" in normalized_api_anchors)

    if api_anchors:
        for fn in _find_api_anchor_functions(resolver, api_anchors, max_results=max_functions):
            _register_seed(fn, is_anchor=True)

    if wants_crypto_anchors:
        for fn in _find_crypto_anchor_functions(resolver, max_results=max_functions):
            _register_seed(fn, is_anchor=True)

    if string_anchors:
        for fn in _find_string_anchor_functions(resolver, string_anchors, max_results=max_functions):
            _register_seed(fn, is_anchor=True)

    if seed_targets:
        meta = resolver.get_metadata()
        pdata_by_addr: dict[int, dict[str, int | str]] | None = None
        for query in seed_targets:
            q = query.strip().lower()
            if not q:
                continue
            parsed_q = _parse_imm(q)
            matched_fn: FunctionInfo | None = None
            if parsed_q is not None and parsed_q in by_addr:
                matched_fn = by_addr[parsed_q]
            if matched_fn is None:
                for f in ranked:
                    hay = f"{f.name} {f.display_name or ''} 0x{f.address:x}".lower()
                    if q in hay:
                        matched_fn = f
                        break
            if matched_fn is None and parsed_q is not None and parsed_q > 0:
                # Fall back to PE64 .pdata or synthetic explicit-address seed.
                if pdata_by_addr is None and meta is not None and meta.file_format == "pe":
                    entries = meta.extra.get("pdata_functions") or extract_pe64_pdata(sample_path, meta)
                    pdata_by_addr = {int(e["address"]): e for e in entries if e.get("address")}
                p_entry = (pdata_by_addr or {}).get(parsed_q)
                if p_entry is not None:
                    matched_fn = FunctionInfo(
                        address=parsed_q,
                        name=str(p_entry.get("name", f"pdata_{parsed_q:x}")),
                        size=int(p_entry.get("size", 0) or 0),
                        tags=["pdata"],
                    )
                else:
                    matched_fn = FunctionInfo(
                        address=parsed_q,
                        name=f"sub_{parsed_q:x}",
                        size=0,
                        tags=["seed"],
                    )
            if matched_fn is not None:
                _register_seed(matched_fn, is_anchor=False)

    if not seed_addrs:
        # Prefer entry/main + top high-value functions.
        for f in non_imports:
            if _is_entrypoint_function(f) and f.address not in seed_addrs:
                seed_addrs.append(f.address)
                resolved_labels.append(_fn_label(f))
        for f in non_imports[: min(4, max_functions)]:
            if f.address not in seed_addrs:
                seed_addrs.append(f.address)
                resolved_labels.append(_fn_label(f))

    selected_addrs: list[int] = []
    seen: set[int] = set()
    edges: list[CallGraphEdge] = []
    edge_keys: set[tuple[int, int]] = set()
    adj: dict[int, list[int]] = {}

    def _record_edge(src: int, dst: int, src_fallback: str | None = None, dst_fallback: str | None = None) -> None:
        if src == 0 or dst == 0 or (src, dst) in edge_keys:
            return
        edge_keys.add((src, dst))
        s_name = _fn_label(by_addr[src]) if src in by_addr else (src_fallback or hex(src))
        d_name = _fn_label(by_addr[dst]) if dst in by_addr else (dst_fallback or hex(dst))
        edges.append(CallGraphEdge(caller=src, callee=dst, caller_name=s_name, callee_name=d_name))
        adj.setdefault(src, []).append(dst)

    def _enqueue_callers(curr: int, depth: int, queue: deque[tuple[int, int, bool]], *, expand_callees: bool) -> None:
        xr = resolver.get_xrefs(curr)
        # Prioritize entrypoint callers at the same BFS depth so Entry -> Sink paths fit tight budgets.
        caller_entries = sorted(
            xr.get("callers", []),
            key=lambda c: 0 if (c.from_addr in by_addr and _is_entrypoint_function(by_addr[c.from_addr])) else 1,
        )
        for caller in caller_entries:
            src = caller.from_addr
            _record_edge(src, curr, src_fallback=caller.from_name)
            if src in by_addr and not by_addr[src].is_import and src not in seen:
                queue.append((src, depth + 1, expand_callees))

    def _enqueue_callees(
        curr: int,
        depth: int,
        queue: deque[tuple[int, int, bool]],
        *,
        record_only: bool = False,
        expand_callees: bool = True,
    ) -> None:
        xr = resolver.get_xrefs(curr)
        for callee in xr.get("callees", []):
            dst = callee.to_addr
            _record_edge(curr, dst, dst_fallback=callee.to_name)
            if not record_only and dst in by_addr and not by_addr[dst].is_import and dst not in seen:
                queue.append((dst, depth + 1, expand_callees))

    # When anchors are present, run caller-first backward BFS from anchors to reach entrypoints
    # without wasting max_functions budget on unrelated decoy branches hanging off ancestors.
    anchor_set = set(anchor_addrs)
    if anchor_addrs:
        bfs_queue: deque[tuple[int, int, bool]] = deque((a, 0, False) for a in anchor_addrs)
        while bfs_queue and len(selected_addrs) < max_functions:
            curr, depth, allow_callees = bfs_queue.popleft()
            if curr in seen:
                continue
            seen.add(curr)
            if curr in by_addr:
                selected_addrs.append(curr)

            if curr in anchor_set:
                # Record anchor's direct outgoing edges (e.g., calls to sink imports) for graph completeness.
                _enqueue_callees(curr, depth, bfs_queue, record_only=True)

            if depth >= max_depth:
                continue

            _enqueue_callers(curr, depth, bfs_queue, expand_callees=False)
            if allow_callees:
                _enqueue_callees(curr, depth, bfs_queue, record_only=False, expand_callees=True)

        # If explicit seed_targets were also supplied, expand them with any remaining budget.
        if explicit_seed_addrs and len(selected_addrs) < max_functions:
            extra_queue: deque[tuple[int, int, bool]] = deque(
                (a, 0, True) for a in explicit_seed_addrs if a not in seen
            )
            while extra_queue and len(selected_addrs) < max_functions:
                curr, depth, _ = extra_queue.popleft()
                if curr in seen:
                    continue
                seen.add(curr)
                if curr in by_addr:
                    selected_addrs.append(curr)
                if depth >= max_depth:
                    continue
                _enqueue_callees(curr, depth, extra_queue, record_only=False, expand_callees=True)
                _enqueue_callers(curr, depth, extra_queue, expand_callees=True)
    else:
        # Preserve original bidirectional BFS when no anchors are specified.
        std_queue: deque[tuple[int, int, bool]] = deque((a, 0, True) for a in seed_addrs)
        while std_queue and len(selected_addrs) < max_functions:
            curr, depth, _ = std_queue.popleft()
            if curr in seen:
                continue
            seen.add(curr)
            if curr in by_addr:
                selected_addrs.append(curr)
            if depth >= max_depth:
                continue
            _enqueue_callees(curr, depth, std_queue, record_only=False, expand_callees=True)
            _enqueue_callers(curr, depth, std_queue, expand_callees=True)

    # Extract concise call paths, prioritizing shortest Entry/Root -> Anchor paths via BFS.
    selected_set = set(selected_addrs)
    indegree = {a: 0 for a in selected_addrs}
    for e in edges:
        if e.caller in selected_set and e.callee in selected_set and e.caller != e.callee:
            indegree[e.callee] = indegree.get(e.callee, 0) + 1

    entry_roots: list[int] = [a for a in selected_addrs if a in by_addr and _is_entrypoint_function(by_addr[a])]
    zero_indegree_roots = [a for a in selected_addrs if indegree.get(a, 0) == 0 and a not in entry_roots]
    ordered_roots = [*entry_roots, *zero_indegree_roots] or selected_addrs[:1]

    path_targets = list(anchor_addrs)
    if not path_targets and explicit_seed_addrs:
        path_targets = [a for a in explicit_seed_addrs if a not in entry_roots]

    paths: list[list[str]] = []
    seen_paths: set[tuple[str, ...]] = set()

    def _add_path(trail: list[int]) -> None:
        if len(trail) <= 1:
            return
        named = [_fn_label(by_addr[a]) for a in trail if a in by_addr]
        if len(named) <= 1:
            return
        key = tuple(named)
        if key not in seen_paths and len(paths) < 12:
            seen_paths.add(key)
            paths.append(named)

    # 1. Shortest BFS paths from entrypoint(s) / root callers to each anchor/sink.
    for target in path_targets:
        if target not in selected_set:
            continue
        best_entry_trail: list[int] | None = None
        for root in entry_roots:
            if root == target:
                continue
            trail = _shortest_path_bfs(adj, root, target, selected_set)
            if trail is not None and (best_entry_trail is None or len(trail) < len(best_entry_trail)):
                best_entry_trail = trail
        if best_entry_trail is not None:
            _add_path(best_entry_trail)
            continue

        best_root_trail: list[int] | None = None
        for root in zero_indegree_roots:
            if root == target:
                continue
            trail = _shortest_path_bfs(adj, root, target, selected_set)
            if trail is not None and (best_root_trail is None or len(trail) < len(best_root_trail)):
                best_root_trail = trail
        if best_root_trail is not None:
            _add_path(best_root_trail)

    # 2. Fill remaining path slots with general root-to-leaf paths if needed.
    if len(paths) < 12:
        for root in ordered_roots[:3]:
            stack: list[tuple[int, list[int]]] = [(root, [root])]
            while stack and len(paths) < 12:
                node, trail = stack.pop()
                nexts = [n for n in adj.get(node, []) if n in selected_set and n not in trail]
                if not nexts or len(trail) >= max_depth + 2:
                    _add_path(trail)
                else:
                    for nxt in nexts[:4]:
                        stack.append((nxt, [*trail, nxt]))

    # Optionally pack decompiled code for the top selected non-import functions within char_budget.
    selected_functions = [by_addr[a] for a in selected_addrs if a in by_addr]
    selected_functions.sort(key=lambda f: f.score, reverse=True)

    snippets: dict[str, str] = {}
    if include_decompile and char_budget > 0:
        decompile_order = sorted(
            selected_functions,
            key=lambda f: (0 if f.address in anchor_set else 1, -f.score),
        )
        used = 0
        for fn in decompile_order:
            if fn.is_import:
                continue
            if used >= char_budget:
                break
            try:
                dec = backend.decompile(sample_path, sample_sha256, hex(fn.address))
                dec = apply_overlay_to_decompile(dec, annotations or [], known_functions=enriched)
                text = dec.pseudocode
                remaining = char_budget - used
                if len(text) > remaining:
                    text = text[: max(200, remaining)] + "\n// ... [truncated to slice budget]"
                key = f"{_fn_label(fn)} @ 0x{fn.address:x}"
                snippets[key] = text
                used += len(text)
            except Exception:  # noqa: BLE001
                continue

    return CallGraphSlice(
        sample_sha256=sample_sha256,
        backend=backend.name,
        seed_targets=resolved_labels,
        total_functions_in_binary=len(raw_fns),
        selected_functions=selected_functions,
        edges=edges,
        paths=paths,
        decompiled_snippets=snippets,
    )

