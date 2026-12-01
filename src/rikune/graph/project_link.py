"""Multi-binary cross-component project linker for APK/DEX, JNI, JS/ASAR, WASM, and native libraries."""

from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from rikune.core.models import BinaryMetadata, ExportEntry
from rikune.static.app_bundle import (
    BundleEntryInfo,
    _flatten_asar_tree,
    _parse_asar_header,
    detect_app_bundle,
)
from rikune.static.dex_disasm import (
    DexMethodSummary,
    _disassemble_code_units,
    _iter_dex_methods,
    _parse_dex_index,
)
from rikune.static.formats import parse_binary_metadata
from rikune.static.wasm_disasm import _parse_wasm_module
from rikune.verify.jni import decode_jni_symbol, scan_jni_exports

# ---------------------------------------------------------------------------
# Public Pydantic Models
# ---------------------------------------------------------------------------


class ProjectComponent(BaseModel):
    sample_id: str
    filename: str
    role: str
    arch: str = "unknown"
    symbol_count: int = 0


class CrossBinaryLink(BaseModel):
    kind: str
    source_sample: str
    source_symbol: str
    target_sample: str
    target_symbol: str
    target_address: int | None = None
    target_address_hex: str | None = None
    confidence: Literal["high", "medium", "low"] = "high"
    detail: str = ""


class ProjectLinkReport(BaseModel):
    components: list[ProjectComponent] = Field(default_factory=list)
    links: list[CrossBinaryLink] = Field(default_factory=list)
    unresolved_references: list[dict[str, str]] = Field(default_factory=list)
    summary: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Constants & Regexes
# ---------------------------------------------------------------------------

_MAX_READ_BYTES = 32 * 1024 * 1024
_MAX_JS_BYTES = 4 * 1024 * 1024
_MAX_ASAR_JS_ENTRIES = 128
_MAX_ASAR_HEADER_BYTES = 16 * 1024 * 1024
_MAX_DEX_LOAD_SCAN_METHODS = 2000

_ELF_MAGIC = b"\x7fELF"
_PE_MAGIC = b"MZ"
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)
_WASM_MAGIC = b"\x00asm"
_DEX_MAGIC = b"dex\n"
_ZIP_MAGIC = b"PK\x03\x04"

_JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"})
_NATIVE_LIB_EXTENSIONS = frozenset({".so", ".dll", ".dylib", ".node", ".ocx", ".drv"})

# Standard OS/runtime libraries whose unmatched imports should not spam unresolved_references
_SYSTEM_LIB_PREFIXES = (
    "libc.so",
    "libm.so",
    "libdl.so",
    "libpthread.so",
    "librt.so",
    "libstdc++.so",
    "libgcc_s.so",
    "liblog.so",
    "libz.so",
    "libandroid.so",
    "ld-linux",
    "libc++",
    "libsystem",
    "kernel32.dll",
    "ntdll.dll",
    "user32.dll",
    "advapi32.dll",
    "gdi32.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "vcruntime",
    "api-ms-win-",
    "ws2_32.dll",
    "shell32.dll",
    "ole32.dll",
)

# JS extraction regexes
_WASM_FILE_REF_RE = re.compile(
    r"""['"`]([^'"`\s\\]+\.wasm(?:\?[^'"`\s]*)?)['"`]""",
    re.IGNORECASE,
)
_WASM_API_HINT_RE = re.compile(
    r"\bWebAssembly\s*\.\s*(?:instantiateStreaming|instantiate|compileStreaming|compile|Module|Instance)\b"
)
_EXPORTS_DOT_RE = re.compile(
    r"\b(?:[A-Za-z_$][\w$]*\.)?exports\s*\.\s*([A-Za-z_$][\w$]*)"
)
_EXPORTS_BRACKET_RE = re.compile(
    r"""\b(?:[A-Za-z_$][\w$]*\.)?exports\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*]"""
)
_EXPORTS_DESTRUCTURE_RE = re.compile(
    r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:await\s+)?[\w$.]*\bexports\b"
)
_REQUIRE_OR_IMPORT_RE = re.compile(
    r"""(?:\brequire\s*\(\s*|\bimport\s+(?:[^'"]+\s+from\s+)?|\bimport\s*\(\s*)['"]([^'"]+)['"]"""
)
_DLOPEN_JS_RE = re.compile(
    r"""\b(?:process\.dlopen|dlopen|LoadLibrary[AW]?|ffi\.Library|koffi\.load)\s*\(([^)]*)\)"""
)
_QUOTED_STR_RE = re.compile(r"""['"]([^'"]+)['"]""")
_JS_CONST_REG_RE = re.compile(r"^\s*(v\d+)\s*,")
_DEX_INVOKE_REGS_RE = re.compile(r"\{([^}]*)\}")
_NATIVE_LIB_NAME_RE = re.compile(
    r"""([A-Za-z0-9_./-]+\.(?:so(?:\.\d+)*|dll|dylib|node))""",
    re.IGNORECASE,
)

_IGNORED_JS_EXPORT_PROPS = frozenset(
    {
        "default",
        "memory",
        "table",
        "__esModule",
        "__indirect_function_table",
        "prototype",
        "constructor",
        "toString",
        "valueOf",
        "then",
        "catch",
        "length",
        "name",
        "call",
        "apply",
        "bind",
    }
)


# ---------------------------------------------------------------------------
# Internal Per-Component Parsed Data
# ---------------------------------------------------------------------------


@dataclass
class _JniExportInfo:
    symbol: str
    address: int
    java_class: str | None
    method_name: str | None


@dataclass
class _JsExtraction:
    wasm_refs: list[str] = field(default_factory=list)
    wasm_export_refs: list[str] = field(default_factory=list)
    has_wasm_api: bool = False
    native_lib_refs: list[str] = field(default_factory=list)
    js_refs: list[str] = field(default_factory=list)
    called_symbols: set[str] = field(default_factory=set)


@dataclass
class _WasmExportInfo:
    name: str
    func_idx: int
    code_offset: int
    signature: str = ""


@dataclass
class _AnalyzedSample:
    sample_id: str
    path: Path
    filename: str
    role: str
    arch: str = "unknown"
    metadata: BinaryMetadata | None = None
    # DEX/APK data
    dex_methods: list[DexMethodSummary] = field(default_factory=list)
    dex_native_methods: list[DexMethodSummary] = field(default_factory=list)
    dex_load_libraries: list[str] = field(default_factory=list)
    dex_strings: set[str] = field(default_factory=set)
    # Native / JNI data
    jni_exports: list[_JniExportInfo] = field(default_factory=list)
    jni_onload: int | None = None
    jni_registered: list[dict[str, Any]] = field(default_factory=list)
    raw_ascii_blob: bytes = b""
    # WASM data
    wasm_exports: dict[str, _WasmExportInfo] = field(default_factory=dict)
    # JS / ASAR data
    js_info: _JsExtraction = field(default_factory=_JsExtraction)
    asar_entries: list[str] = field(default_factory=list)
    asar_embedded_wasm: dict[str, dict[str, _WasmExportInfo]] = field(default_factory=dict)
    asar_embedded_js: set[str] = field(default_factory=set)


# ---------------------------------------------------------------------------
# Helpers: JNI Mangling, Symbol & Filename Normalization
# ---------------------------------------------------------------------------


def _jni_escape_segment(text: str) -> str:
    """Apply JNI specification escaping to a class-path segment or method name."""
    out: list[str] = []
    for ch in text:
        if ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        elif ch.isascii() and ch.isalnum():
            out.append(ch)
        else:
            out.append(f"_0{ord(ch):04x}")
    return "".join(out)


def mangle_jni_name(class_name: str, method_name: str, descriptor: str | None = None) -> str:
    """Compute the canonical JNI C symbol name `Java_<pkg>_<Class>_<method>` (with `_1` escaping)."""
    cls = class_name.strip()
    if cls.startswith("L") and cls.endswith(";"):
        cls = cls[1:-1]
    parts = [p for p in re.split(r"[./]", cls) if p]
    escaped_cls = "_".join(_jni_escape_segment(p) for p in parts)
    escaped_method = _jni_escape_segment(method_name.strip())
    base = f"Java_{escaped_cls}_{escaped_method}" if escaped_cls else f"Java_{escaped_method}"
    if descriptor:
        m = re.match(r"^\(([^)]*)\)", descriptor.strip())
        if m and m.group(1):
            arg_parts = m.group(1).split("/")
            escaped_args = "_".join(_jni_escape_segment(p) for p in arg_parts)
            return f"{base}__{escaped_args}"
    return base


def _strip_symbol_version(name: str) -> str:
    clean = name.strip()
    if "@@" in clean:
        clean = clean.split("@@", 1)[0]
    elif "@" in clean:
        clean = clean.split("@", 1)[0]
    return clean


def _normalize_lib_stem(name: str) -> str:
    """Normalize `libfoo.so.1`, `foo.dll`, `libfoo.dylib`, or `foo` -> lowercase `foo`."""
    base = Path(name.replace("\\", "/")).name.lower()
    # Strip .so.1.2 / .so / .dll / .dylib / .node
    base = re.sub(r"\.so(?:\.\d+)*$", "", base)
    for ext in (".dll", ".dylib", ".node", ".ocx"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    if base.startswith("lib") and len(base) > 3:
        base = base[3:]
    return base


def _is_native_lib_filename(filename: str) -> bool:
    low = filename.lower()
    if re.search(r"\.so(?:\.\d+)*$", low):
        return True
    return Path(low).suffix in _NATIVE_LIB_EXTENSIONS


def _is_system_library(lib_name: str) -> bool:
    base = Path(lib_name.replace("\\", "/")).name.lower()
    if not base:
        return False
    return any(base.startswith(prefix) for prefix in _SYSTEM_LIB_PREFIXES)


def _fmt_hex(addr: int | None) -> str | None:
    if addr is None:
        return None
    return f"0x{addr:x}"


# ---------------------------------------------------------------------------
# Parsers per Component Kind
# ---------------------------------------------------------------------------


def _safe_read_head(path: Path, n: int = 32) -> bytes:
    if not path.is_file():
        return b""
    try:
        with path.open("rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def _safe_read_bounded(path: Path, max_bytes: int = _MAX_READ_BYTES) -> bytes:
    if not path.is_file():
        return b""
    try:
        with path.open("rb") as fh:
            return fh.read(max_bytes)
    except OSError:
        return b""


def _is_apk_zip(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            return "AndroidManifest.xml" in names or any(
                n.endswith(".dex") and "/" not in n for n in names
            )
    except (zipfile.BadZipFile, OSError):
        return False


def _extract_dex_details(
    dex_bytes: bytes,
) -> tuple[list[DexMethodSummary], list[DexMethodSummary], list[str], set[str]]:
    """Extract defined methods, native methods, System.loadLibrary targets, and DEX strings."""
    try:
        dex = _parse_dex_index(dex_bytes)
        all_pairs = _iter_dex_methods(dex)
    except (ValueError, struct.error):
        return [], [], [], set()

    all_methods = [summary for summary, _raw in all_pairs]
    native_methods = [
        m
        for m in all_methods
        if "native" in m.access_flags
        or (m.code_offset == 0 and "abstract" not in m.access_flags and m.method_name != "<clinit>")
    ]

    # Collect bounded string table for loadLibrary fallback & JNI heuristics
    dex_strings: set[str] = set()
    has_load_lib_str = False
    for idx in range(min(dex.string_ids_size, 5000)):
        s = dex.get_string(idx)
        dex_strings.add(s)
        if s in ("loadLibrary", "load"):
            has_load_lib_str = True

    load_libs: list[str] = []
    seen_libs: set[str] = set()

    # Scan Dalvik bytecode of methods with code_item for const-string -> invoke System.loadLibrary
    scanned = 0
    for m in all_methods:
        if m.code_offset == 0 or m.insns_size == 0:
            continue
        if scanned >= _MAX_DEX_LOAD_SCAN_METHODS:
            break
        scanned += 1
        if m.code_offset + 16 > len(dex_bytes):
            continue
        insns_start = m.code_offset + 16
        insns_end = insns_start + m.insns_size * 2
        if insns_end > len(dex_bytes):
            continue
        units = list(struct.unpack_from(f"{dex.endian}{m.insns_size}H", dex_bytes, insns_start))
        insns = _disassemble_code_units(dex, units, max_instructions=256)

        reg_strings: dict[str, str] = {}
        for insn in insns:
            mnem = insn.mnemonic
            if mnem.startswith("const-string") and insn.comment is not None:
                rm = _JS_CONST_REG_RE.match(insn.operands)
                if rm:
                    reg_strings[rm.group(1)] = insn.comment
            elif mnem.startswith("move-object"):
                parts = [p.strip() for p in insn.operands.split(",")]
                if len(parts) == 2 and parts[1] in reg_strings:
                    reg_strings[parts[0]] = reg_strings[parts[1]]
            elif mnem.startswith("invoke-"):
                target = insn.comment or insn.operands
                if (
                    "System->loadLibrary(" in target
                    or "Runtime->loadLibrary(" in target
                    or "System->load(" in target
                ):
                    rm_regs = _DEX_INVOKE_REGS_RE.search(insn.operands)
                    if rm_regs:
                        regs = [r.strip() for r in rm_regs.group(1).split(",") if r.strip()]
                        # For invoke-static System.loadLibrary(arg0), arg is regs[0];
                        # for invoke-virtual Runtime.loadLibrary(this, arg0), arg is regs[-1].
                        for r in reversed(regs):
                            if r in reg_strings:
                                lib_val = reg_strings[r].strip()
                                if lib_val and lib_val not in seen_libs:
                                    seen_libs.add(lib_val)
                                    load_libs.append(lib_val)
                                break

    # Fallback: if loadLibrary symbol is in DEX string pool and bytecode scan found none,
    # check for explicit lib*.so strings in DEX string pool.
    if has_load_lib_str and not load_libs:
        for s in sorted(dex_strings):
            if re.match(r"^(?:lib)?[A-Za-z0-9_.-]+\.so$", s) and s not in seen_libs:
                seen_libs.add(s)
                load_libs.append(s)

    return all_methods, native_methods, load_libs, dex_strings


def _extract_js_references(text: str) -> _JsExtraction:
    """Extract WASM loads, export calls, native addon requires, and JS imports from JS text."""
    info = _JsExtraction()
    info.has_wasm_api = bool(_WASM_API_HINT_RE.search(text))

    seen_wasm: set[str] = set()
    for m in _WASM_FILE_REF_RE.finditer(text):
        ref = m.group(1).split("?", 1)[0]
        if ref not in seen_wasm:
            seen_wasm.add(ref)
            info.wasm_refs.append(ref)

    seen_exports: set[str] = set()

    def _add_export_ref(sym: str) -> None:
        s = sym.strip()
        if not s or s in _IGNORED_JS_EXPORT_PROPS or s in seen_exports:
            return
        seen_exports.add(s)
        info.wasm_export_refs.append(s)

    for m in _EXPORTS_DOT_RE.finditer(text):
        _add_export_ref(m.group(1))
    for m in _EXPORTS_BRACKET_RE.finditer(text):
        _add_export_ref(m.group(1))
    for m in _EXPORTS_DESTRUCTURE_RE.finditer(text):
        body = m.group(1)
        for item in body.split(","):
            part = item.strip()
            if not part:
                continue
            # `decrypt: dec` or `decrypt = fallback` -> original export name is on the left
            orig = re.split(r"[:=]", part, maxsplit=1)[0].strip()
            if re.match(r"^[A-Za-z_$][\w$]*$", orig):
                _add_export_ref(orig)

    seen_native: set[str] = set()
    seen_js: set[str] = set()

    for m in _REQUIRE_OR_IMPORT_RE.finditer(text):
        target = m.group(1).strip()
        if not target:
            continue
        low = target.lower()
        if low.endswith(".wasm"):
            if target not in seen_wasm:
                seen_wasm.add(target)
                info.wasm_refs.append(target)
        elif _is_native_lib_filename(target):
            if target not in seen_native:
                seen_native.add(target)
                info.native_lib_refs.append(target)
        elif (Path(low).suffix in _JS_EXTENSIONS or target.startswith(("./", "../"))) and target not in seen_js:
            seen_js.add(target)
            info.js_refs.append(target)

    for m in _DLOPEN_JS_RE.finditer(text):
        args_str = m.group(1)
        for qm in _QUOTED_STR_RE.finditer(args_str):
            candidate = qm.group(1).strip()
            if _is_native_lib_filename(candidate) and candidate not in seen_native:
                seen_native.add(candidate)
                info.native_lib_refs.append(candidate)

    # Track general method/property calls like `addon.verify_token(` for native .node symbol linking
    for cm in re.finditer(r"\b[A-Za-z_$][\w$]*\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", text):
        sym = cm.group(1)
        if sym not in _IGNORED_JS_EXPORT_PROPS:
            info.called_symbols.add(sym)

    return info


def _merge_js_extraction(dst: _JsExtraction, src: _JsExtraction) -> None:
    dst.has_wasm_api = dst.has_wasm_api or src.has_wasm_api
    for item in src.wasm_refs:
        if item not in dst.wasm_refs:
            dst.wasm_refs.append(item)
    for item in src.wasm_export_refs:
        if item not in dst.wasm_export_refs:
            dst.wasm_export_refs.append(item)
    for item in src.native_lib_refs:
        if item not in dst.native_lib_refs:
            dst.native_lib_refs.append(item)
    for item in src.js_refs:
        if item not in dst.js_refs:
            dst.js_refs.append(item)
    dst.called_symbols.update(src.called_symbols)


def _parse_wasm_exports_from_bytes(raw_bytes: bytes) -> dict[str, _WasmExportInfo]:
    """Parse exported WASM functions via `rikune.static.wasm_disasm._parse_wasm_module`."""
    try:
        mod = _parse_wasm_module(raw_bytes)
    except (ValueError, struct.error):
        return {}

    exports: dict[str, _WasmExportInfo] = {}
    for exp_name, func_idx in mod.func_exports.items():
        def_idx = func_idx - mod.imported_func_count
        code_offset = (
            mod.code_bodies[def_idx].code_offset
            if 0 <= def_idx < len(mod.code_bodies)
            else 0
        )
        sig = ""
        try:
            ft = mod.get_func_type(func_idx)
            sig = f"({', '.join(ft.params)}) -> ({', '.join(ft.results)})"
        except ValueError:
            sig = ""
        exports[exp_name] = _WasmExportInfo(
            name=exp_name,
            func_idx=func_idx,
            code_offset=code_offset,
            signature=sig,
        )
    return exports


def _analyze_asar_sample(sample: _AnalyzedSample) -> None:
    """Inspect Electron ASAR entries (JS scripts & embedded WASM modules) reusing app_bundle."""
    path = sample.path
    if not path.is_file():
        return
    try:
        file_size = path.stat().st_size
        with path.open("rb") as fh:
            head = fh.read(16)
            if len(head) < 16:
                return
            p0, header_size, _, _ = struct.unpack_from("<IIII", head, 0)
            if p0 != 4 or header_size < 12 or header_size > _MAX_ASAR_HEADER_BYTES:
                return
            header_buf = head + fh.read(max(0, 8 + header_size - 16))
            parsed = _parse_asar_header(header_buf, file_size=file_size)
            if parsed is None:
                return
            payload_base, manifest = parsed
            entries: list[BundleEntryInfo] = []
            _flatten_asar_tree(manifest["files"], "", payload_base, entries)

            js_read_count = 0
            for entry in entries:
                sample.asar_entries.append(entry.name)
                if entry.extra.get("unpacked") or entry.size <= 0:
                    continue
                abs_off = payload_base + entry.offset
                if abs_off + entry.size > file_size:
                    continue

                ext = Path(entry.name.lower()).suffix
                if ext in _JS_EXTENSIONS:
                    sample.asar_embedded_js.add(entry.name)
                    if js_read_count < _MAX_ASAR_JS_ENTRIES and entry.size <= _MAX_JS_BYTES:
                        fh.seek(abs_off)
                        raw = fh.read(entry.size)
                        js_text = raw.decode("utf-8", errors="replace")
                        _merge_js_extraction(sample.js_info, _extract_js_references(js_text))
                        js_read_count += 1
                elif ext == ".wasm" and entry.size <= _MAX_READ_BYTES:
                    fh.seek(abs_off)
                    raw = fh.read(entry.size)
                    wasm_exps = _parse_wasm_exports_from_bytes(raw)
                    if wasm_exps:
                        sample.asar_embedded_wasm[entry.name] = wasm_exps
    except OSError:
        return


def _analyze_single_sample(
    sample_id: str,
    path: Path,
    metadata: BinaryMetadata | None,
) -> _AnalyzedSample:
    p = Path(path)
    filename = p.name
    suffix = p.suffix.lower()
    head = _safe_read_head(p, 32)

    # 1. Classify component role
    role = "other"
    meta = metadata

    if head.startswith(_DEX_MAGIC) or suffix == ".dex":
        role = "dex"
    elif suffix == ".apk" or (head.startswith(_ZIP_MAGIC) and _is_apk_zip(p)):
        role = "apk"
    elif (
        (meta is not None and meta.file_format == "wasm")
        or head.startswith(_WASM_MAGIC)
        or suffix == ".wasm"
    ):
        role = "wasm_module"
    elif suffix == ".asar" or (p.is_file() and detect_app_bundle(p) == "electron_asar"):
        role = "asar_bundle"
    elif suffix in _JS_EXTENSIONS and not (
        head.startswith(_ELF_MAGIC)
        or head.startswith(_PE_MAGIC)
        or head[:4] in _MACHO_MAGICS
        or head.startswith(_WASM_MAGIC)
        or head.startswith(_DEX_MAGIC)
    ):
        role = "js_script"
    else:
        is_native_magic = (
            head.startswith(_ELF_MAGIC)
            or head.startswith(_PE_MAGIC)
            or head[:4] in _MACHO_MAGICS
        )
        if meta is None and is_native_magic and p.is_file():
            try:
                meta = parse_binary_metadata(p)
            except Exception:
                meta = None
        if (meta is not None and meta.file_format in {"elf", "pe", "macho"}) or is_native_magic:
            role = "native_lib" if _is_native_lib_filename(filename) else "executable"
        elif _is_native_lib_filename(filename):
            role = "native_lib"

    analyzed = _AnalyzedSample(
        sample_id=sample_id,
        path=p,
        filename=filename,
        role=role,
        metadata=meta,
    )

    # 2. Extract role-specific metadata & symbols
    if role == "dex":
        analyzed.arch = "dalvik"
        raw = _safe_read_bounded(p)
        if raw.startswith(_DEX_MAGIC):
            methods, natives, load_libs, dex_strs = _extract_dex_details(raw)
            analyzed.dex_methods = methods
            analyzed.dex_native_methods = natives
            analyzed.dex_load_libraries = load_libs
            analyzed.dex_strings = dex_strs

    elif role == "apk":
        analyzed.arch = "dalvik"
        if p.is_file():
            try:
                with zipfile.ZipFile(p, "r") as zf:
                    dex_names = sorted(
                        n for n in zf.namelist() if n.endswith(".dex") and "/" not in n
                    )
                    for dex_name in dex_names:
                        info = zf.getinfo(dex_name)
                        if info.file_size > _MAX_READ_BYTES:
                            continue
                        dex_bytes = zf.read(info)
                        methods, natives, load_libs, dex_strs = _extract_dex_details(dex_bytes)
                        analyzed.dex_methods.extend(methods)
                        analyzed.dex_native_methods.extend(natives)
                        for lib in load_libs:
                            if lib not in analyzed.dex_load_libraries:
                                analyzed.dex_load_libraries.append(lib)
                        analyzed.dex_strings.update(dex_strs)
            except (zipfile.BadZipFile, OSError):
                pass

    elif role == "wasm_module":
        analyzed.arch = meta.arch if (meta and meta.arch != "unknown") else "wasm32"
        raw = _safe_read_bounded(p)
        if raw.startswith(_WASM_MAGIC):
            analyzed.wasm_exports = _parse_wasm_exports_from_bytes(raw)
        if not analyzed.wasm_exports and meta is not None:
            for idx, exp in enumerate(meta.exports):
                analyzed.wasm_exports[exp.name] = _WasmExportInfo(
                    name=exp.name,
                    func_idx=exp.ordinal if exp.ordinal is not None else idx,
                    code_offset=exp.address,
                )

    elif role == "js_script":
        analyzed.arch = "js"
        raw = _safe_read_bounded(p, _MAX_JS_BYTES)
        if raw:
            analyzed.js_info = _extract_js_references(raw.decode("utf-8", errors="replace"))

    elif role == "asar_bundle":
        analyzed.arch = "js"
        _analyze_asar_sample(analyzed)

    elif role in {"native_lib", "executable"}:
        if meta is not None and meta.arch != "unknown":
            analyzed.arch = meta.arch
        # Scan JNI exports for shared libraries (reusing verify/jni.py)
        if role == "native_lib":
            try:
                jni_scan = scan_jni_exports(p, metadata=meta)
            except Exception:
                jni_scan = {}
            if jni_scan.get("arch") and jni_scan["arch"] != "unknown" and analyzed.arch == "unknown":
                analyzed.arch = str(jni_scan["arch"])
            onload_val = jni_scan.get("jni_onload")
            analyzed.jni_onload = int(onload_val) if isinstance(onload_val, int) else None
            for exp_dict in jni_scan.get("exports", []):
                analyzed.jni_exports.append(
                    _JniExportInfo(
                        symbol=str(exp_dict["symbol"]),
                        address=int(exp_dict["address"]),
                        java_class=exp_dict.get("java_class"),
                        method_name=exp_dict.get("method_name"),
                    )
                )
            if meta is not None:
                reg_list = meta.extra.get("jni_registered_natives")
                if isinstance(reg_list, list):
                    analyzed.jni_registered = [r for r in reg_list if isinstance(r, dict)]
        # Keep bounded raw bytes for static RegisterNatives / dlopen string checks
        if p.is_file():
            analyzed.raw_ascii_blob = _safe_read_bounded(p, 4 * 1024 * 1024)

    return analyzed


def _component_symbol_count(s: _AnalyzedSample) -> int:
    if s.role in {"dex", "apk"}:
        return len(s.dex_methods)
    if s.role == "wasm_module":
        meta_imp = len(s.metadata.imports) if s.metadata else 0
        return len(s.wasm_exports) + meta_imp
    if s.role == "js_script":
        return (
            len(s.js_info.wasm_refs)
            + len(s.js_info.wasm_export_refs)
            + len(s.js_info.native_lib_refs)
            + len(s.js_info.js_refs)
        )
    if s.role == "asar_bundle":
        embedded_wasm_syms = sum(len(exps) for exps in s.asar_embedded_wasm.values())
        return len(s.asar_entries) + embedded_wasm_syms
    if s.metadata is not None:
        return len(s.metadata.exports) + len(s.metadata.imports)
    return len(s.jni_exports)


# ---------------------------------------------------------------------------
# Cross-Component Linkers
# ---------------------------------------------------------------------------


def _link_dex_to_jni(
    dex_samples: list[_AnalyzedSample],
    native_libs: list[_AnalyzedSample],
    add_link: Any,
    unresolved: list[dict[str, str]],
) -> None:
    if not dex_samples:
        return

    # Index native libraries by normalized stem (`libcrypto.so` -> `crypto`)
    libs_by_stem: dict[str, list[_AnalyzedSample]] = {}
    for lib in native_libs:
        stem = _normalize_lib_stem(lib.filename)
        libs_by_stem.setdefault(stem, []).append(lib)

    for dex_s in dex_samples:
        # 1. Link System.loadLibrary("foo") -> libfoo.so
        loaded_targets: list[_AnalyzedSample] = []
        for lib_ref in dex_s.dex_load_libraries:
            stem = _normalize_lib_stem(lib_ref)
            matches = libs_by_stem.get(stem, [])
            if matches:
                for target in matches:
                    loaded_targets.append(target)
                    add_link(
                        CrossBinaryLink(
                            kind="dex_to_jni",
                            source_sample=dex_s.sample_id,
                            source_symbol=f'System.loadLibrary("{lib_ref}")',
                            target_sample=target.sample_id,
                            target_symbol=target.filename,
                            target_address=target.jni_onload,
                            target_address_hex=_fmt_hex(target.jni_onload),
                            confidence="high",
                            detail=(
                                f"DEX loads native library '{lib_ref}' matching {target.filename}"
                                + (
                                    f" (JNI_OnLoad @ 0x{target.jni_onload:x})"
                                    if target.jni_onload is not None
                                    else ""
                                )
                            ),
                        )
                    )
            else:
                unresolved.append(
                    {
                        "source_sample": dex_s.sample_id,
                        "kind": "dex_to_jni",
                        "reference": f'System.loadLibrary("{lib_ref}")',
                        "reason": f"No matching native library component for '{lib_ref}'",
                    }
                )

        # Also check DEX string pool for direct matches to project native lib stems when
        # `loadLibrary` was present but argument wasn't recovered via linear const-string tracking.
        if not dex_s.dex_load_libraries and "loadLibrary" in dex_s.dex_strings:
            for lib in native_libs:
                stem = _normalize_lib_stem(lib.filename)
                if stem and stem in dex_s.dex_strings:
                    loaded_targets.append(lib)
                    add_link(
                        CrossBinaryLink(
                            kind="dex_to_jni",
                            source_sample=dex_s.sample_id,
                            source_symbol=f'System.loadLibrary("{stem}")',
                            target_sample=lib.sample_id,
                            target_symbol=lib.filename,
                            target_address=lib.jni_onload,
                            target_address_hex=_fmt_hex(lib.jni_onload),
                            confidence="medium",
                            detail=f"DEX references loadLibrary and string '{stem}' matching {lib.filename}",
                        )
                    )

        # 2. Link DEX native methods -> Java_* exports & JNI_OnLoad RegisterNatives
        for m in dex_s.dex_native_methods:
            src_sym = f"{m.class_name}->{m.method_name}{m.descriptor}"
            expected_short = mangle_jni_name(m.class_name, m.method_name)
            expected_overloaded = mangle_jni_name(m.class_name, m.method_name, m.descriptor)
            norm_class = m.class_name.replace("/", ".")
            slash_class = norm_class.replace(".", "/")
            matched_any = False

            for lib in native_libs:
                # 2a. Static Java_* exports (exact mangled or decoded match)
                for jexp in lib.jni_exports:
                    is_exact = (
                        jexp.symbol == expected_short
                        or jexp.symbol == expected_overloaded
                        or jexp.symbol.startswith(expected_short + "__")
                    )
                    dec_cls, dec_meth = (jexp.java_class, jexp.method_name)
                    if dec_cls is None and dec_meth is None:
                        dec_cls, dec_meth = decode_jni_symbol(jexp.symbol)
                    is_decoded_match = (
                        dec_cls is not None
                        and dec_meth is not None
                        and dec_cls == norm_class
                        and dec_meth == m.method_name
                    )
                    if is_exact or is_decoded_match:
                        matched_any = True
                        add_link(
                            CrossBinaryLink(
                                kind="dex_to_jni",
                                source_sample=dex_s.sample_id,
                                source_symbol=src_sym,
                                target_sample=lib.sample_id,
                                target_symbol=jexp.symbol,
                                target_address=jexp.address,
                                target_address_hex=_fmt_hex(jexp.address),
                                confidence="high",
                                detail=f"JNI export match ({expected_short}) in {lib.filename}",
                            )
                        )

                # 2b. Explicit JNI RegisterNatives entries (e.g. attached in metadata.extra)
                for reg in lib.jni_registered:
                    reg_cls = str(reg.get("java_class", "")).replace("/", ".")
                    reg_meth = str(reg.get("method_name", ""))
                    reg_sig = str(reg.get("signature", ""))
                    reg_addr = reg.get("native_address")
                    if (
                        reg_cls == norm_class
                        and reg_meth == m.method_name
                        and (not reg_sig or reg_sig == m.descriptor)
                    ):
                        matched_any = True
                        addr_int = int(reg_addr) if isinstance(reg_addr, int) else lib.jni_onload
                        add_link(
                            CrossBinaryLink(
                                kind="dex_to_jni",
                                source_sample=dex_s.sample_id,
                                source_symbol=src_sym,
                                target_sample=lib.sample_id,
                                target_symbol=f"RegisterNatives:{reg_meth}",
                                target_address=addr_int,
                                target_address_hex=_fmt_hex(addr_int),
                                confidence="high",
                                detail=f"JNI_OnLoad RegisterNatives entry for {norm_class}.{reg_meth}",
                            )
                        )

                # 2c. Static JNI_OnLoad RegisterNatives heuristic (binary contains class + method/sig strings)
                if (
                    not matched_any
                    and lib.jni_onload is not None
                    and lib.raw_ascii_blob
                ):
                    cls_bytes = slash_class.encode("utf-8")
                    meth_bytes = m.method_name.encode("utf-8")
                    sig_bytes = m.descriptor.encode("utf-8")
                    if cls_bytes in lib.raw_ascii_blob and (
                        meth_bytes in lib.raw_ascii_blob and sig_bytes in lib.raw_ascii_blob
                    ):
                        matched_any = True
                        add_link(
                            CrossBinaryLink(
                                kind="dex_to_jni",
                                source_sample=dex_s.sample_id,
                                source_symbol=src_sym,
                                target_sample=lib.sample_id,
                                target_symbol=f"JNI_OnLoad:RegisterNatives({m.method_name})",
                                target_address=lib.jni_onload,
                                target_address_hex=_fmt_hex(lib.jni_onload),
                                confidence="medium",
                                detail=(
                                    f"JNI_OnLoad present with class '{slash_class}', method "
                                    f"'{m.method_name}', and descriptor '{m.descriptor}' strings"
                                ),
                            )
                        )

            if not matched_any:
                unresolved.append(
                    {
                        "source_sample": dex_s.sample_id,
                        "kind": "dex_to_jni",
                        "reference": src_sym,
                        "reason": f"No JNI export '{expected_short}' or RegisterNatives match found",
                    }
                )


def _link_js_and_asar(
    js_like_samples: list[_AnalyzedSample],
    wasm_samples: list[_AnalyzedSample],
    js_samples: list[_AnalyzedSample],
    native_libs: list[_AnalyzedSample],
    add_link: Any,
    unresolved: list[dict[str, str]],
) -> None:
    if not js_like_samples:
        return

    wasm_by_name: dict[str, list[_AnalyzedSample]] = {}
    for ws in wasm_samples:
        wasm_by_name.setdefault(ws.filename.lower(), []).append(ws)

    js_by_name: dict[str, list[_AnalyzedSample]] = {}
    for js in js_samples:
        js_by_name.setdefault(js.filename.lower(), []).append(js)
        stem = Path(js.filename.lower()).stem
        js_by_name.setdefault(stem, []).append(js)

    libs_by_filename: dict[str, list[_AnalyzedSample]] = {}
    libs_by_stem: dict[str, list[_AnalyzedSample]] = {}
    for lib in native_libs:
        libs_by_filename.setdefault(lib.filename.lower(), []).append(lib)
        libs_by_stem.setdefault(_normalize_lib_stem(lib.filename), []).append(lib)

    for src in js_like_samples:
        is_asar = src.role == "asar_bundle"
        wasm_link_kind = "asar_to_js_or_wasm" if is_asar else "js_to_wasm"
        js_info = src.js_info

        # 1. Link explicit .wasm file references (fetch('foo.wasm'), instantiateStreaming, etc.)
        matched_wasm_targets: list[_AnalyzedSample] = []
        matched_embedded_wasm_entries: list[str] = []

        for ref in js_info.wasm_refs:
            ref_base = Path(ref.replace("\\", "/")).name.lower()
            ext_matches = wasm_by_name.get(ref_base, [])
            emb_matches = [
                entry_name
                for entry_name in src.asar_embedded_wasm
                if Path(entry_name.replace("\\", "/")).name.lower() == ref_base
            ]
            if ext_matches:
                for ws in ext_matches:
                    if ws not in matched_wasm_targets:
                        matched_wasm_targets.append(ws)
                    add_link(
                        CrossBinaryLink(
                            kind=wasm_link_kind,
                            source_sample=src.sample_id,
                            source_symbol=f"load({ref})",
                            target_sample=ws.sample_id,
                            target_symbol=ws.filename,
                            confidence="high",
                            detail=f"JS/ASAR loads WebAssembly module '{ref}' -> {ws.filename}",
                        )
                    )
            elif emb_matches:
                for emb_name in emb_matches:
                    matched_embedded_wasm_entries.append(emb_name)
                    add_link(
                        CrossBinaryLink(
                            kind="asar_to_js_or_wasm",
                            source_sample=src.sample_id,
                            source_symbol=f"load({ref})",
                            target_sample=src.sample_id,
                            target_symbol=emb_name,
                            confidence="high",
                            detail=f"ASAR JS loads bundled WebAssembly entry '{emb_name}'",
                        )
                    )
            else:
                unresolved.append(
                    {
                        "source_sample": src.sample_id,
                        "kind": wasm_link_kind,
                        "reference": ref,
                        "reason": f"Referenced WebAssembly module '{ref}' not found in project",
                    }
                )

        # 2. Link exports.<fn> / instance.exports.<fn> against WASM function exports
        candidate_wasms = matched_wasm_targets if matched_wasm_targets else wasm_samples
        for exp_ref in js_info.wasm_export_refs:
            matched_exp = False
            for ws in candidate_wasms:
                wexp = ws.wasm_exports.get(exp_ref)
                if wexp is not None:
                    matched_exp = True
                    conf: Literal["high", "medium", "low"] = (
                        "high" if (ws in matched_wasm_targets or js_info.has_wasm_api) else "medium"
                    )
                    sig_part = f" {wexp.signature}" if wexp.signature else ""
                    add_link(
                        CrossBinaryLink(
                            kind=wasm_link_kind,
                            source_sample=src.sample_id,
                            source_symbol=f"exports.{exp_ref}",
                            target_sample=ws.sample_id,
                            target_symbol=wexp.name,
                            target_address=wexp.code_offset,
                            target_address_hex=_fmt_hex(wexp.code_offset),
                            confidence=conf,
                            detail=f"WASM exported function '{wexp.name}' (func[{wexp.func_idx}]{sig_part})",
                        )
                    )
            # Also check WASM modules embedded inside this ASAR
            for emb_name, emb_exps in src.asar_embedded_wasm.items():
                wexp = emb_exps.get(exp_ref)
                if wexp is not None:
                    matched_exp = True
                    sig_part = f" {wexp.signature}" if wexp.signature else ""
                    add_link(
                        CrossBinaryLink(
                            kind="asar_to_js_or_wasm",
                            source_sample=src.sample_id,
                            source_symbol=f"exports.{exp_ref}",
                            target_sample=src.sample_id,
                            target_symbol=f"{emb_name}:{wexp.name}",
                            target_address=wexp.code_offset,
                            target_address_hex=_fmt_hex(wexp.code_offset),
                            confidence="high",
                            detail=f"ASAR bundled WASM export '{wexp.name}' in {emb_name}{sig_part}",
                        )
                    )
            if not matched_exp and (js_info.has_wasm_api or js_info.wasm_refs):
                unresolved.append(
                    {
                        "source_sample": src.sample_id,
                        "kind": wasm_link_kind,
                        "reference": f"exports.{exp_ref}",
                        "reason": f"No WASM module exports function '{exp_ref}'",
                    }
                )

        # 3. Link ASAR -> standalone JS samples (if referenced)
        if is_asar:
            for js_ref in js_info.js_refs:
                ref_base = Path(js_ref.replace("\\", "/")).name.lower()
                # Skip internal ASAR scripts
                if any(
                    Path(e.replace("\\", "/")).name.lower() == ref_base
                    or Path(e.replace("\\", "/")).stem.lower() == ref_base
                    for e in src.asar_embedded_js
                ):
                    continue
                for target_js in js_by_name.get(ref_base, []):
                    if target_js.sample_id == src.sample_id:
                        continue
                    add_link(
                        CrossBinaryLink(
                            kind="asar_to_js_or_wasm",
                            source_sample=src.sample_id,
                            source_symbol=f"require({js_ref})",
                            target_sample=target_js.sample_id,
                            target_symbol=target_js.filename,
                            confidence="high",
                            detail=f"ASAR script references external JS module '{target_js.filename}'",
                        )
                    )

        # 4. Link JS/ASAR require('./*.node') / dlopen() / LoadLibrary() -> native_lib exports
        for nref in js_info.native_lib_refs:
            ref_base = Path(nref.replace("\\", "/")).name.lower()
            ref_stem = _normalize_lib_stem(nref)
            matches = libs_by_filename.get(ref_base) or libs_by_stem.get(ref_stem) or []
            if matches:
                for lib in matches:
                    add_link(
                        CrossBinaryLink(
                            kind="import_to_export",
                            source_sample=src.sample_id,
                            source_symbol=f"load({nref})",
                            target_sample=lib.sample_id,
                            target_symbol=lib.filename,
                            confidence="high",
                            detail=f"JS/ASAR loads native module '{nref}' -> {lib.filename}",
                        )
                    )
                    # Also match any called JS symbols against the native library's exports
                    if lib.metadata is not None:
                        for exp in lib.metadata.exports:
                            exp_clean = _strip_symbol_version(exp.name)
                            if exp_clean in js_info.called_symbols or exp_clean.lstrip("_") in js_info.called_symbols:
                                add_link(
                                    CrossBinaryLink(
                                        kind="import_to_export",
                                        source_sample=src.sample_id,
                                        source_symbol=exp_clean,
                                        target_sample=lib.sample_id,
                                        target_symbol=exp.name,
                                        target_address=exp.address,
                                        target_address_hex=_fmt_hex(exp.address),
                                        confidence="high",
                                        detail=f"JS invokes native export '{exp.name}' from {lib.filename}",
                                    )
                                )
            else:
                unresolved.append(
                    {
                        "source_sample": src.sample_id,
                        "kind": "import_to_export",
                        "reference": nref,
                        "reason": f"Native module '{nref}' referenced from JS not found in project",
                    }
                )


def _link_native_imports_to_exports(
    native_samples: list[_AnalyzedSample],
    add_link: Any,
    unresolved: list[dict[str, str]],
) -> None:
    if len(native_samples) < 2:
        return

    # Index all exports across native samples (keyed by clean symbol & underscore-stripped symbol)
    exports_exact: dict[str, list[tuple[_AnalyzedSample, ExportEntry]]] = {}
    exports_norm: dict[str, list[tuple[_AnalyzedSample, ExportEntry]]] = {}
    samples_by_lib_name: dict[str, list[_AnalyzedSample]] = {}
    samples_by_lib_stem: dict[str, list[_AnalyzedSample]] = {}

    for s in native_samples:
        samples_by_lib_name.setdefault(s.filename.lower(), []).append(s)
        samples_by_lib_stem.setdefault(_normalize_lib_stem(s.filename), []).append(s)
        if s.metadata is None:
            continue
        for exp in s.metadata.exports:
            clean = _strip_symbol_version(exp.name)
            if not clean:
                continue
            exports_exact.setdefault(clean, []).append((s, exp))
            stripped = clean.lstrip("_")
            if stripped:
                exports_norm.setdefault(stripped, []).append((s, exp))

    for src in native_samples:
        if src.metadata is None:
            continue

        needed_libs_lower = {Path(lib.replace("\\", "/")).name.lower() for lib in src.metadata.libraries}
        needed_stems = {_normalize_lib_stem(lib) for lib in src.metadata.libraries}
        has_dynamic_loader = False

        for imp in src.metadata.imports:
            clean_imp = _strip_symbol_version(imp.name)
            if not clean_imp:
                continue
            if clean_imp.lstrip("_").lower() in {"dlopen", "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw"}:
                has_dynamic_loader = True

            imp_lib_base = Path(imp.library.replace("\\", "/")).name.lower() if imp.library else ""
            imp_lib_stem = _normalize_lib_stem(imp.library) if imp.library else ""

            candidates = exports_exact.get(clean_imp, [])
            is_norm_fallback = False
            if not candidates:
                stripped = clean_imp.lstrip("_")
                candidates = exports_norm.get(stripped, [])
                is_norm_fallback = bool(candidates)

            matched_any = False
            for target, exp in candidates:
                if target.sample_id == src.sample_id:
                    continue
                target_base = target.filename.lower()
                target_stem = _normalize_lib_stem(target.filename)

                lib_explicitly_matches = bool(
                    imp_lib_base
                    and (imp_lib_base == target_base or (imp_lib_stem and imp_lib_stem == target_stem))
                )
                lib_in_needed = (
                    target_base in needed_libs_lower
                    or (target_stem and target_stem in needed_stems)
                )

                # If import specifies a different non-empty library that does NOT match target, skip
                if imp_lib_base and not lib_explicitly_matches and imp_lib_base not in {"dynamic", "unknown"}:
                    continue

                matched_any = True
                if (lib_explicitly_matches or lib_in_needed) and not is_norm_fallback:
                    conf: Literal["high", "medium", "low"] = "high"
                elif lib_explicitly_matches or lib_in_needed:
                    conf = "medium"
                else:
                    conf = "medium" if not is_norm_fallback else "low"

                add_link(
                    CrossBinaryLink(
                        kind="import_to_export",
                        source_sample=src.sample_id,
                        source_symbol=imp.name,
                        target_sample=target.sample_id,
                        target_symbol=exp.name,
                        target_address=exp.address,
                        target_address_hex=_fmt_hex(exp.address),
                        confidence=conf,
                        detail=(
                            f"Imported symbol '{imp.name}'"
                            + (f" (from {imp.library})" if imp.library else "")
                            + f" resolved to export '{exp.name}' in {target.filename}"
                        ),
                    )
                )

            # Record unresolved reference only for project-relevant non-system libraries
            if not matched_any and imp.library and not _is_system_library(imp.library):
                imp_lib_present = (
                    imp_lib_base in samples_by_lib_name
                    or (imp_lib_stem and imp_lib_stem in samples_by_lib_stem)
                )
                reason = (
                    f"Library '{imp.library}' is in project but does not export '{imp.name}'"
                    if imp_lib_present
                    else f"Non-system library '{imp.library}' exporting '{imp.name}' not in project"
                )
                unresolved.append(
                    {
                        "source_sample": src.sample_id,
                        "kind": "import_to_export",
                        "reference": f"{imp.library}!{imp.name}",
                        "reason": reason,
                    }
                )

        # Dynamic dlopen / LoadLibrary string-based linking across native binaries
        if has_dynamic_loader and src.raw_ascii_blob:
            blob_text = src.raw_ascii_blob.decode("latin-1", errors="ignore")
            for m in _NATIVE_LIB_NAME_RE.finditer(blob_text):
                ref_lib = m.group(1)
                ref_base = Path(ref_lib.replace("\\", "/")).name.lower()
                ref_stem = _normalize_lib_stem(ref_lib)
                targets = samples_by_lib_name.get(ref_base) or samples_by_lib_stem.get(ref_stem) or []
                for target in targets:
                    if target.sample_id == src.sample_id:
                        continue
                    add_link(
                        CrossBinaryLink(
                            kind="import_to_export",
                            source_sample=src.sample_id,
                            source_symbol=f'dlopen("{ref_lib}")',
                            target_sample=target.sample_id,
                            target_symbol=target.filename,
                            confidence="medium",
                            detail=f"Binary imports dynamic loader and references '{ref_lib}' -> {target.filename}",
                        )
                    )


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------


def link_project_samples(
    samples: list[tuple[str, Path, BinaryMetadata | None]],
) -> ProjectLinkReport:
    """Classify project samples and build cross-binary links across APK/DEX, JNI, JS/ASAR, WASM, and native binaries."""
    analyzed = [
        _analyze_single_sample(sample_id, Path(path), metadata)
        for sample_id, path, metadata in samples
    ]

    components = [
        ProjectComponent(
            sample_id=s.sample_id,
            filename=s.filename,
            role=s.role,
            arch=s.arch,
            symbol_count=_component_symbol_count(s),
        )
        for s in analyzed
    ]

    links: list[CrossBinaryLink] = []
    seen_link_keys: set[tuple[str, str, str, str, str]] = set()
    unresolved: list[dict[str, str]] = []

    def _add_link(link: CrossBinaryLink) -> None:
        key = (
            link.kind,
            link.source_sample,
            link.source_symbol,
            link.target_sample,
            link.target_symbol,
        )
        if key not in seen_link_keys:
            seen_link_keys.add(key)
            links.append(link)

    dex_samples = [s for s in analyzed if s.role in {"dex", "apk"}]
    native_libs = [s for s in analyzed if s.role == "native_lib"]
    native_all = [s for s in analyzed if s.role in {"native_lib", "executable"}]
    wasm_samples = [s for s in analyzed if s.role == "wasm_module"]
    js_samples = [s for s in analyzed if s.role == "js_script"]
    js_like_samples = [s for s in analyzed if s.role in {"js_script", "asar_bundle"}]

    # 1. DEX/APK <-> JNI .so
    _link_dex_to_jni(dex_samples, native_libs, _add_link, unresolved)

    # 2. JS / Electron ASAR <-> WASM & native modules
    _link_js_and_asar(
        js_like_samples,
        wasm_samples,
        js_samples,
        native_libs,
        _add_link,
        unresolved,
    )

    # 3. Native executable/library imports <-> shared library exports
    _link_native_imports_to_exports(native_all, _add_link, unresolved)

    # Deduplicate unresolved references preserving order
    dedup_unresolved: list[dict[str, str]] = []
    seen_unres: set[tuple[str, str, str]] = set()
    for item in unresolved:
        ukey = (item.get("source_sample", ""), item.get("kind", ""), item.get("reference", ""))
        if ukey not in seen_unres:
            seen_unres.add(ukey)
            dedup_unresolved.append(item)

    # Build concise summary
    role_counts: dict[str, int] = {}
    for c in components:
        role_counts[c.role] = role_counts.get(c.role, 0) + 1
    kind_counts: dict[str, int] = {}
    for lk in links:
        kind_counts[lk.kind] = kind_counts.get(lk.kind, 0) + 1

    role_desc = ", ".join(f"{cnt} {r}" for r, cnt in sorted(role_counts.items())) or "none"
    summary: list[str] = [
        f"Indexed {len(components)} project component(s): {role_desc}.",
        f"Resolved {len(links)} cross-binary link(s) across {len(kind_counts)} edge kind(s).",
    ]
    for kind, cnt in sorted(kind_counts.items()):
        summary.append(f"  - {kind}: {cnt} link(s)")
    if dedup_unresolved:
        summary.append(f"Unresolved cross-component reference(s): {len(dedup_unresolved)}.")

    return ProjectLinkReport(
        components=components,
        links=links,
        unresolved_references=dedup_unresolved,
        summary=summary,
    )
