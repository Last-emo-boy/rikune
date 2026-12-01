"""Go .gopclntab recovery and pure-Python Rust/Itanium C++ symbol demangling."""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from rikune.core.models import BinaryMetadata, FunctionInfo

# Go pclntab magic numbers (uint32)
_MAGIC_GO12 = 0xFFFFFFFB
_MAGIC_GO116 = 0xFFFFFFFA
_MAGIC_GO118 = 0xFFFFFFF0
_MAGIC_GO120 = 0xFFFFFFF1
_VALID_PCLNTAB_MAGICS = (_MAGIC_GO12, _MAGIC_GO116, _MAGIC_GO118, _MAGIC_GO120)

_PCLNTAB_MAGIC_PATTERNS: tuple[bytes, ...] = (
    struct.pack("<I", _MAGIC_GO120),
    struct.pack("<I", _MAGIC_GO118),
    struct.pack("<I", _MAGIC_GO116),
    struct.pack("<I", _MAGIC_GO12),
    struct.pack(">I", _MAGIC_GO120),
    struct.pack(">I", _MAGIC_GO118),
    struct.pack(">I", _MAGIC_GO116),
    struct.pack(">I", _MAGIC_GO12),
)

_GO_VERSION_RE = re.compile(
    rb"(?<![A-Za-z0-9_])(go1\.\d+(?:\.\d+)?(?:(?:rc|beta)\d+)?)(?![A-Za-z0-9_])"
)
_GO_BUILDINFO_LINE_RE = re.compile(rb"(?:^|[\x00\r\n])(?:path|mod|dep)\t([A-Za-z0-9_./-]+)")
_RUST_LEGACY_HASH_RE = re.compile(r"^h[0-9a-f]{16}$")
_RUST_UNICODE_ESC_RE = re.compile(r"\$u([0-9a-fA-F]{2,6})\$")
_CPP_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LLVM_SUFFIX_RE = re.compile(r"\.llvm\.[0-9A-Fa-f]+$")

_RUST_ESCAPES: tuple[tuple[str, str], ...] = (
    ("$SP$", "@"),
    ("$BP$", "*"),
    ("$RF$", "&"),
    ("$LT$", "<"),
    ("$GT$", ">"),
    ("$LP$", "("),
    ("$RP$", ")"),
    ("$C$", ","),
)

_ITANIUM_STD_SUBS: dict[str, str] = {
    "St": "std",
    "Sa": "std::allocator",
    "Sb": "std::basic_string",
    "Ss": "std::string",
    "Si": "std::istream",
    "So": "std::ostream",
    "Sd": "std::iostream",
}

_BASE62_CHARS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


class RecoveredSymbol(BaseModel):
    address: int
    raw_name: str
    demangled_name: str
    language: Literal["go", "rust", "cpp"]
    source: str


class LanguageMetadata(BaseModel):
    language: Literal["go", "rust", "cpp", "unknown"]
    go_version: str | None = None
    packages: list[str] = Field(default_factory=list)
    recovered_symbols: list[RecoveredSymbol] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Rust (legacy + v0) & Itanium C++ pure-Python symbol demangling
# ---------------------------------------------------------------------------


def _strip_mangled_prefix(name: str) -> str:
    s = name
    for prefix in ("sym.imp.", "sym."):
        if s.startswith(prefix):
            s = s[len(prefix) :]
            break
    if s.startswith(("__Z", "__R")):
        s = s[1:]
    return s


def _unescape_rust_legacy(part: str) -> str:
    if part.startswith("_$"):
        part = part[1:]
    for token, repl in _RUST_ESCAPES:
        if token in part:
            part = part.replace(token, repl)
    if "$u" in part:
        part = _RUST_UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), part)
    return part.replace("..", "::")


def _parse_len_prefixed_parts(s: str, start: int) -> tuple[list[str], int] | None:
    parts: list[str] = []
    pos = start
    n = len(s)
    while pos < n and s[pos] != "E":
        if not s[pos].isdigit():
            return None
        num_start = pos
        while pos < n and s[pos].isdigit():
            pos += 1
        length = int(s[num_start:pos])
        if length <= 0 or pos + length > n:
            return None
        parts.append(s[pos : pos + length])
        pos += length
    if pos >= n or s[pos] != "E" or not parts:
        return None
    return parts, pos + 1


def _demangle_rust_legacy(s: str) -> str | None:
    cleaned = _LLVM_SUFFIX_RE.sub("", s)
    if not cleaned.startswith("_ZN"):
        return None
    parsed = _parse_len_prefixed_parts(cleaned, 3)
    if parsed is None:
        return None
    parts, end_pos = parsed
    if end_pos != len(cleaned):
        return None
    has_hash = bool(_RUST_LEGACY_HASH_RE.match(parts[-1]))
    has_rust_escape = any("$" in p or ".." in p for p in parts)
    if not (has_hash or has_rust_escape):
        return None
    if has_hash and len(parts) > 1:
        parts = parts[:-1]
    return "::".join(_unescape_rust_legacy(p) for p in parts)


def _parse_base62(s: str, pos: int) -> tuple[int, int] | None:
    if pos >= len(s):
        return None
    if s[pos] == "_":
        return 0, pos + 1
    val = 0
    start = pos
    while pos < len(s) and s[pos] != "_":
        idx = _BASE62_CHARS.find(s[pos])
        if idx < 0:
            return None
        val = val * 62 + idx
        pos += 1
    if pos >= len(s) or pos == start:
        return None
    return val + 1, pos + 1


def _skip_v0_disambiguator(s: str, pos: int) -> int:
    if pos < len(s) and s[pos] == "s":
        parsed = _parse_base62(s, pos + 1)
        if parsed is not None:
            return parsed[1]
    return pos


def _parse_v0_ident(s: str, pos: int) -> tuple[str, int] | None:
    pos = _skip_v0_disambiguator(s, pos)
    if pos < len(s) and s[pos] == "u":
        pos += 1
    num_start = pos
    while pos < len(s) and s[pos].isdigit():
        pos += 1
    if pos == num_start:
        return None
    length = int(s[num_start:pos])
    if pos < len(s) and s[pos] == "_":
        pos += 1
    if pos + length > len(s):
        return None
    return s[pos : pos + length], pos + length


def _parse_v0_path(s: str, pos: int, depth: int = 0) -> tuple[list[str], int] | None:
    if depth > 16 or pos >= len(s):
        return None
    tag = s[pos]
    pos += 1
    if tag == "C":
        ident = _parse_v0_ident(s, pos)
        if ident is None or not ident[0]:
            return None
        return [ident[0]], ident[1]
    if tag == "N":
        if pos >= len(s) or not s[pos].isalpha():
            return None
        ns = s[pos]
        parent = _parse_v0_path(s, pos + 1, depth + 1)
        if parent is None:
            return None
        parts, next_pos = parent
        ident = _parse_v0_ident(s, next_pos)
        if ident is None:
            return None
        seg, end_pos = ident
        if not seg:
            seg = "{closure}" if ns == "C" else ("{shim}" if ns == "S" else "")
        return ([*parts, seg] if seg else list(parts)), end_pos
    if tag == "I":
        inner = _parse_v0_path(s, pos, depth + 1)
        if inner is None:
            return None
        return inner[0], inner[1]
    if tag in ("M", "X"):
        pos = _skip_v0_disambiguator(s, pos)
        inner = _parse_v0_path(s, pos, depth + 1)
        if inner is None:
            return None
        return inner[0], inner[1]
    if tag == "B":
        ref = _parse_base62(s, pos)
        if ref is None:
            return None
        ref_off, after_pos = ref
        target = _parse_v0_path(s, 2 + ref_off, depth + 1)
        if target is None:
            return None
        return target[0], after_pos
    return None


def _demangle_rust_v0(s: str) -> str | None:
    cleaned = _LLVM_SUFFIX_RE.sub("", s)
    if not cleaned.startswith("_R") or len(cleaned) < 4:
        return None
    pos = 2
    while pos < len(cleaned) and cleaned[pos].isdigit():
        pos += 1
    parsed = _parse_v0_path(cleaned, pos)
    if parsed is None or not parsed[0]:
        return None
    return "::".join(parsed[0])


def _skip_itanium_template_args(s: str, pos: int) -> int | None:
    depth = 1
    n = len(s)
    while pos < n and depth > 0:
        ch = s[pos]
        if ch == "I":
            depth += 1
            pos += 1
        elif ch == "E":
            depth -= 1
            pos += 1
        elif ch.isdigit():
            num_start = pos
            while pos < n and s[pos].isdigit():
                pos += 1
            length = int(s[num_start:pos])
            if pos + length > n:
                return None
            pos += length
        else:
            pos += 1
    return pos if depth == 0 else None


def _demangle_itanium_cpp(s: str) -> str | None:
    if not s.startswith("_Z") or len(s) < 4:
        return None
    n = len(s)
    if s[2] == "N":
        pos = 3
        while pos < n and s[pos] in "rVKRO":
            pos += 1
        parts: list[str] = []
        subs: list[str] = []
        while pos < n and s[pos] != "E":
            ch = s[pos]
            if ch.isdigit():
                num_start = pos
                while pos < n and s[pos].isdigit():
                    pos += 1
                length = int(s[num_start:pos])
                if length <= 0 or pos + length > n:
                    return None
                seg = s[pos : pos + length]
                parts.append(seg)
                subs.append("::".join(parts))
                pos += length
            elif ch == "S" and pos + 1 < n:
                code = s[pos : pos + 2]
                if code in _ITANIUM_STD_SUBS:
                    parts.append(_ITANIUM_STD_SUBS[code])
                    pos += 2
                elif s[pos + 1] == "_":
                    if not subs:
                        return None
                    parts.append(subs[0])
                    pos += 2
                else:
                    end_sub = s.find("_", pos + 1)
                    if end_sub < 0:
                        return None
                    try:
                        idx = int(s[pos + 1 : end_sub], 36) + 1
                    except ValueError:
                        return None
                    if idx >= len(subs):
                        return None
                    parts.append(subs[idx])
                    pos = end_sub + 1
            elif ch in ("C", "D") and pos + 1 < n and s[pos + 1] in "0123":
                if not parts:
                    return None
                cls = parts[-1].rsplit("::", 1)[-1]
                parts.append(f"~{cls}" if ch == "D" else cls)
                pos += 2
            elif ch == "I":
                after = _skip_itanium_template_args(s, pos + 1)
                if after is None:
                    return None
                pos = after
            else:
                return None
        if pos >= n or s[pos] != "E" or not parts:
            return None
        return "::".join(parts)

    # Simple top-level Itanium symbol: _Z<len><name><args>
    pos = 2
    if not s[pos].isdigit():
        return None
    while pos < n and s[pos].isdigit():
        pos += 1
    length = int(s[2:pos])
    if length <= 0 or pos + length > n:
        return None
    ident = s[pos : pos + length]
    if not _CPP_IDENT_RE.match(ident):
        return None
    rest = s[pos + length :]
    if rest and not all(c.isalnum() or c == "_" for c in rest):
        return None
    return ident


def _classify_and_demangle(name: str) -> tuple[Literal["rust", "cpp"] | None, str]:
    stripped = _strip_mangled_prefix(name)
    if stripped.startswith("_R"):
        dem = _demangle_rust_v0(stripped)
        if dem:
            return "rust", dem
    if stripped.startswith("_ZN"):
        dem = _demangle_rust_legacy(stripped)
        if dem:
            return "rust", dem
    if stripped.startswith("_Z"):
        dem = _demangle_itanium_cpp(stripped)
        if dem:
            return "cpp", dem
    return None, name


def demangle_symbol(name: str) -> str:
    """Demangle Rust (legacy/v0) or Itanium C++ symbol names without external dependencies."""
    if not name:
        return name
    _lang, demangled = _classify_and_demangle(name)
    return demangled


# ---------------------------------------------------------------------------
# Go .gopclntab & buildinfo parsing
# ---------------------------------------------------------------------------


def _read_cstr(data: bytes, offset: int, max_len: int = 512) -> str | None:
    if offset < 0 or offset >= len(data):
        return None
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end <= offset:
        return None
    try:
        text = data[offset:end].decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        return None
    return text


def parse_go_pclntab(
    data: bytes,
    *,
    text_start: int = 0,
    max_functions: int = 100_000,
) -> list[RecoveredSymbol]:
    """Safely parse Go 1.2 / 1.16 / 1.18 / 1.20+ pclntab buffers into RecoveredSymbol entries."""
    if len(data) < 16 or max_functions <= 0:
        return []

    magic_le = struct.unpack_from("<I", data, 0)[0]
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_le in _VALID_PCLNTAB_MAGICS:
        magic, endian = magic_le, "<"
    elif magic_be in _VALID_PCLNTAB_MAGICS:
        magic, endian = magic_be, ">"
    else:
        return []

    if data[4:6] != b"\x00\x00":
        return []
    min_lc, ptr_size = data[6], data[7]
    if min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
        return []

    ptr_fmt = f"{endian}{'Q' if ptr_size == 8 else 'I'}"
    u32_fmt = f"{endian}I"

    def read_ptr(off: int) -> int | None:
        if off < 0 or off + ptr_size > len(data):
            return None
        return int(struct.unpack_from(ptr_fmt, data, off)[0])

    def read_u32(off: int) -> int | None:
        if off < 0 or off + 4 > len(data):
            return None
        return int(struct.unpack_from(u32_fmt, data, off)[0])

    nfunc = read_ptr(8)
    if nfunc is None or nfunc <= 0:
        return []

    results: list[RecoveredSymbol] = []
    seen: set[tuple[int, str]] = set()

    if magic in (_MAGIC_GO118, _MAGIC_GO120):
        # Header: magic(4), pad(2), minLC(1), ptrSize(1), nfunc, nfiles, textStart,
        #         funcnameOffset, cuOffset, filetabOffset, pctabOffset, pclnOffset
        if len(data) < 8 + 8 * ptr_size:
            return []
        hdr_text_start = read_ptr(8 + 2 * ptr_size) or 0
        funcname_off = read_ptr(8 + 3 * ptr_size)
        functab_off = read_ptr(8 + 7 * ptr_size)
        if funcname_off is None or functab_off is None:
            return []
        if funcname_off >= len(data) or functab_off >= len(data):
            return []
        base_text = hdr_text_start if hdr_text_start else text_start
        max_entries = min(nfunc, max_functions, (len(data) - functab_off) // 8)
        for i in range(max_entries):
            entry_pos = functab_off + i * 8
            entry_off = read_u32(entry_pos)
            func_off = read_u32(entry_pos + 4)
            if entry_off is None or func_off is None:
                break
            info_off = functab_off + func_off
            name_off = read_u32(info_off + 4)
            if name_off is None:
                continue
            name = _read_cstr(data, funcname_off + name_off)
            if not name:
                continue
            addr = base_text + entry_off
            key = (addr, name)
            if key not in seen:
                seen.add(key)
                results.append(
                    RecoveredSymbol(
                        address=addr,
                        raw_name=name,
                        demangled_name=name,
                        language="go",
                        source="gopclntab",
                    )
                )
    elif magic == _MAGIC_GO116:
        # Header: nfunc, nfiles, funcnameOffset, cuOffset, filetabOffset, pctabOffset, pclnOffset
        if len(data) < 8 + 7 * ptr_size:
            return []
        funcname_off = read_ptr(8 + 2 * ptr_size)
        functab_off = read_ptr(8 + 6 * ptr_size)
        if funcname_off is None or functab_off is None:
            return []
        if funcname_off >= len(data) or functab_off >= len(data):
            return []
        entry_size = 2 * ptr_size
        max_entries = min(nfunc, max_functions, (len(data) - functab_off) // entry_size)
        for i in range(max_entries):
            entry_pos = functab_off + i * entry_size
            entry_pc = read_ptr(entry_pos)
            func_off = read_ptr(entry_pos + ptr_size)
            if entry_pc is None or func_off is None:
                break
            info_off = functab_off + func_off
            name_off = read_u32(info_off + ptr_size)
            if name_off is None:
                continue
            name = _read_cstr(data, funcname_off + name_off)
            if not name:
                continue
            key = (entry_pc, name)
            if key not in seen:
                seen.add(key)
                results.append(
                    RecoveredSymbol(
                        address=entry_pc,
                        raw_name=name,
                        demangled_name=name,
                        language="go",
                        source="gopclntab",
                    )
                )
    else:  # _MAGIC_GO12
        functab_off = 8 + ptr_size
        entry_size = 2 * ptr_size
        if functab_off >= len(data):
            return []
        max_entries = min(nfunc, max_functions, (len(data) - functab_off) // entry_size)
        for i in range(max_entries):
            entry_pos = functab_off + i * entry_size
            entry_pc = read_ptr(entry_pos)
            func_off = read_ptr(entry_pos + ptr_size)
            if entry_pc is None or func_off is None:
                break
            name_off = read_u32(func_off + ptr_size)
            if name_off is None:
                continue
            name = _read_cstr(data, name_off)
            if not name:
                continue
            key = (entry_pc, name)
            if key not in seen:
                seen.add(key)
                results.append(
                    RecoveredSymbol(
                        address=entry_pc,
                        raw_name=name,
                        demangled_name=name,
                        language="go",
                        source="gopclntab",
                    )
                )

    return results


def _detect_go_version(data: bytes) -> str | None:
    bi_idx = data.find(b"\xff Go buildinf:")
    if bi_idx >= 0:
        window = data[bi_idx : bi_idx + 1024]
        match = _GO_VERSION_RE.search(window)
        if match:
            return match.group(1).decode("ascii", errors="ignore")
    match = _GO_VERSION_RE.search(data[: 8 * 1024 * 1024])
    return match.group(1).decode("ascii", errors="ignore") if match else None


def _is_go_noise_package(pkg: str) -> bool:
    if not pkg:
        return True
    if pkg in ("runtime", "internal", "vendor"):
        return True
    return pkg.startswith(("runtime/", "runtime.", "internal/", "internal.", "vendor/"))


def _extract_go_package(func_name: str) -> str | None:
    if func_name.startswith(("type:", "type..", "go:", "go..", '"".')):
        return None
    cleaned = func_name.split("[", 1)[0]
    slash_idx = cleaned.rfind("/")
    dot_idx = cleaned.find(".", slash_idx + 1)
    if dot_idx <= 0:
        return None
    pkg = cleaned[:dot_idx]
    return None if _is_go_noise_package(pkg) else pkg


def _extract_go_buildinfo_packages(data: bytes) -> list[str]:
    packages: list[str] = []
    seen: set[str] = set()
    for match in _GO_BUILDINFO_LINE_RE.finditer(data[: 8 * 1024 * 1024]):
        pkg = match.group(1).decode("utf-8", errors="ignore").strip()
        if pkg and not _is_go_noise_package(pkg) and pkg not in seen:
            seen.add(pkg)
            packages.append(pkg)
    return packages


def _scan_raw_pclntab(raw_bytes: bytes, *, text_start: int = 0) -> list[RecoveredSymbol]:
    for pat in _PCLNTAB_MAGIC_PATTERNS:
        start = 0
        while True:
            idx = raw_bytes.find(pat, start)
            if idx < 0:
                break
            if (
                idx + 16 <= len(raw_bytes)
                and raw_bytes[idx + 4 : idx + 6] == b"\x00\x00"
                and raw_bytes[idx + 6] in (1, 2, 4)
                and raw_bytes[idx + 7] in (4, 8)
            ):
                syms = parse_go_pclntab(raw_bytes[idx:], text_start=text_start)
                if syms:
                    return syms
            start = idx + 4
    return []


# ---------------------------------------------------------------------------
# Public metadata extraction & function enrichment
# ---------------------------------------------------------------------------


def extract_language_metadata(
    path: Path,
    *,
    metadata: BinaryMetadata | None = None,
    symbol_names: list[tuple[int, str]] | None = None,
) -> LanguageMetadata:
    """Detect Go/Rust/C++ metadata, recover Go pclntab symbols, and demangle symbol names."""
    raw_bytes = path.read_bytes()
    hints = {h.lower() for h in (metadata.compiler_hints if metadata else [])}
    go_version = _detect_go_version(raw_bytes)

    text_start = 0
    pclntab_syms: list[RecoveredSymbol] = []
    if metadata is not None:
        for sec in metadata.sections:
            sec_lower = sec.name.lower()
            if sec_lower in (".text", "__text.__text") and text_start == 0:
                text_start = sec.virtual_address
        for sec in metadata.sections:
            if sec.name.lower().endswith("gopclntab") and sec.raw_size > 0:
                chunk = raw_bytes[sec.raw_offset : sec.raw_offset + sec.raw_size]
                pclntab_syms = parse_go_pclntab(chunk, text_start=text_start)
                if pclntab_syms:
                    break

    if not pclntab_syms:
        pclntab_syms = _scan_raw_pclntab(raw_bytes, text_start=text_start)

    packages: list[str] = []
    seen_pkgs: set[str] = set()
    for sym in pclntab_syms:
        pkg = _extract_go_package(sym.demangled_name)
        if pkg and pkg not in seen_pkgs:
            seen_pkgs.add(pkg)
            packages.append(pkg)
    # Surface main / third-party module packages ahead of Go stdlib packages.
    packages.sort(key=lambda p: (0 if (p == "main" or "." in p.split("/", 1)[0]) else 1))

    is_go = bool(
        pclntab_syms
        or go_version
        or "go" in hints
        or b"Go build ID:" in raw_bytes
        or b"\xff Go buildinf:" in raw_bytes
    )
    if is_go and not packages:
        for pkg in _extract_go_buildinfo_packages(raw_bytes):
            if pkg not in seen_pkgs:
                seen_pkgs.add(pkg)
                packages.append(pkg)

    # Demangle Rust / C++ symbols from caller-provided symbols and binary exports
    recovered: list[RecoveredSymbol] = list(pclntab_syms)
    seen_syms: set[tuple[int, str]] = {(s.address, s.raw_name) for s in recovered}
    candidates: list[tuple[int, str]] = list(symbol_names or [])
    if metadata is not None:
        for exp in metadata.exports:
            candidates.append((exp.address, exp.name))

    rust_count = 0
    cpp_count = 0
    for addr, raw_name in candidates:
        if not raw_name or (addr, raw_name) in seen_syms:
            continue
        sym_lang, demangled = _classify_and_demangle(raw_name)
        if sym_lang is not None and demangled != raw_name:
            seen_syms.add((addr, raw_name))
            source = "rust_demangle" if sym_lang == "rust" else "itanium_demangle"
            recovered.append(
                RecoveredSymbol(
                    address=addr,
                    raw_name=raw_name,
                    demangled_name=demangled,
                    language=sym_lang,
                    source=source,
                )
            )
            if sym_lang == "rust":
                rust_count += 1
                root = demangled.split("::", 1)[0]
                if root and not root.startswith("<") and root not in ("std", "core", "alloc") and root not in seen_pkgs:
                    seen_pkgs.add(root)
                    packages.append(root)
            else:
                cpp_count += 1

    sample = raw_bytes[: 4 * 1024 * 1024]
    has_rust_marker = (
        rust_count > 0
        or "rust" in hints
        or b"rustc/" in sample
        or b"rust_panic" in sample
        or b"__rust_alloc" in sample
    )
    has_cpp_marker = (
        cpp_count > 0
        or b"__cxa_throw" in sample
        or b"__gxx_personality_v0" in sample
        or b"libstdc++" in sample
        or b"libc++.1.dylib" in sample
    )

    language: Literal["go", "rust", "cpp", "unknown"]
    if is_go:
        language = "go"
    elif has_rust_marker:
        language = "rust"
    elif has_cpp_marker:
        language = "cpp"
    else:
        language = "unknown"

    return LanguageMetadata(
        language=language,
        go_version=go_version,
        packages=packages,
        recovered_symbols=recovered,
    )


def enrich_functions_with_lang_symbols(
    functions: list[FunctionInfo],
    lang_meta: LanguageMetadata,
) -> list[FunctionInfo]:
    """Overlay recovered Go pclntab and demangled Rust/C++ names onto FunctionInfo.display_name."""
    by_addr: dict[int, str] = {}
    by_raw: dict[str, str] = {}
    for sym in lang_meta.recovered_symbols:
        if sym.address and sym.address not in by_addr:
            by_addr[sym.address] = sym.demangled_name
        if sym.raw_name and sym.raw_name not in by_raw:
            by_raw[sym.raw_name] = sym.demangled_name

    enriched: list[FunctionInfo] = []
    for fn in functions:
        # Preserve higher-priority analyst annotations already set on display_name
        if fn.display_name:
            enriched.append(fn.model_copy())
            continue
        resolved = by_addr.get(fn.address) or by_raw.get(fn.name)
        if resolved is None:
            demangled = demangle_symbol(fn.name)
            if demangled != fn.name:
                resolved = demangled
        if resolved:
            enriched.append(fn.model_copy(update={"display_name": resolved}))
        else:
            enriched.append(fn.model_copy())
    return enriched
