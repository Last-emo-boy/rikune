"""Zero-dependency cross-platform app bundle & bytecode inspector/unpacker.

Supports:
- PyInstaller CArchive binaries (v2.0 24-byte & v2.1+ 88-byte MEI cookies)
- Standalone Python ``.pyc`` bytecode files (version-independent marshal parser + safe ``dis``)
- Electron ASAR archives (Chrome Pickle JSON manifest, safe extraction, package.json main surfacing)
- React Native Hermes bytecode (``.hbc`` header, function/string tables, string storage)
- Flutter Dart AOT snapshots (``libapp.so`` / ``App.framework`` magic, symbols, SDK version, URIs)
"""

from __future__ import annotations

import dis
import fnmatch
import importlib.util
import io
import json
import re
import struct
import sys
import types
import zlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Constants & format signatures
# ---------------------------------------------------------------------------

_PYI_COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
_PYI_COOKIE_V20_SIZE = 24
_PYI_COOKIE_V21_SIZE = 88
_PYI_TOC_ENTRY_HEADER_SIZE = 18

_HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"  # uint64 LE 0x1f1903c103bc1fc6
_HERMES_MIN_HEADER_SIZE = 64
_HERMES_STD_HEADER_SIZE = 128

_DART_SNAPSHOT_MAGIC_BE = b"\xf5\xf5\xdc\xdc"
_DART_SNAPSHOT_MAGIC_LE = b"\xdc\xdc\xf5\xf5"
_DART_AOT_SYMBOLS: tuple[bytes, ...] = (
    b"_kDartVmSnapshotData",
    b"_kDartVmSnapshotInstructions",
    b"_kDartIsolateSnapshotData",
    b"_kDartIsolateSnapshotInstructions",
    b"kDartVmSnapshotData",
    b"kDartVmSnapshotInstructions",
    b"kDartIsolateSnapshotData",
    b"kDartIsolateSnapshotInstructions",
)
_DART_SNAPSHOT_KINDS: dict[int, str] = {
    0: "Full",
    1: "FullCore",
    2: "FullJIT",
    3: "FullAOT",
    4: "None",
    5: "Invalid",
}

_MAX_READ_FULL_BYTES = 64 * 1024 * 1024
_DETECT_WINDOW_BYTES = 8 * 1024 * 1024
_DETECT_TAIL_BYTES = 256 * 1024
_MAX_DECOMPRESS_BYTES = 32 * 1024 * 1024
_MAX_ASAR_HEADER_BYTES = 64 * 1024 * 1024
_MAX_DISASM_CHARS = 4000
_MAX_DISASM_LINES = 80
_MAX_STRINGS = 100
_MAX_MARSHAL_DEPTH = 64
_MAX_MARSHAL_NODES = 100_000

# Python .pyc magic number ranges -> (version label, header_size, marshal_code_layout)
_PYC_VERSION_RANGES: tuple[tuple[int, int, str, int, str], ...] = (
    (62211, 62211, "2.7", 8, "py30_37"),
    (3250, 3310, "3.4", 12, "py30_37"),
    (3320, 3351, "3.5", 12, "py30_37"),
    (3360, 3379, "3.6", 12, "py30_37"),
    (3390, 3394, "3.7", 16, "py30_37"),
    (3400, 3413, "3.8", 16, "py38_310"),
    (3420, 3425, "3.9", 16, "py38_310"),
    (3430, 3439, "3.10", 16, "py38_310"),
    (3450, 3495, "3.11", 16, "py311+"),
    (3500, 3531, "3.12", 16, "py311+"),
    (3550, 3571, "3.13", 16, "py311+"),
    (3600, 3650, "3.14", 16, "py311+"),
)

# Canonical magic uint16 per minor version for reconstructing .pyc headers
_PYVER_TO_MAGIC: dict[tuple[int, int], int] = {
    (3, 7): 3394,
    (3, 8): 3413,
    (3, 9): 3425,
    (3, 10): 3439,
    (3, 11): 3495,
    (3, 12): 3531,
    (3, 13): 3571,
    (3, 14): 3627,
}

_PYI_TYPECODE_KIND: dict[str, str] = {
    "s": "script",
    "z": "archive",
    "Z": "archive",
    "m": "bytecode",
    "M": "bytecode",
    "b": "native",
    "l": "native",
    "x": "asset",
    "X": "asset",
}

_ASAR_HIGH_VALUE_BASENAMES = frozenset(
    {
        "package.json",
        "main.js",
        "preload.js",
        "index.js",
        "background.js",
        "renderer.js",
        "main.cjs",
        "main.mjs",
    }
)
_ASAR_HIGH_VALUE_EXTS = frozenset({".wasm", ".node", ".js", ".mjs", ".cjs"})

_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,256}")
_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,220}")
_DART_PKG_RE = re.compile(rb"package:[A-Za-z0-9_]+/[A-Za-z0-9_./-]{1,180}")
_DART_SDK_VER_RE = re.compile(
    rb"(\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?\s+\((?:stable|beta|dev|edge)\)"
    rb"(?:\s+\([^)]{1,80}\))?(?:\s+on\s+\"[^\"]{1,40}\")?)"
)
_DART_SDK_FALLBACK_RE = re.compile(
    rb"Dart\s+SDK\s+version:\s*(\d+\.\d+\.\d+[^\x00\r\n\"']{0,80})",
    re.IGNORECASE,
)
_HIGH_SIGNAL_RE = re.compile(
    r"(?i)(https?://|wss?://|^package:|/api/|/v[0-9]+/|auth|token|secret|bearer|"
    r"api[_-]?key|password|passwd|private[_-]?key|encrypt|decrypt|aes|rsa|hmac|"
    r"jwt|oauth|firebase|supabase|graphql|endpoint|license|flag\{|-----begin|"
    r"x-api-key|authorization|ipcmain|ipcrenderer|contextbridge)"
)
_FLUTTER_STD_PKGS = frozenset(
    {
        "flutter",
        "sky_engine",
        "vector_math",
        "collection",
        "meta",
        "typed_data",
        "characters",
        "material_color_utilities",
        "async",
        "path",
        "matcher",
    }
)


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class BundleEntryInfo(BaseModel):
    name: str
    kind: str  # script | bytecode | archive | native | asset | function | other
    offset: int = 0
    size: int = 0
    compressed_size: int = 0
    is_compressed: bool = False
    extra: dict[str, Any] = Field(default_factory=dict)


class ExtractedBundleFile(BaseModel):
    entry_name: str
    output_path: str
    size: int
    note: str = ""


class AppBundleReport(BaseModel):
    detected: bool
    bundle_type: str  # pyinstaller | electron_asar | hermes_hbc | flutter_dart_aot | pyc | none
    version_hint: str | None = None
    entry_count: int = 0
    entries: list[BundleEntryInfo] = Field(default_factory=list)
    interesting_strings: list[str] = Field(default_factory=list)
    extracted_files: list[ExtractedBundleFile] = Field(default_factory=list)
    disassembly_preview: str | None = None
    summary: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Internal helpers: path safety, query matching, string ranking, zlib
# ---------------------------------------------------------------------------


def _matches_query(name: str, query: str | None) -> bool:
    if not query:
        return True
    q = query.strip().lower()
    if not q:
        return True
    target = name.lower()
    if q in target:
        return True
    if any(ch in q for ch in ("*", "?", "[")):
        basename = target.rsplit("/", 1)[-1]
        return fnmatch.fnmatch(target, q) or fnmatch.fnmatch(basename, q)
    return False


def _sanitize_extract_path(extract_dir: Path, entry_name: str) -> Path | None:
    """Resolve ``entry_name`` strictly inside ``extract_dir``, rejecting any traversal."""
    if not entry_name or "\x00" in entry_name:
        return None
    if entry_name.startswith(("/", "\\")):
        return None

    parts = [p for p in re.split(r"[/\\]+", entry_name) if p != ""]
    if not parts:
        return None
    for part in parts:
        if part in (".", "..") or ":" in part:
            return None

    root = extract_dir.resolve()
    candidate = (root.joinpath(*parts)).resolve()
    if candidate == root or not candidate.is_relative_to(root):
        return None
    return candidate


def _safe_zlib_decompress(data: bytes, max_bytes: int = _MAX_DECOMPRESS_BYTES) -> bytes | None:
    try:
        decomp = zlib.decompressobj()
        out = decomp.decompress(data, max_bytes)
        if len(out) < max_bytes:
            out += decomp.flush(max_bytes - len(out))
        return out
    except zlib.error:
        return None


def _collect_interesting_strings(
    candidates: Iterable[str],
    *,
    limit: int = _MAX_STRINGS,
    include_general: bool = True,
) -> list[str]:
    """Deduplicate and prioritize high-signal strings (URLs, secrets, packages, identifiers)."""
    tier1: list[str] = []
    tier2: list[str] = []
    tier3: list[str] = []
    seen: set[str] = set()

    for raw in candidates:
        s = raw.replace("\x00", "").strip()
        if len(s) < 3 or len(s) > 300:
            continue
        if s in seen:
            continue
        if not any(ch.isalnum() for ch in s):
            continue
        seen.add(s)

        if _HIGH_SIGNAL_RE.search(s):
            tier1.append(s)
        elif include_general:
            # Prefer identifier-like or path-like strings over noisy gibberish
            if re.search(r"[A-Za-z_][A-Za-z0-9_./:-]{2,}", s):
                tier2.append(s)
            else:
                tier3.append(s)

    combined = tier1 + tier2 + tier3
    return combined[:limit]


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _read_pyinstaller_region(path: Path) -> tuple[bytes, int]:
    """Read full file when <= 64MB, or locate the PyInstaller tail region for huge binaries."""
    file_size = path.stat().st_size
    if file_size <= _MAX_READ_FULL_BYTES:
        return path.read_bytes(), 0
    tail_len = min(file_size, _DETECT_TAIL_BYTES)
    with path.open("rb") as fh:
        fh.seek(file_size - tail_len)
        tail = fh.read(tail_len)
        idx = tail.rfind(_PYI_COOKIE_MAGIC)
        if idx != -1 and idx + _PYI_COOKIE_V20_SIZE <= len(tail):
            _, pkg_len, _, _, _ = struct.unpack_from(">8sIIII", tail, idx)
            cookie_abs = (file_size - tail_len) + idx
            cookie_size = (
                _PYI_COOKIE_V21_SIZE
                if idx + _PYI_COOKIE_V21_SIZE <= len(tail)
                else _PYI_COOKIE_V20_SIZE
            )
            start = max(0, cookie_abs + cookie_size - pkg_len)
            read_len = min(file_size - start, _MAX_READ_FULL_BYTES)
            fh.seek(start)
            return fh.read(read_len), start
        fh.seek(0)
        return fh.read(_MAX_READ_FULL_BYTES), 0


# ---------------------------------------------------------------------------
# Pure-Python version-independent marshal reader & .pyc helpers
# ---------------------------------------------------------------------------


@dataclass
class _ParsedCodeInfo:
    name: str
    qualname: str
    filename: str
    argcount: int = 0
    firstlineno: int = 0
    names: list[str] = field(default_factory=list)
    varnames: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    children: list[_ParsedCodeInfo] = field(default_factory=list)


def _lookup_pyc_magic(magic_int: int) -> tuple[str, int, str] | None:
    cur_magic = struct.unpack_from("<H", importlib.util.MAGIC_NUMBER, 0)[0]
    if magic_int == cur_magic:
        ver = f"{sys.version_info.major}.{sys.version_info.minor}"
        layout = "py311+" if sys.version_info >= (3, 11) else "py38_310"
        return ver, 16, layout
    for lo, hi, ver, hdr_size, layout in _PYC_VERSION_RANGES:
        if lo <= magic_int <= hi:
            return ver, hdr_size, layout
    return None


def _parse_pyc_header(data: bytes) -> tuple[int, str, int, str] | None:
    """Return ``(magic_int, version_str, header_size, code_layout)`` if ``data`` is a valid .pyc."""
    if len(data) < 12 or data[2:4] != b"\r\n":
        return None
    magic_int = struct.unpack_from("<H", data, 0)[0]
    info = _lookup_pyc_magic(magic_int)
    if info is None:
        return None
    ver, hdr_size, layout = info
    if len(data) <= hdr_size:
        return None
    first_tag = data[hdr_size] & 0x7F
    if first_tag != ord("c"):
        return None
    return magic_int, ver, hdr_size, layout


def _build_pyc_header(pyver_tuple: tuple[int, int] | None = None) -> bytes:
    if pyver_tuple is not None and pyver_tuple in _PYVER_TO_MAGIC:
        magic = struct.pack("<H", _PYVER_TO_MAGIC[pyver_tuple]) + b"\r\n"
    else:
        magic = importlib.util.MAGIC_NUMBER
    return magic + struct.pack("<III", 0, 0, 0)


class _MarshalReader:
    """Read-only pure-Python marshal parser supporting Python 3.0–3.14 code objects."""

    def __init__(self, data: bytes, code_layout: str = "py311+") -> None:
        self._data = data
        self._len = len(data)
        self._pos = 0
        self._layout = code_layout
        self._refs: list[Any] = []
        self._nodes = 0
        self.strings: list[str] = []
        self.code_objects: list[_ParsedCodeInfo] = []

    @property
    def pos(self) -> int:
        return self._pos

    def _read_bytes(self, n: int) -> bytes:
        if n < 0 or self._pos + n > self._len:
            raise ValueError("Unexpected EOF in marshal stream")
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def _read_u8(self) -> int:
        if self._pos + 1 > self._len:
            raise ValueError("Unexpected EOF")
        val = self._data[self._pos]
        self._pos += 1
        return val

    def _read_u32(self) -> int:
        return int(struct.unpack("<I", self._read_bytes(4))[0])

    def _read_i32(self) -> int:
        return int(struct.unpack("<i", self._read_bytes(4))[0])

    def _record_str(self, s: str) -> str:
        if s:
            self.strings.append(s)
        return s

    def read_object(self, depth: int = 0) -> Any:
        if depth > _MAX_MARSHAL_DEPTH:
            raise ValueError("Marshal nesting limit exceeded")
        self._nodes += 1
        if self._nodes > _MAX_MARSHAL_NODES:
            raise ValueError("Marshal node limit exceeded")

        code = self._read_u8()
        flag_ref = bool(code & 0x80)
        tag = code & 0x7F

        ref_idx: int | None = None
        if flag_ref:
            ref_idx = len(self._refs)
            self._refs.append(None)

        obj: Any
        if tag in (ord("0"), ord("N"), ord("F"), ord("T"), ord("S"), ord(".")):
            obj = {
                ord("0"): None,
                ord("N"): None,
                ord("F"): False,
                ord("T"): True,
                ord("S"): StopIteration,
                ord("."): Ellipsis,
            }[tag]
        elif tag == ord("i"):
            obj = self._read_i32()
        elif tag == ord("I"):
            obj = struct.unpack("<q", self._read_bytes(8))[0]
        elif tag == ord("f"):
            n = self._read_u8()
            obj = self._read_bytes(n).decode("ascii", errors="replace")
        elif tag == ord("g"):
            obj = struct.unpack("<d", self._read_bytes(8))[0]
        elif tag == ord("x"):
            n1 = self._read_u8()
            _ = self._read_bytes(n1)
            n2 = self._read_u8()
            _ = self._read_bytes(n2)
            obj = 0j
        elif tag == ord("y"):
            _ = self._read_bytes(16)
            obj = 0j
        elif tag == ord("l"):
            n = self._read_i32()
            if abs(n) > 10_000:
                raise ValueError("Unreasonable marshal long size")
            _ = self._read_bytes(abs(n) * 2)
            obj = 0
        elif tag == ord("s"):
            n = self._read_u32()
            raw = self._read_bytes(n)
            obj = raw
        elif tag in (ord("t"), ord("u")):
            n = self._read_u32()
            text = self._read_bytes(n).decode("utf-8", errors="replace")
            obj = self._record_str(text)
        elif tag in (ord("a"), ord("A")):
            n = self._read_u32()
            text = self._read_bytes(n).decode("ascii", errors="replace")
            obj = self._record_str(text)
        elif tag in (ord("z"), ord("Z")):
            n = self._read_u8()
            text = self._read_bytes(n).decode("ascii", errors="replace")
            obj = self._record_str(text)
        elif tag == ord("R"):
            idx = self._read_u32()
            obj = self._refs[idx] if idx < len(self._refs) else ""
        elif tag == ord("r"):
            idx = self._read_u32()
            obj = self._refs[idx] if idx < len(self._refs) else None
        elif tag in (ord("("), ord("["), ord("<"), ord(">")):
            n = self._read_u32()
            if n > 200_000:
                raise ValueError("Unreasonable marshal container size")
            obj = tuple(self.read_object(depth + 1) for _ in range(n))
        elif tag == ord(")"):
            n = self._read_u8()
            obj = tuple(self.read_object(depth + 1) for _ in range(n))
        elif tag == ord("{"):
            pairs: list[tuple[Any, Any]] = []
            while True:
                if self._pos >= self._len:
                    raise ValueError("Unterminated marshal dict")
                if self._data[self._pos] == ord("0"):
                    self._pos += 1
                    break
                k = self.read_object(depth + 1)
                v = self.read_object(depth + 1)
                pairs.append((k, v))
            obj = pairs
        elif tag == ord(":"):
            obj = (
                self.read_object(depth + 1),
                self.read_object(depth + 1),
                self.read_object(depth + 1),
            )
        elif tag == ord("c"):
            obj = self._read_code_object(depth + 1)
        else:
            raise ValueError(f"Unsupported marshal tag: 0x{tag:02x}")

        if ref_idx is not None:
            self._refs[ref_idx] = obj
        return obj

    def _read_code_object(self, depth: int) -> _ParsedCodeInfo:
        if self._layout == "py311+":
            argcount, _posonly, _kwonly, _stacksize, _flags = struct.unpack(
                "<5I", self._read_bytes(20)
            )
            _code = self.read_object(depth)
            consts = self.read_object(depth)
            names = self.read_object(depth)
            localsplusnames = self.read_object(depth)
            _localspluskinds = self.read_object(depth)
            filename = self.read_object(depth)
            name = self.read_object(depth)
            qualname = self.read_object(depth)
            firstlineno = self._read_u32()
            _linetable = self.read_object(depth)
            _exceptiontable = self.read_object(depth)
            varnames_obj = localsplusnames
        elif self._layout == "py38_310":
            argcount, _posonly, _kwonly, _nlocals, _stacksize, _flags = struct.unpack(
                "<6I", self._read_bytes(24)
            )
            _code = self.read_object(depth)
            consts = self.read_object(depth)
            names = self.read_object(depth)
            varnames_obj = self.read_object(depth)
            _freevars = self.read_object(depth)
            _cellvars = self.read_object(depth)
            filename = self.read_object(depth)
            name = self.read_object(depth)
            qualname = name
            firstlineno = self._read_u32()
            _lnotab = self.read_object(depth)
        else:  # py30_37
            argcount, _kwonly, _nlocals, _stacksize, _flags = struct.unpack(
                "<5I", self._read_bytes(20)
            )
            _code = self.read_object(depth)
            consts = self.read_object(depth)
            names = self.read_object(depth)
            varnames_obj = self.read_object(depth)
            _freevars = self.read_object(depth)
            _cellvars = self.read_object(depth)
            filename = self.read_object(depth)
            name = self.read_object(depth)
            qualname = name
            firstlineno = self._read_u32()
            _lnotab = self.read_object(depth)

        str_names = [x for x in (names or ()) if isinstance(x, str)]
        str_vars = [x for x in (varnames_obj or ()) if isinstance(x, str)]
        const_strs: list[str] = []
        children: list[_ParsedCodeInfo] = []
        if isinstance(consts, tuple):
            for item in consts:
                if isinstance(item, str):
                    const_strs.append(item)
                elif isinstance(item, bytes) and 3 <= len(item) <= 256:
                    try:
                        decoded = item.decode("utf-8")
                        if all(ch.isprintable() or ch in "\t\n\r" for ch in decoded):
                            const_strs.append(decoded)
                    except UnicodeDecodeError:
                        pass
                elif isinstance(item, _ParsedCodeInfo):
                    children.append(item)

        info = _ParsedCodeInfo(
            name=name if isinstance(name, str) else "<unknown>",
            qualname=qualname if isinstance(qualname, str) else (name if isinstance(name, str) else "<unknown>"),
            filename=filename if isinstance(filename, str) else "",
            argcount=argcount,
            firstlineno=firstlineno,
            names=str_names,
            varnames=str_vars,
            strings=const_strs,
            children=children,
        )
        self.code_objects.append(info)
        return info


def _scan_marshal_tags_fallback(raw: bytes) -> list[str]:
    """Version-independent linear marshal string-tag scanner fallback."""
    results: list[str] = []
    n = len(raw)
    pos = 0
    long_tags = frozenset({ord("a"), ord("A"), ord("u"), ord("t"), ord("s")})
    short_tags = frozenset({ord("z"), ord("Z")})
    valid_next_tags = frozenset(
        {
            ord("0"), ord("N"), ord("F"), ord("T"), ord("S"), ord("."),
            ord("i"), ord("I"), ord("f"), ord("g"), ord("l"), ord("s"),
            ord("t"), ord("R"), ord("r"), ord("("), ord(")"), ord("["),
            ord("{"), ord("<"), ord(">"), ord("u"), ord("a"), ord("A"),
            ord("z"), ord("Z"), ord("c"), ord(":"),
        }
    )

    while pos < n and len(results) < 500:
        tag = raw[pos] & 0x7F
        if tag in long_tags and pos + 5 <= n:
            slen = struct.unpack_from("<I", raw, pos + 1)[0]
            if 2 <= slen <= 2048 and pos + 5 + slen <= n:
                chunk = raw[pos + 5 : pos + 5 + slen]
                try:
                    text = chunk.decode("ascii" if tag in (ord("a"), ord("A")) else "utf-8")
                    if all(ch.isprintable() or ch in "\t\n\r" for ch in text):
                        results.append(text)
                        pos += 5 + slen
                        continue
                except UnicodeDecodeError:
                    pass
        elif tag in short_tags and pos + 2 <= n:
            slen = raw[pos + 1]
            if 3 <= slen <= 255 and pos + 2 + slen <= n:
                chunk = raw[pos + 2 : pos + 2 + slen]
                end = pos + 2 + slen
                next_ok = end == n or (raw[end] & 0x7F) in valid_next_tags
                if next_ok and all(0x20 <= b <= 0x7E or b in (9, 10, 13) for b in chunk):
                    results.append(chunk.decode("ascii"))
                    pos = end
                    continue
        pos += 1
    return results


def _parse_marshal_bytecode(
    raw: bytes,
    *,
    preferred_layout: str | None = None,
) -> tuple[list[_ParsedCodeInfo], list[str]]:
    """Safely parse marshaled Python code object bytes across Python 3.0–3.14 without executing code."""
    layouts: list[str] = []
    if preferred_layout:
        layouts.append(preferred_layout)
    for cand in ("py311+", "py38_310", "py30_37"):
        if cand not in layouts:
            layouts.append(cand)

    for layout in layouts:
        reader = _MarshalReader(raw, code_layout=layout)
        try:
            reader.read_object()
            if reader.pos == len(raw) and (reader.code_objects or reader.strings):
                return reader.code_objects, reader.strings
        except Exception:
            continue

    return [], _scan_marshal_tags_fallback(raw)


def _safe_disassemble_code_bytes(
    marshaled_bytes: bytes,
    *,
    allow_marshal_loads: bool,
) -> str | None:
    """Disassemble marshaled code bytes via ``dis.dis`` ONLY when Python version matches."""
    if not allow_marshal_loads or not marshaled_bytes:
        return None
    if (marshaled_bytes[0] & 0x7F) != ord("c"):
        return None

    import marshal

    try:
        code_obj = marshal.loads(marshaled_bytes)
    except Exception:
        return None
    if not isinstance(code_obj, types.CodeType):
        return None

    buf = io.StringIO()
    try:
        dis.dis(code_obj, file=buf)
    except Exception:
        return None

    text = buf.getvalue()
    if not text:
        return None
    lines = text.splitlines()
    truncated = False
    if len(lines) > _MAX_DISASM_LINES:
        lines = lines[:_MAX_DISASM_LINES]
        truncated = True
    preview = "\n".join(lines)
    if len(preview) > _MAX_DISASM_CHARS:
        preview = preview[:_MAX_DISASM_CHARS]
        truncated = True
    if truncated:
        preview += "\n... (truncated)"
    return preview


# ---------------------------------------------------------------------------
# Format 1A: Standalone .pyc inspector
# ---------------------------------------------------------------------------


def _inspect_pyc(
    data: bytes,
    *,
    query: str | None,
    max_entries: int,
) -> AppBundleReport:
    hdr = _parse_pyc_header(data)
    if hdr is None:
        return AppBundleReport(detected=False, bundle_type="none")

    magic_int, ver_str, hdr_size, layout = hdr
    marshaled = data[hdr_size:]
    cur_magic = struct.unpack_from("<H", importlib.util.MAGIC_NUMBER, 0)[0]

    code_objs, raw_strings = _parse_marshal_bytecode(marshaled, preferred_layout=layout)
    disasm = _safe_disassemble_code_bytes(
        marshaled, allow_marshal_loads=(magic_int == cur_magic)
    )

    all_entries: list[BundleEntryInfo] = []
    collected_strings: list[str] = list(raw_strings)
    for co in code_objs:
        entry_name = co.qualname or co.name
        all_entries.append(
            BundleEntryInfo(
                name=entry_name,
                kind="function",
                offset=hdr_size,
                size=0,
                extra={
                    "filename": co.filename,
                    "argcount": co.argcount,
                    "firstlineno": co.firstlineno,
                    "names": co.names[:20],
                    "varnames": co.varnames[:20],
                },
            )
        )
        collected_strings.extend([co.name, co.qualname, co.filename])
        collected_strings.extend(co.names)
        collected_strings.extend(co.varnames)
        collected_strings.extend(co.strings)

    filtered = [e for e in all_entries if _matches_query(e.name, query)]
    interesting = _collect_interesting_strings(collected_strings)

    summary = [
        f"Standalone Python {ver_str} bytecode (.pyc, magic={magic_int}, header={hdr_size}B)",
        f"Recovered {len(code_objs)} code object(s) and {len(interesting)} string(s)",
    ]
    if disasm is None:
        summary.append(
            f"Bytecode version Python {ver_str} differs from runtime Python "
            f"{sys.version_info.major}.{sys.version_info.minor}; used pure-Python marshal scanner"
        )
    if query:
        summary.append(f"Matched {len(filtered)}/{len(all_entries)} entries for query '{query}'")

    return AppBundleReport(
        detected=True,
        bundle_type="pyc",
        version_hint=f"Python {ver_str} (magic {magic_int})",
        entry_count=len(filtered),
        entries=filtered[:max_entries],
        interesting_strings=interesting,
        disassembly_preview=disasm,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 1B: PyInstaller CArchive inspector
# ---------------------------------------------------------------------------


@dataclass
class _PyiCookie:
    cookie_pos: int
    cookie_size: int
    pkg_len: int
    toc_pos: int
    toc_len: int
    pyver: int
    pylibname: str
    overlay_pos: int


@dataclass
class _PyiTocEntry:
    name: str
    typecode: str
    kind: str
    entry_pos: int
    file_offset: int
    cmprsd_size: int
    uncmprsd_size: int
    is_compressed: bool


def _decode_pyi_pyver(pyver: int) -> tuple[int, int] | None:
    if pyver >= 100:
        major, minor = pyver // 100, pyver % 100
        if 2 <= major <= 4 and 0 <= minor <= 30:
            return major, minor
    elif 20 <= pyver < 100:
        major, minor = pyver // 10, pyver % 10
        if 2 <= major <= 4:
            return major, minor
    return None


def _parse_pyi_toc(
    data: bytes,
    overlay_pos: int,
    toc_pos: int,
    toc_len: int,
) -> list[_PyiTocEntry] | None:
    toc_start = overlay_pos + toc_pos
    toc_end = toc_start + toc_len
    if toc_start < 0 or toc_end > len(data) or toc_len < _PYI_TOC_ENTRY_HEADER_SIZE:
        return None

    entries: list[_PyiTocEntry] = []
    cursor = toc_start
    while cursor < toc_end:
        if cursor + _PYI_TOC_ENTRY_HEADER_SIZE > toc_end:
            return None
        entry_len, entry_pos, cmprsd_size, uncmprsd_size, cmprs_flag, typecode_b = (
            struct.unpack_from(">IIIIBB", data, cursor)
        )
        if entry_len < _PYI_TOC_ENTRY_HEADER_SIZE or cursor + entry_len > toc_end:
            return None
        if cmprs_flag not in (0, 1):
            return None
        if not (0x20 <= typecode_b <= 0x7E):
            return None
        name_raw = data[cursor + _PYI_TOC_ENTRY_HEADER_SIZE : cursor + entry_len]
        name = name_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        typecode = chr(typecode_b)
        file_offset = overlay_pos + entry_pos
        entries.append(
            _PyiTocEntry(
                name=name,
                typecode=typecode,
                kind=_PYI_TYPECODE_KIND.get(typecode, "other"),
                entry_pos=entry_pos,
                file_offset=file_offset,
                cmprsd_size=cmprsd_size,
                uncmprsd_size=uncmprsd_size,
                is_compressed=(cmprs_flag == 1),
            )
        )
        cursor += entry_len

    return entries if entries else None


def _find_pyi_cookie(data: bytes, base_offset: int = 0) -> tuple[_PyiCookie, list[_PyiTocEntry]] | None:
    """Locate and validate a PyInstaller v2.1+ or v2.0 CArchive cookie in ``data``."""
    search_end = len(data)
    while search_end > 0:
        idx = data.rfind(_PYI_COOKIE_MAGIC, 0, search_end)
        if idx == -1:
            return None
        search_end = idx

        if idx + _PYI_COOKIE_V20_SIZE > len(data):
            continue
        _, pkg_len, toc_pos, toc_len, pyver = struct.unpack_from(">8sIIII", data, idx)
        if pkg_len == 0 or toc_len == 0 or toc_pos + toc_len > pkg_len:
            continue

        # Try v2.1+ (88-byte cookie) first, then v2.0 (24-byte cookie)
        candidates: list[tuple[int, str]] = []
        if idx + _PYI_COOKIE_V21_SIZE <= len(data):
            pylib_raw = data[idx + 24 : idx + 88]
            pylib = pylib_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            candidates.append((_PYI_COOKIE_V21_SIZE, pylib))
        candidates.append((_PYI_COOKIE_V20_SIZE, ""))

        for cookie_size, pylib in candidates:
            overlay_pos = idx + cookie_size - pkg_len
            if overlay_pos < 0:
                continue
            if overlay_pos + toc_pos + toc_len > idx:
                continue
            toc_entries = _parse_pyi_toc(data, overlay_pos, toc_pos, toc_len)
            if toc_entries is not None:
                cookie = _PyiCookie(
                    cookie_pos=base_offset + idx,
                    cookie_size=cookie_size,
                    pkg_len=pkg_len,
                    toc_pos=toc_pos,
                    toc_len=toc_len,
                    pyver=pyver,
                    pylibname=pylib,
                    overlay_pos=base_offset + overlay_pos,
                )
                return cookie, toc_entries
    return None


def _read_bounded_file(path: Path, max_bytes: int = _MAX_READ_FULL_BYTES) -> bytes:
    size = path.stat().st_size
    with path.open("rb") as fh:
        if size <= max_bytes:
            return fh.read()
        return fh.read(max_bytes)


def _inspect_pyinstaller(
    data: bytes,
    *,
    base_offset: int = 0,
    query: str | None,
    extract_dir: Path | None,
    max_entries: int,
    max_extract: int,
) -> AppBundleReport:
    found = _find_pyi_cookie(data, base_offset=base_offset)
    if found is None:
        return AppBundleReport(detected=False, bundle_type="none")

    cookie, toc_entries = found
    pyver_tuple = _decode_pyi_pyver(cookie.pyver)
    pyver_str = f"{pyver_tuple[0]}.{pyver_tuple[1]}" if pyver_tuple else str(cookie.pyver)
    cookie_ver = "v2.1+" if cookie.cookie_size == _PYI_COOKIE_V21_SIZE else "v2.0"
    if cookie.pylibname:
        version_hint = f"PyInstaller {cookie_ver} (Python {pyver_str}, {cookie.pylibname})"
    else:
        version_hint = f"PyInstaller {cookie_ver} (Python {pyver_str})"

    if pyver_tuple is not None:
        preferred_layout = (
            "py311+"
            if pyver_tuple >= (3, 11)
            else ("py38_310" if pyver_tuple >= (3, 8) else "py30_37")
        )
    else:
        preferred_layout = "py311+"

    cur_pyver = (sys.version_info.major, sys.version_info.minor)
    all_entries: list[BundleEntryInfo] = []
    collected_strings: list[str] = []
    extracted_files: list[ExtractedBundleFile] = []
    disasm_preview: str | None = None
    summary: list[str] = [
        f"PyInstaller CArchive {cookie_ver}: {len(toc_entries)} TOC entries "
        f"(overlay @ 0x{cookie.overlay_pos:x}, Python {pyver_str})",
    ]

    if extract_dir is not None:
        extract_dir.mkdir(parents=True, exist_ok=True)

    scripts_analyzed = 0
    for item in toc_entries:
        extra: dict[str, Any] = {
            "typecode": item.typecode,
            "archive_offset": item.entry_pos,
        }
        entry_info = BundleEntryInfo(
            name=item.name,
            kind=item.kind,
            offset=base_offset + item.file_offset,
            size=item.uncmprsd_size,
            compressed_size=item.cmprsd_size,
            is_compressed=item.is_compressed,
            extra=extra,
        )
        all_entries.append(entry_info)

        raw_end = item.file_offset + item.cmprsd_size
        in_bounds = item.file_offset >= 0 and raw_end <= len(data)
        need_payload = (
            item.typecode == "s" and scripts_analyzed < 10
        ) or (
            extract_dir is not None
            and len(extracted_files) < max_extract
            and _matches_query(item.name, query)
        )
        if not (in_bounds and need_payload):
            continue

        raw_blob = data[item.file_offset : raw_end]
        payload = _safe_zlib_decompress(raw_blob) if item.is_compressed else raw_blob
        if payload is None:
            continue

        # Inspect entry-point Python scripts ('s')
        if item.typecode == "s" and scripts_analyzed < 10:
            scripts_analyzed += 1
            pyc_hdr = _parse_pyc_header(payload)
            if pyc_hdr is not None:
                magic_int, _, hdr_size, layout = pyc_hdr
                marshaled = payload[hdr_size:]
                cur_magic = struct.unpack_from("<H", importlib.util.MAGIC_NUMBER, 0)[0]
                can_dis = magic_int == cur_magic
            else:
                marshaled = payload
                layout = preferred_layout
                can_dis = pyver_tuple == cur_pyver or pyver_tuple is None

            code_objs, m_strings = _parse_marshal_bytecode(marshaled, preferred_layout=layout)
            collected_strings.extend(m_strings)
            for co in code_objs:
                collected_strings.extend([co.name, co.qualname, co.filename])
                collected_strings.extend(co.names)
                collected_strings.extend(co.varnames)
                collected_strings.extend(co.strings)

            if disasm_preview is None and can_dis:
                disasm_preview = _safe_disassemble_code_bytes(
                    marshaled, allow_marshal_loads=True
                )

        # Safe extraction
        if (
            extract_dir is not None
            and len(extracted_files) < max_extract
            and _matches_query(item.name, query)
        ):
            out_name = item.name
            note = ""
            out_bytes = payload
            if item.typecode in ("s", "m", "M"):
                if not out_name.endswith(".pyc"):
                    out_name = f"{out_name}.pyc"
                if _parse_pyc_header(payload) is None and payload and (payload[0] & 0x7F) == ord("c"):
                    out_bytes = _build_pyc_header(pyver_tuple) + payload
                    note = "reconstructed 16-byte .pyc header"

            dest = _sanitize_extract_path(extract_dir, out_name)
            if dest is None:
                entry_info.extra["unsafe_path"] = True
                summary.append(f"Rejected unsafe extraction path: {item.name}")
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(out_bytes)
                extracted_files.append(
                    ExtractedBundleFile(
                        entry_name=item.name,
                        output_path=str(dest),
                        size=len(out_bytes),
                        note=note,
                    )
                )

    filtered = [e for e in all_entries if _matches_query(e.name, query)]
    interesting = _collect_interesting_strings(collected_strings)
    if query:
        summary.append(f"Matched {len(filtered)}/{len(all_entries)} entries for query '{query}'")
    if extracted_files:
        summary.append(f"Extracted {len(extracted_files)} file(s) to {extract_dir}")

    return AppBundleReport(
        detected=True,
        bundle_type="pyinstaller",
        version_hint=version_hint,
        entry_count=len(filtered),
        entries=filtered[:max_entries],
        interesting_strings=interesting,
        extracted_files=extracted_files,
        disassembly_preview=disasm_preview,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 2: Electron ASAR inspector
# ---------------------------------------------------------------------------


def _parse_asar_header(data: bytes, file_size: int | None = None) -> tuple[int, dict[str, Any]] | None:
    """Validate and parse Chrome Pickle ASAR header, returning ``(payload_base, manifest)``."""
    if len(data) < 24:
        return None
    total_size = file_size if file_size is not None else len(data)
    p0, header_size, aligned_size, json_len = struct.unpack_from("<IIII", data, 0)
    if p0 != 4:
        return None
    if header_size < 12 or header_size > _MAX_ASAR_HEADER_BYTES:
        return None
    payload_base = 8 + header_size
    if payload_base > total_size:
        return None
    if json_len < 10 or 16 + json_len > payload_base:
        return None
    if aligned_size < json_len:
        return None
    if 16 + json_len > len(data):
        return None

    json_slice = data[16 : 16 + json_len]
    stripped = json_slice.lstrip()
    if not stripped.startswith(b"{"):
        return None
    try:
        manifest = json.loads(json_slice.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        return None
    return payload_base, manifest


def _classify_asar_kind(name: str) -> tuple[str, bool]:
    lower = name.lower()
    basename = lower.rsplit("/", 1)[-1]
    dot = basename.rfind(".")
    ext = basename[dot:] if dot != -1 else ""
    high_value = basename in _ASAR_HIGH_VALUE_BASENAMES or ext in _ASAR_HIGH_VALUE_EXTS

    if ext in (".js", ".mjs", ".cjs", ".ts"):
        return "script", high_value
    if ext in (".wasm", ".jsc"):
        return "bytecode", high_value
    if ext in (".node", ".dll", ".so", ".dylib"):
        return "native", high_value
    if ext in (".zip", ".asar", ".tar", ".gz"):
        return "archive", high_value
    if ext in (".json", ".html", ".htm", ".css", ".png", ".jpg", ".svg", ".ico", ".map", ".txt"):
        return "asset", high_value
    return "other", high_value


def _flatten_asar_tree(
    files_map: dict[str, Any],
    prefix: str,
    payload_base: int,
    out: list[BundleEntryInfo],
    depth: int = 0,
) -> None:
    if depth > 64:
        return
    for name, node in files_map.items():
        if not isinstance(name, str) or not isinstance(node, dict):
            continue
        full_name = f"{prefix}/{name}" if prefix else name
        subfiles = node.get("files")
        if isinstance(subfiles, dict):
            _flatten_asar_tree(subfiles, full_name, payload_base, out, depth + 1)
            continue

        if "link" in node:
            out.append(
                BundleEntryInfo(
                    name=full_name,
                    kind="other",
                    offset=0,
                    size=0,
                    extra={"link": str(node["link"])},
                )
            )
            continue

        try:
            rel_offset = int(node.get("offset", 0))
        except (TypeError, ValueError):
            rel_offset = 0
        try:
            size = int(node.get("size", 0))
        except (TypeError, ValueError):
            size = 0

        kind, high_value = _classify_asar_kind(full_name)
        unpacked = bool(node.get("unpacked", False))
        extra: dict[str, Any] = {}
        if high_value:
            extra["high_value"] = True
        if unpacked:
            extra["unpacked"] = True
        else:
            extra["file_offset"] = payload_base + rel_offset

        out.append(
            BundleEntryInfo(
                name=full_name,
                kind=kind,
                offset=rel_offset,
                size=size,
                extra=extra,
            )
        )


def _inspect_asar(
    path: Path,
    *,
    query: str | None,
    extract_dir: Path | None,
    max_entries: int,
    max_extract: int,
) -> AppBundleReport:
    file_size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(16)
        if len(head) < 16:
            return AppBundleReport(detected=False, bundle_type="none")
        p0, header_size, _, _ = struct.unpack_from("<IIII", head, 0)
        if p0 != 4 or header_size < 12 or header_size > _MAX_ASAR_HEADER_BYTES:
            return AppBundleReport(detected=False, bundle_type="none")
        header_buf = head + fh.read(max(0, 8 + header_size - 16))

    parsed = _parse_asar_header(header_buf, file_size=file_size)
    if parsed is None:
        return AppBundleReport(detected=False, bundle_type="none")

    payload_base, manifest = parsed
    all_entries: list[BundleEntryInfo] = []
    _flatten_asar_tree(manifest["files"], "", payload_base, all_entries)

    collected_strings: list[str] = []
    summary: list[str] = [
        f"Electron ASAR archive: {len(all_entries)} file entries (payload @ 0x{payload_base:x})"
    ]
    version_hint: str | None = None
    extracted_files: list[ExtractedBundleFile] = []

    if extract_dir is not None:
        extract_dir.mkdir(parents=True, exist_ok=True)

    with path.open("rb") as fh:
        # Surface package.json main entry & metadata if present
        pkg_entry = next((e for e in all_entries if e.name == "package.json"), None)
        if pkg_entry is not None and not pkg_entry.extra.get("unpacked") and 0 < pkg_entry.size <= 2 * 1024 * 1024:
            abs_off = payload_base + pkg_entry.offset
            if abs_off + pkg_entry.size <= file_size:
                fh.seek(abs_off)
                pkg_raw = fh.read(pkg_entry.size)
                try:
                    pkg_json = json.loads(pkg_raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pkg_json = None
                if isinstance(pkg_json, dict):
                    app_name = pkg_json.get("name")
                    app_ver = pkg_json.get("version")
                    main_entry = pkg_json.get("main")
                    if isinstance(main_entry, str) and main_entry.strip():
                        summary.append(f"package.json main: {main_entry}")
                        collected_strings.append(main_entry)
                        pkg_entry.extra["main"] = main_entry
                    parts: list[str] = []
                    if isinstance(app_name, str) and app_name:
                        parts.append(f"{app_name}@{app_ver}" if isinstance(app_ver, str) else app_name)
                    if isinstance(main_entry, str) and main_entry:
                        parts.append(f"main={main_entry}")
                    if parts:
                        version_hint = f"Electron ASAR ({', '.join(parts)})"

        # Scan high-value scripts for interesting strings (bounded)
        scanned_scripts = 0
        for entry in all_entries:
            if (
                entry.kind == "script"
                and not entry.extra.get("unpacked")
                and scanned_scripts < 20
                and 0 < entry.size <= 256 * 1024
            ):
                abs_off = payload_base + entry.offset
                if abs_off + entry.size <= file_size:
                    scanned_scripts += 1
                    fh.seek(abs_off)
                    blob = fh.read(entry.size)
                    for m in _PRINTABLE_ASCII_RE.finditer(blob):
                        s = m.group(0).decode("ascii", errors="ignore")
                        for url in _URL_RE.findall(s):
                            collected_strings.append(url)
                        if _HIGH_SIGNAL_RE.search(s):
                            collected_strings.append(s)

        # Safe extraction
        if extract_dir is not None:
            for entry in all_entries:
                if not _matches_query(entry.name, query):
                    continue
                if entry.extra.get("unpacked") or "link" in entry.extra:
                    continue
                dest = _sanitize_extract_path(extract_dir, entry.name)
                if dest is None:
                    entry.extra["unsafe_path"] = True
                    summary.append(f"Rejected unsafe path traversal entry: {entry.name}")
                    continue
                if len(extracted_files) >= max_extract:
                    break
                abs_off = payload_base + entry.offset
                if abs_off < payload_base or abs_off + entry.size > file_size:
                    continue
                if entry.size > _MAX_DECOMPRESS_BYTES:
                    continue
                fh.seek(abs_off)
                content = fh.read(entry.size)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(content)
                extracted_files.append(
                    ExtractedBundleFile(
                        entry_name=entry.name,
                        output_path=str(dest),
                        size=len(content),
                    )
                )

    filtered = [e for e in all_entries if _matches_query(e.name, query)]
    interesting = _collect_interesting_strings(collected_strings)
    if query:
        summary.append(f"Matched {len(filtered)}/{len(all_entries)} entries for query '{query}'")
    if extracted_files:
        summary.append(f"Extracted {len(extracted_files)} file(s) to {extract_dir}")

    return AppBundleReport(
        detected=True,
        bundle_type="electron_asar",
        version_hint=version_hint or "Electron ASAR",
        entry_count=len(filtered),
        entries=filtered[:max_entries],
        interesting_strings=interesting,
        extracted_files=extracted_files,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 3: React Native Hermes Bytecode (.hbc) inspector
# ---------------------------------------------------------------------------


def _inspect_hermes(
    data: bytes,
    *,
    query: str | None,
    max_entries: int,
) -> AppBundleReport:
    if len(data) < _HERMES_MIN_HEADER_SIZE or data[:8] != _HERMES_MAGIC:
        return AppBundleReport(detected=False, bundle_type="none")

    version = struct.unpack_from("<I", data, 8)[0]
    source_hash = data[12:32].hex()
    (
        file_length,
        global_code_index,
        function_count,
        string_kind_count,
        identifier_count,
        string_count,
        overflow_string_count,
        string_storage_size,
    ) = struct.unpack_from("<8I", data, 32)

    all_entries: list[BundleEntryInfo] = []
    parsed_strings: list[str] = []

    # Compute standard HBC v84–v96 table offsets (128-byte header)
    func_table_off = _HERMES_STD_HEADER_SIZE
    func_table_end = func_table_off + function_count * 16
    str_kind_off = _align4(func_table_end)
    ident_hash_off = _align4(str_kind_off + string_kind_count * 4)
    small_str_off = _align4(ident_hash_off + identifier_count * 4)
    overflow_str_off = _align4(small_str_off + string_count * 4)
    str_storage_off = _align4(overflow_str_off + overflow_string_count * 8)
    str_storage_end = str_storage_off + string_storage_size

    structured_ok = (
        len(data) >= _HERMES_STD_HEADER_SIZE
        and str_storage_off <= len(data)
        and str_storage_end <= len(data)
        and function_count <= 2_000_000
        and string_count <= 5_000_000
    )

    string_table_values: list[str] = []
    if structured_ok:
        storage = data[str_storage_off:str_storage_end]

        # Parse SmallStringTableEntry records (bounded)
        max_str_parse = min(string_count, 5000)
        for i in range(max_str_parse):
            word = struct.unpack_from("<I", data, small_str_off + i * 4)[0]
            is_utf16 = bool(word & 1)
            s_off = (word >> 1) & 0x7FFFFF
            s_len = (word >> 24) & 0xFF
            if s_len == 0xFF and overflow_string_count > 0:
                ov_idx = s_off
                if ov_idx < overflow_string_count:
                    s_off, s_len = struct.unpack_from(
                        "<II", data, overflow_str_off + ov_idx * 8
                    )
                else:
                    string_table_values.append("")
                    continue
            byte_len = s_len * 2 if is_utf16 else s_len
            if byte_len > 0 and s_off + byte_len <= len(storage):
                raw_s = storage[s_off : s_off + byte_len]
                text = (
                    raw_s.decode("utf-16-le", errors="replace")
                    if is_utf16
                    else raw_s.decode("utf-8", errors="replace")
                )
                string_table_values.append(text)
                parsed_strings.append(text)
            else:
                string_table_values.append("")

        # Also scan raw string storage slice for printable strings (handles zeroed table metadata)
        for m in _PRINTABLE_ASCII_RE.finditer(storage[: 2 * 1024 * 1024]):
            parsed_strings.append(m.group(0).decode("ascii", errors="ignore"))

        # Parse SmallFuncHeader records (16 bytes each)
        for i in range(min(function_count, max(max_entries * 2, 500))):
            w0, w1, w2, w3 = struct.unpack_from("<4I", data, func_table_off + i * 16)
            func_off = w0 & 0x1FFFFFF
            param_count = (w0 >> 25) & 0x7F
            bc_size = w1 & 0x7FFF
            name_idx = (w1 >> 15) & 0x1FFFF
            frame_size = (w2 >> 25) & 0x7F
            flags = (w3 >> 24) & 0xFF
            func_name = (
                string_table_values[name_idx]
                if name_idx < len(string_table_values) and string_table_values[name_idx]
                else f"func_{i}"
            )
            all_entries.append(
                BundleEntryInfo(
                    name=func_name,
                    kind="function",
                    offset=func_off,
                    size=bc_size,
                    extra={
                        "index": i,
                        "param_count": param_count,
                        "frame_size": frame_size,
                        "flags": flags,
                        "is_global": i == global_code_index,
                    },
                )
            )
    else:
        # Compact / non-standard header size fallback: scan bounded payload after 64-byte header
        scan_slice = data[_HERMES_MIN_HEADER_SIZE : min(len(data), 8 * 1024 * 1024)]
        for m in _PRINTABLE_ASCII_RE.finditer(scan_slice):
            parsed_strings.append(m.group(0).decode("ascii", errors="ignore"))
        for i in range(min(function_count, max_entries)):
            all_entries.append(
                BundleEntryInfo(
                    name=f"func_{i}",
                    kind="function",
                    offset=0,
                    size=0,
                    extra={"index": i, "is_global": i == global_code_index},
                )
            )

    # Extract explicit URLs too so embedded URLs inside longer strings are surfaced cleanly
    expanded_strings: list[str] = []
    for s in parsed_strings:
        expanded_strings.append(s)
        for url in _URL_RE.findall(s):
            expanded_strings.append(url)

    filtered = [e for e in all_entries if _matches_query(e.name, query)]
    interesting = _collect_interesting_strings(expanded_strings)
    entry_count = len(filtered) if query else function_count

    summary = [
        f"Hermes bytecode v{version} (file_length={file_length}, source_hash={source_hash[:12]}...)",
        f"Functions: {function_count} (global_index={global_code_index}), "
        f"Strings: {string_count} (identifiers={identifier_count}, "
        f"overflow={overflow_string_count}, storage={string_storage_size}B)",
    ]
    if query:
        summary.append(f"Matched {len(filtered)}/{len(all_entries)} functions for query '{query}'")

    return AppBundleReport(
        detected=True,
        bundle_type="hermes_hbc",
        version_hint=f"Hermes HBC v{version}",
        entry_count=entry_count,
        entries=filtered[:max_entries],
        interesting_strings=interesting,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 4: Flutter Dart AOT Snapshot inspector
# ---------------------------------------------------------------------------


def _has_dart_snapshot_markers(data: bytes) -> bool:
    for sym in _DART_AOT_SYMBOLS:
        if sym in data:
            return True
    for magic in (_DART_SNAPSHOT_MAGIC_BE, _DART_SNAPSHOT_MAGIC_LE):
        pos = data.find(magic)
        if pos == -1:
            continue
        if pos == 0:
            return True
        if (
            _DART_SDK_VER_RE.search(data)
            or _DART_PKG_RE.search(data)
            or b"Dart" in data
            or b"flutter" in data
        ):
            return True
        if pos + 20 <= len(data):
            snap_len, snap_kind = struct.unpack_from("<qq", data, pos + 4)
            if 0 < snap_len <= len(data) and 0 <= snap_kind <= 3:
                return True
    return False


def _inspect_flutter_dart_aot(
    data: bytes,
    *,
    query: str | None,
    max_entries: int,
) -> AppBundleReport:
    if not _has_dart_snapshot_markers(data):
        return AppBundleReport(detected=False, bundle_type="none")

    all_entries: list[BundleEntryInfo] = []
    snapshot_kinds: list[str] = []

    # 1. Locate Dart AOT snapshot export symbols
    seen_syms: set[str] = set()
    for sym in _DART_AOT_SYMBOLS:
        pos = data.find(sym)
        if pos != -1:
            name = sym.decode("ascii")
            canonical = name.lstrip("_")
            if canonical in seen_syms:
                continue
            seen_syms.add(canonical)
            all_entries.append(
                BundleEntryInfo(
                    name=name,
                    kind="native",
                    offset=pos,
                    size=len(sym),
                    extra={"role": "dart_aot_symbol"},
                )
            )

    # 2. Locate Dart snapshot magic headers (0xF5F5DCDC BE/LE)
    snap_idx = 0
    for magic, endian in ((_DART_SNAPSHOT_MAGIC_BE, "be"), (_DART_SNAPSHOT_MAGIC_LE, "le")):
        pos = 0
        while snap_idx < 16:
            idx = data.find(magic, pos)
            if idx == -1:
                break
            pos = idx + 4
            snap_len = 0
            snap_kind = "AOT"
            if idx + 20 <= len(data):
                raw_len, raw_kind = struct.unpack_from("<qq", data, idx + 4)
                if 0 < raw_len <= len(data) * 2:
                    snap_len = int(raw_len)
                if raw_kind in _DART_SNAPSHOT_KINDS:
                    snap_kind = _DART_SNAPSHOT_KINDS[raw_kind]
            snapshot_kinds.append(snap_kind)
            all_entries.append(
                BundleEntryInfo(
                    name=f"dart_snapshot_{snap_idx}",
                    kind="bytecode",
                    offset=idx,
                    size=snap_len,
                    extra={"snapshot_kind": snap_kind, "magic_endian": endian},
                )
            )
            snap_idx += 1

    # 3. Extract Dart SDK version string
    sdk_version: str | None = None
    ver_match = _DART_SDK_VER_RE.search(data)
    if ver_match:
        sdk_version = ver_match.group(1).decode("ascii", errors="replace").strip()
    else:
        fb_match = _DART_SDK_FALLBACK_RE.search(data)
        if fb_match:
            sdk_version = fb_match.group(1).decode("ascii", errors="replace").strip()

    # 4. Extract package:<app>/... Dart library URIs
    app_packages: list[str] = []
    std_packages: list[str] = []
    seen_pkgs: set[str] = set()
    for m in _DART_PKG_RE.finditer(data):
        uri = m.group(0).decode("ascii", errors="ignore").rstrip(".,;:\"'()[]")
        if uri in seen_pkgs:
            continue
        seen_pkgs.add(uri)
        pkg_name = uri[8:].split("/", 1)[0]
        if pkg_name in _FLUTTER_STD_PKGS:
            std_packages.append(uri)
        else:
            app_packages.append(uri)
            if len(all_entries) < max_entries * 2:
                all_entries.append(
                    BundleEntryInfo(
                        name=uri,
                        kind="script",
                        offset=m.start(),
                        size=len(uri),
                        extra={"package": pkg_name},
                    )
                )
        if len(seen_pkgs) >= 500:
            break

    # 5. Extract URLs and high-signal auth/crypto/key strings
    signal_candidates: list[str] = []
    signal_candidates.extend(app_packages[:40])
    for m in _PRINTABLE_ASCII_RE.finditer(data):
        s = m.group(0).decode("ascii", errors="ignore")
        for url in _URL_RE.findall(s):
            signal_candidates.append(url)
        if _HIGH_SIGNAL_RE.search(s):
            signal_candidates.append(s)
        if len(signal_candidates) >= 400:
            break
    signal_candidates.extend(std_packages[:10])

    interesting = _collect_interesting_strings(signal_candidates, include_general=False)
    filtered = [e for e in all_entries if _matches_query(e.name, query)]

    primary_kind = snapshot_kinds[0] if snapshot_kinds else "FullAOT"
    version_hint = f"Dart {sdk_version}" if sdk_version else f"Dart AOT ({primary_kind})"

    summary = [
        f"Flutter Dart AOT snapshot detected (kind={primary_kind}, "
        f"symbols={len(seen_syms)}, magic_headers={snap_idx})",
    ]
    if sdk_version:
        summary.append(f"Dart SDK version: {sdk_version}")
    if app_packages:
        summary.append(f"Found {len(app_packages)} app Dart library URI(s)")
    if query:
        summary.append(f"Matched {len(filtered)}/{len(all_entries)} entries for query '{query}'")

    return AppBundleReport(
        detected=True,
        bundle_type="flutter_dart_aot",
        version_hint=version_hint,
        entry_count=len(filtered),
        entries=filtered[:max_entries],
        interesting_strings=interesting,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Public Entrypoints
# ---------------------------------------------------------------------------


def detect_app_bundle(path: Path) -> str | None:
    """Fast lightweight app-bundle / bytecode format detector (<10ms).

    Returns one of: ``'pyinstaller'``, ``'electron_asar'``, ``'hermes_hbc'``,
    ``'flutter_dart_aot'``, ``'pyc'``, or ``None``.
    """
    p = Path(path)
    if not p.is_file():
        return None
    try:
        file_size = p.stat().st_size
    except OSError:
        return None
    if file_size == 0:
        return None

    try:
        with p.open("rb") as fh:
            head = fh.read(min(file_size, 65536))

            # 1. Hermes HBC (offset 0 exact magic)
            if file_size >= _HERMES_MIN_HEADER_SIZE and head[:8] == _HERMES_MAGIC:
                return "hermes_hbc"

            # 2. Electron ASAR (Chrome Pickle JSON header at offset 0)
            if len(head) >= 24 and struct.unpack_from("<I", head, 0)[0] == 4:
                header_size = struct.unpack_from("<I", head, 4)[0]
                if 12 <= header_size <= _MAX_ASAR_HEADER_BYTES and 8 + header_size <= file_size:
                    if 8 + header_size <= len(head):
                        asar_head = head
                    else:
                        fh.seek(0)
                        asar_head = fh.read(min(8 + header_size, 1024 * 1024))
                    if _parse_asar_header(asar_head, file_size=file_size) is not None:
                        return "electron_asar"

            # 3. Standalone .pyc
            if _parse_pyc_header(head) is not None:
                return "pyc"

            # 4. PyInstaller CArchive cookie (fast tail check first)
            tail_len = min(file_size, _DETECT_TAIL_BYTES)
            tail_offset = file_size - tail_len
            fh.seek(tail_offset)
            tail = fh.read(tail_len)
            if _PYI_COOKIE_MAGIC in tail:
                if file_size <= _MAX_READ_FULL_BYTES:
                    fh.seek(0)
                    full = fh.read()
                    if _find_pyi_cookie(full) is not None:
                        return "pyinstaller"
                else:
                    # Validate cookie header fields directly for very large executables
                    idx = tail.rfind(_PYI_COOKIE_MAGIC)
                    if idx + _PYI_COOKIE_V20_SIZE <= len(tail):
                        _, pkg_len, toc_pos, toc_len, _ = struct.unpack_from(">8sIIII", tail, idx)
                        if pkg_len > 0 and toc_len > 0 and toc_pos + toc_len <= pkg_len:
                            return "pyinstaller"

            # 5. Flutter Dart AOT / non-tail PyInstaller (bounded head/tail windows)
            if file_size <= _DETECT_WINDOW_BYTES * 2:
                fh.seek(0)
                buf = fh.read()
                if _PYI_COOKIE_MAGIC in buf and _find_pyi_cookie(buf) is not None:
                    return "pyinstaller"
                if _has_dart_snapshot_markers(buf):
                    return "flutter_dart_aot"
            else:
                fh.seek(0)
                front = fh.read(_DETECT_WINDOW_BYTES)
                if _has_dart_snapshot_markers(front):
                    return "flutter_dart_aot"
                fh.seek(file_size - _DETECT_WINDOW_BYTES)
                back = fh.read(_DETECT_WINDOW_BYTES)
                if _has_dart_snapshot_markers(back):
                    return "flutter_dart_aot"
    except OSError:
        return None

    return None


def inspect_app_bundle(
    path: Path,
    *,
    query: str | None = None,
    extract_dir: Path | None = None,
    max_entries: int = 200,
    max_extract: int = 20,
) -> AppBundleReport:
    """Inspect (and optionally extract entries from) a cross-platform app bundle or bytecode file."""
    p = Path(path)
    if not p.is_file():
        return AppBundleReport(
            detected=False,
            bundle_type="none",
            summary=[f"File not found: {p}"],
        )

    bundle_type = detect_app_bundle(p)
    if bundle_type is None:
        return AppBundleReport(detected=False, bundle_type="none")

    if bundle_type == "electron_asar":
        return _inspect_asar(
            p,
            query=query,
            extract_dir=extract_dir,
            max_entries=max_entries,
            max_extract=max_extract,
        )

    if bundle_type == "pyinstaller":
        pyi_data, base_offset = _read_pyinstaller_region(p)
        return _inspect_pyinstaller(
            pyi_data,
            base_offset=base_offset,
            query=query,
            extract_dir=extract_dir,
            max_entries=max_entries,
            max_extract=max_extract,
        )
    data = _read_bounded_file(p)
    if bundle_type == "pyc":
        return _inspect_pyc(data, query=query, max_entries=max_entries)
    if bundle_type == "hermes_hbc":
        return _inspect_hermes(data, query=query, max_entries=max_entries)
    if bundle_type == "flutter_dart_aot":
        return _inspect_flutter_dart_aot(data, query=query, max_entries=max_entries)

    return AppBundleReport(detected=False, bundle_type="none")
