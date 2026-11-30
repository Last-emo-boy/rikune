"""Pure-Python static parsers for .NET CLR metadata (BSJB) and Android DEX/APK."""

from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

_BSJB_MAGIC = b"BSJB"
_DEX_PREFIX = b"dex\n"
_ZIP_MAGIC = b"PK\x03\x04"

_MAX_APK_ENTRY_BYTES = 32 * 1024 * 1024
_MAX_DEX_STRING_BYTES = 4096
_DEX_CLASSES_RE = re.compile(r"^classes(\d*)\.dex$")
_KNOWN_CLR_STREAMS = frozenset({"#~", "#-", "#Strings", "#US", "#GUID", "#Blob"})

_DEX_PRIMITIVES: dict[str, str] = {
    "V": "void",
    "Z": "boolean",
    "B": "byte",
    "S": "short",
    "C": "char",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
}

_CODED_INDEX_TABLES: dict[str, tuple[int, tuple[int, ...]]] = {
    "TypeDefOrRef": (2, (0x02, 0x01, 0x1B)),
    "HasConstant": (2, (0x04, 0x08, 0x17)),
    "HasCustomAttribute": (
        5,
        (
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14,
            0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
        ),
    ),
    "HasFieldMarshal": (1, (0x04, 0x08)),
    "HasDeclSecurity": (2, (0x02, 0x06, 0x20)),
    "MemberRefParent": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "HasSemantics": (1, (0x14, 0x17)),
    "MethodDefOrRef": (1, (0x06, 0x0A)),
    "MemberForwarded": (1, (0x04, 0x06)),
    "CustomAttributeType": (3, (0x06, 0x0A)),
    "ResolutionScope": (2, (0x00, 0x1A, 0x23, 0x01)),
}


class DotNetMetadata(BaseModel):
    runtime_version: str
    streams: list[str] = Field(default_factory=list)
    assembly_name: str | None = None
    type_names: list[str] = Field(default_factory=list)
    user_strings: list[str] = Field(default_factory=list)
    string_heap_preview: list[str] = Field(default_factory=list)
    is_obfuscated_hint: bool = False


class DexMetadata(BaseModel):
    version: str
    string_count: int
    type_count: int
    method_count: int
    class_count: int
    classes: list[str] = Field(default_factory=list)
    strings_preview: list[str] = Field(default_factory=list)


class ApkMetadata(BaseModel):
    has_manifest: bool
    dex_files: list[str] = Field(default_factory=list)
    native_libs: list[str] = Field(default_factory=list)
    entry_count: int = 0
    dex_summaries: list[DexMetadata] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# .NET CLR Metadata (BSJB)
# ---------------------------------------------------------------------------


def _is_printable_text(text: str) -> bool:
    return bool(text) and all(ch.isprintable() or ch in "\t\r\n" for ch in text)


def _read_compressed_uint(buf: bytes, offset: int) -> tuple[int, int] | None:
    if offset >= len(buf):
        return None
    b0 = buf[offset]
    if (b0 & 0x80) == 0:
        return b0, 1
    if (b0 & 0xC0) == 0x80:
        if offset + 2 > len(buf):
            return None
        return ((b0 & 0x3F) << 8) | buf[offset + 1], 2
    if (b0 & 0xE0) == 0xC0:
        if offset + 4 > len(buf):
            return None
        val = (
            ((b0 & 0x1F) << 24)
            | (buf[offset + 1] << 16)
            | (buf[offset + 2] << 8)
            | buf[offset + 3]
        )
        return val, 4
    return None


def _read_cstr(heap: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(heap):
        return ""
    nul = heap.find(b"\x00", offset, min(len(heap), offset + 1024))
    if nul < 0:
        nul = min(len(heap), offset + 1024)
    return heap[offset:nul].decode("utf-8", errors="replace")


def _read_uint(buf: bytes, offset: int, size: int) -> int:
    if offset + size > len(buf):
        return 0
    if size == 2:
        return int(struct.unpack_from("<H", buf, offset)[0])
    return int(struct.unpack_from("<I", buf, offset)[0])


def _parse_us_heap(heap: bytes, max_user_strings: int) -> list[str]:
    results: list[str] = []
    seen: set[str] = set()
    pos = 1 if heap[:1] == b"\x00" else 0
    end = len(heap)
    while pos < end and len(results) < max_user_strings:
        decoded = _read_compressed_uint(heap, pos)
        if decoded is None:
            break
        length, prefix_len = decoded
        pos += prefix_len
        if length == 0:
            continue
        if pos + length > end:
            break
        raw = heap[pos : pos + (length & ~1)]
        pos += length
        if not raw:
            continue
        text = raw.decode("utf-16-le", errors="replace").rstrip("\x00")
        if text and text not in seen and _is_printable_text(text):
            seen.add(text)
            results.append(text)
    return results


def _parse_strings_heap_preview(heap: bytes, max_strings: int) -> list[str]:
    results: list[str] = []
    seen: set[str] = set()
    pos = 1 if heap[:1] == b"\x00" else 0
    end = len(heap)
    while pos < end and len(results) < max_strings:
        nul = heap.find(b"\x00", pos)
        if nul < 0:
            nul = end
        raw = heap[pos:nul]
        pos = nul + 1
        if len(raw) < 2:
            continue
        text = raw.decode("utf-8", errors="replace")
        if text == "<Module>" or text in seen:
            continue
        if _is_printable_text(text):
            seen.add(text)
            results.append(text)
    return results


def _clr_table_row_size(
    tid: int,
    rows: dict[int, int],
    str_sz: int,
    guid_sz: int,
    blob_sz: int,
) -> int | None:
    def idx(table_id: int) -> int:
        return 4 if rows.get(table_id, 0) >= 65536 else 2

    def ci(name: str) -> int:
        tag_bits, tables = _CODED_INDEX_TABLES[name]
        threshold = 1 << (16 - tag_bits)
        return 4 if any(rows.get(t, 0) >= threshold for t in tables) else 2

    sizes: dict[int, int] = {
        0x00: 2 + str_sz + 3 * guid_sz,
        0x01: ci("ResolutionScope") + 2 * str_sz,
        0x02: 4 + 2 * str_sz + ci("TypeDefOrRef") + idx(0x04) + idx(0x06),
        0x03: idx(0x04),
        0x04: 2 + str_sz + blob_sz,
        0x05: idx(0x06),
        0x06: 8 + str_sz + blob_sz + idx(0x08),
        0x07: idx(0x08),
        0x08: 4 + str_sz,
        0x09: idx(0x02) + ci("TypeDefOrRef"),
        0x0A: ci("MemberRefParent") + str_sz + blob_sz,
        0x0B: 2 + ci("HasConstant") + blob_sz,
        0x0C: ci("HasCustomAttribute") + ci("CustomAttributeType") + blob_sz,
        0x0D: ci("HasFieldMarshal") + blob_sz,
        0x0E: 2 + ci("HasDeclSecurity") + blob_sz,
        0x0F: 6 + idx(0x02),
        0x10: 4 + idx(0x04),
        0x11: blob_sz,
        0x12: idx(0x02) + idx(0x14),
        0x13: idx(0x14),
        0x14: 2 + str_sz + ci("TypeDefOrRef"),
        0x15: idx(0x02) + idx(0x17),
        0x16: idx(0x17),
        0x17: 2 + str_sz + blob_sz,
        0x18: 2 + idx(0x06) + ci("HasSemantics"),
        0x19: idx(0x02) + 2 * ci("MethodDefOrRef"),
        0x1A: str_sz,
        0x1B: blob_sz,
        0x1C: 2 + ci("MemberForwarded") + str_sz + idx(0x1A),
        0x1D: 4 + idx(0x04),
        0x1E: 8,
        0x1F: 4,
        0x20: 16 + blob_sz + 2 * str_sz,
    }
    return sizes.get(tid)


def _parse_tables_stream(
    stream: bytes,
    strings_heap: bytes,
    *,
    is_uncompressed: bool,
    max_types: int,
) -> tuple[str | None, list[str]]:
    if len(stream) < 24 or not strings_heap:
        return None, []
    _res, _maj, _min, heap_sizes, _res2, valid_mask, _sorted = struct.unpack_from(
        "<IBBBBQQ", stream, 0
    )
    str_sz = 4 if (heap_sizes & 0x01) else 2
    guid_sz = 4 if (heap_sizes & 0x02) else 2
    blob_sz = 4 if (heap_sizes & 0x04) else 2

    pos = 24
    rows: dict[int, int] = {}
    for tid in range(64):
        if (valid_mask >> tid) & 1:
            if pos + 4 > len(stream):
                return None, []
            count = int(struct.unpack_from("<I", stream, pos)[0])
            if count > 5_000_000:
                return None, []
            rows[tid] = count
            pos += 4

    if is_uncompressed and (heap_sizes & 0x40) and pos + 4 <= len(stream):
        pos += 4

    assembly_name: str | None = None
    module_name: str | None = None
    type_names: list[str] = []

    for tid in range(0x21):
        rc = rows.get(tid, 0)
        if rc == 0:
            continue
        row_size = _clr_table_row_size(tid, rows, str_sz, guid_sz, blob_sz)
        if row_size is None or pos + rc * row_size > len(stream):
            break

        if tid == 0x00 and module_name is None:
            name = _read_cstr(strings_heap, _read_uint(stream, pos + 2, str_sz))
            if name:
                module_name = name
        elif tid == 0x02:
            for i in range(min(rc, max_types)):
                off = pos + i * row_size
                tname = _read_cstr(strings_heap, _read_uint(stream, off + 4, str_sz))
                tns = _read_cstr(strings_heap, _read_uint(stream, off + 4 + str_sz, str_sz))
                if not tname or tname == "<Module>":
                    continue
                type_names.append(f"{tns}.{tname}" if tns else tname)
        elif tid == 0x20 and assembly_name is None:
            aname = _read_cstr(strings_heap, _read_uint(stream, pos + 16 + blob_sz, str_sz))
            if aname:
                assembly_name = aname

        pos += rc * row_size

    return assembly_name or module_name, type_names


def _detect_dotnet_obfuscation(type_names: list[str], strings_heap: bytes) -> bool:
    candidates = [t.rsplit(".", 1)[-1] for t in type_names if t]
    if not candidates and strings_heap:
        pos = 1 if strings_heap[:1] == b"\x00" else 0
        while pos < len(strings_heap) and len(candidates) < 200:
            nul = strings_heap.find(b"\x00", pos)
            if nul < 0:
                break
            if nul > pos:
                val = strings_heap[pos:nul].decode("utf-8", errors="replace")
                if val != "<Module>":
                    candidates.append(val)
            pos = nul + 1
    if not candidates:
        return False

    weird = sum(1 for c in candidates if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in c))
    one_char = [c for c in candidates if len(c) == 1]
    repeated_one_char = len(one_char) - len(set(one_char))
    if weird >= 3 and (weird / len(candidates) >= 0.25 or weird >= 5):
        return True
    return len(one_char) >= 4 and (
        len(one_char) / len(candidates) >= 0.3 or repeated_one_char >= 2
    )


def _try_parse_bsjb_at(
    data: bytes,
    base: int,
    *,
    max_types: int,
    max_user_strings: int,
    max_strings: int,
) -> DotNetMetadata | None:
    if base + 20 > len(data):
        return None
    _sig, _maj, _min, _res, ver_len = struct.unpack_from("<IHHII", data, base)
    if ver_len == 0 or ver_len > 256 or base + 20 + ver_len > len(data):
        return None
    ver_raw = data[base + 16 : base + 16 + ver_len].split(b"\x00", 1)[0]
    try:
        runtime_version = ver_raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not runtime_version or not all(0x20 <= ord(c) <= 0x7E for c in runtime_version):
        return None

    pos = base + 16 + ver_len
    _flags, num_streams = struct.unpack_from("<HH", data, pos)
    if num_streams == 0 or num_streams > 64:
        return None
    pos += 4

    stream_names: list[str] = []
    stream_slices: dict[str, bytes] = {}
    for _ in range(num_streams):
        if pos + 8 > len(data):
            return None
        s_off, s_size = struct.unpack_from("<II", data, pos)
        pos += 8
        nul = data.find(b"\x00", pos, min(len(data), pos + 32))
        if nul < 0:
            return None
        name = data[pos:nul].decode("ascii", errors="ignore")
        raw_name_len = (nul - pos) + 1
        pos += (raw_name_len + 3) & ~3
        if not name:
            return None
        stream_names.append(name)
        abs_start = base + s_off
        abs_end = abs_start + s_size
        if s_size > 0 and abs_start >= base and abs_end <= len(data):
            stream_slices[name] = data[abs_start:abs_end]

    if not any(n in _KNOWN_CLR_STREAMS for n in stream_names) or not stream_slices:
        return None

    strings_heap = stream_slices.get("#Strings", b"")
    us_heap = stream_slices.get("#US", b"")
    tables_stream = stream_slices.get("#~") or stream_slices.get("#-")
    is_uncompressed = "#~" not in stream_slices and "#-" in stream_slices

    assembly_name: str | None = None
    type_names: list[str] = []
    if tables_stream is not None:
        assembly_name, type_names = _parse_tables_stream(
            tables_stream, strings_heap, is_uncompressed=is_uncompressed, max_types=max_types
        )

    user_strings = _parse_us_heap(us_heap, max_user_strings) if us_heap else []
    string_preview = _parse_strings_heap_preview(strings_heap, max_strings) if strings_heap else []
    is_obfuscated = _detect_dotnet_obfuscation(type_names, strings_heap)

    return DotNetMetadata(
        runtime_version=runtime_version,
        streams=stream_names,
        assembly_name=assembly_name,
        type_names=type_names,
        user_strings=user_strings,
        string_heap_preview=string_preview,
        is_obfuscated_hint=is_obfuscated,
    )


def parse_dotnet_bytes(
    data: bytes,
    *,
    max_types: int = 200,
    max_user_strings: int = 100,
    max_strings: int = 100,
) -> DotNetMetadata | None:
    """Locate and parse a .NET CLR BSJB metadata root inside raw binary bytes."""
    search_from = 0
    for _ in range(16):
        idx = data.find(_BSJB_MAGIC, search_from)
        if idx < 0:
            return None
        parsed = _try_parse_bsjb_at(
            data,
            idx,
            max_types=max_types,
            max_user_strings=max_user_strings,
            max_strings=max_strings,
        )
        if parsed is not None:
            return parsed
        search_from = idx + 4
    return None


# ---------------------------------------------------------------------------
# Android DEX & APK
# ---------------------------------------------------------------------------


def _read_uleb128(data: bytes, offset: int) -> tuple[int, int] | None:
    result = 0
    shift = 0
    for i in range(5):
        if offset + i >= len(data):
            return None
        byte = data[offset + i]
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset + i + 1
        shift += 7
    return None


def _read_dex_string(
    data: bytes,
    string_ids_off: int,
    string_ids_size: int,
    index: int,
    endian: str,
) -> str | None:
    if index < 0 or index >= string_ids_size:
        return None
    str_data_off = int(struct.unpack_from(f"{endian}I", data, string_ids_off + index * 4)[0])
    if str_data_off <= 0 or str_data_off >= len(data):
        return None
    uleb = _read_uleb128(data, str_data_off)
    if uleb is None:
        return None
    _utf16_len, start = uleb
    nul = data.find(b"\x00", start, min(len(data), start + _MAX_DEX_STRING_BYTES))
    if nul < 0:
        return None
    raw = data[start:nul].replace(b"\xc0\x80", b"\x00")
    return raw.decode("utf-8", errors="replace")


def _format_dex_descriptor(desc: str) -> str:
    dims = 0
    while dims < len(desc) and desc[dims] == "[":
        dims += 1
    core = desc[dims:]
    if core.startswith("L") and core.endswith(";") and len(core) > 2:
        name = core[1:-1].replace("/", ".")
    elif core in _DEX_PRIMITIVES:
        name = _DEX_PRIMITIVES[core]
    else:
        name = desc
        dims = 0
    return f"{name}{'[]' * dims}"


def parse_dex_bytes(
    data: bytes,
    *,
    max_classes: int = 200,
    max_strings: int = 100,
) -> DexMetadata | None:
    """Parse Android DEX header, string table, type descriptors, and class defs."""
    if len(data) < 0x70 or data[:4] != _DEX_PREFIX or data[7:8] != b"\x00":
        return None
    try:
        version = data[4:7].decode("ascii")
    except UnicodeDecodeError:
        return None
    if not (version.isdigit() and 35 <= int(version) <= 41):
        return None

    endian_tag = int(struct.unpack_from("<I", data, 0x28)[0])
    if endian_tag == 0x12345678:
        endian = "<"
    elif endian_tag == 0x78563412:
        endian = ">"
    else:
        return None

    file_size, header_size = struct.unpack_from(f"{endian}II", data, 0x20)
    if header_size < 0x70 or header_size > len(data) or file_size < 0x70:
        return None

    (
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        _proto_size,
        _proto_off,
        _field_size,
        _field_off,
        method_ids_size,
        _method_ids_off,
        class_defs_size,
        class_defs_off,
    ) = struct.unpack_from(f"{endian}12I", data, 0x38)

    if string_ids_size > 0 and (
        string_ids_off < 0x70 or string_ids_off + string_ids_size * 4 > len(data)
    ):
        return None
    if type_ids_size > 0 and (
        type_ids_off < 0x70 or type_ids_off + type_ids_size * 4 > len(data)
    ):
        return None
    if class_defs_size > 0 and (
        class_defs_off < 0x70 or class_defs_off + class_defs_size * 32 > len(data)
    ):
        return None

    classes: list[str] = []
    for i in range(min(class_defs_size, max_classes)):
        class_idx = int(struct.unpack_from(f"{endian}I", data, class_defs_off + i * 32)[0])
        if class_idx >= type_ids_size:
            continue
        desc_idx = int(struct.unpack_from(f"{endian}I", data, type_ids_off + class_idx * 4)[0])
        desc = _read_dex_string(data, string_ids_off, string_ids_size, desc_idx, endian)
        if desc:
            classes.append(_format_dex_descriptor(desc))

    strings_preview: list[str] = []
    seen_strings: set[str] = set()
    scan_limit = min(string_ids_size, max(max_strings * 8, 2000))
    for idx in range(scan_limit):
        if len(strings_preview) >= max_strings:
            break
        val = _read_dex_string(data, string_ids_off, string_ids_size, idx, endian)
        if val and val not in seen_strings and _is_printable_text(val):
            seen_strings.add(val)
            strings_preview.append(val)

    return DexMetadata(
        version=version,
        string_count=string_ids_size,
        type_count=type_ids_size,
        method_count=method_ids_size,
        class_count=class_defs_size,
        classes=classes,
        strings_preview=strings_preview,
    )


def _dex_sort_key(name: str) -> tuple[int, str]:
    m = _DEX_CLASSES_RE.match(name)
    if m is None:
        return (10_000, name)
    num = int(m.group(1)) if m.group(1) else 1
    return (num, name)


def parse_apk_bytes(data: bytes, *, max_dex: int = 4) -> ApkMetadata | None:
    """Safely inspect an Android APK archive and summarize its embedded DEX files."""
    if len(data) < 4 or data[:4] != _ZIP_MAGIC:
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            names = [info.filename for info in infos]
            has_manifest = "AndroidManifest.xml" in names
            dex_infos = sorted(
                (info for info in infos if _DEX_CLASSES_RE.match(info.filename)),
                key=lambda info: _dex_sort_key(info.filename),
            )
            if not has_manifest and not dex_infos:
                return None

            native_libs = sorted(
                n for n in names if n.startswith("lib/") and n.endswith(".so")
            )
            dex_summaries: list[DexMetadata] = []
            for info in dex_infos[:max_dex]:
                if info.file_size > _MAX_APK_ENTRY_BYTES:
                    continue
                with zf.open(info, "r") as fh:
                    raw = fh.read(_MAX_APK_ENTRY_BYTES + 1)
                if len(raw) > _MAX_APK_ENTRY_BYTES:
                    continue
                parsed_dex = parse_dex_bytes(raw)
                if parsed_dex is not None:
                    dex_summaries.append(parsed_dex)

            return ApkMetadata(
                has_manifest=has_manifest,
                dex_files=[info.filename for info in dex_infos],
                native_libs=native_libs,
                entry_count=len(infos),
                dex_summaries=dex_summaries,
            )
    except (zipfile.BadZipFile, OSError, ValueError, struct.error, zlib.error, RuntimeError):
        return None


# ---------------------------------------------------------------------------
# Unified entry point
# ---------------------------------------------------------------------------


def inspect_managed_binary(path: Path) -> dict[str, Any]:
    """Inspect a binary for .NET CLR, Android DEX, or APK managed metadata."""
    try:
        data = path.read_bytes()
    except OSError:
        return {}
    if not data:
        return {}

    if data[:4] == _DEX_PREFIX:
        dex = parse_dex_bytes(data)
        if dex is not None:
            return {"dex": dex.model_dump()}

    if data[:4] == _ZIP_MAGIC:
        apk = parse_apk_bytes(data)
        if apk is not None:
            return {"apk": apk.model_dump()}

    dotnet = parse_dotnet_bytes(data)
    if dotnet is not None:
        return {"dotnet": dotnet.model_dump()}

    return {}
