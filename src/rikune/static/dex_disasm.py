"""Pure-Python Dalvik DEX class/method indexer, bytecode disassembler, and APK helpers."""

from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

_DEX_PREFIX = b"dex\n"
_MAX_DEX_STRING_BYTES = 8192
_MAX_APK_ENTRY_BYTES = 64 * 1024 * 1024

_ACCESS_FLAG_NAMES: tuple[tuple[int, str], ...] = (
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0040, "bridge"),
    (0x0080, "varargs"),
    (0x0100, "native"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x0800, "strictfp"),
    (0x1000, "synthetic"),
    (0x10000, "constructor"),
    (0x20000, "declared_synchronized"),
)

# Opcode table: opcode -> (mnemonic, format, ref_kind)
# ref_kind is one of: None, "string", "type", "field", "method"
_DALVIK_OPCODES: dict[int, tuple[str, str, str | None]] = {
    0x00: ("nop", "10x", None),
    0x01: ("move", "12x", None),
    0x02: ("move/from16", "22x", None),
    0x03: ("move/16", "32x", None),
    0x04: ("move-wide", "12x", None),
    0x05: ("move-wide/from16", "22x", None),
    0x06: ("move-wide/16", "32x", None),
    0x07: ("move-object", "12x", None),
    0x08: ("move-object/from16", "22x", None),
    0x09: ("move-object/16", "32x", None),
    0x0A: ("move-result", "11x", None),
    0x0B: ("move-result-wide", "11x", None),
    0x0C: ("move-result-object", "11x", None),
    0x0D: ("move-exception", "11x", None),
    0x0E: ("return-void", "10x", None),
    0x0F: ("return", "11x", None),
    0x10: ("return-wide", "11x", None),
    0x11: ("return-object", "11x", None),
    0x12: ("const/4", "11n", None),
    0x13: ("const/16", "21s", None),
    0x14: ("const", "31i", None),
    0x15: ("const/high16", "21h", None),
    0x16: ("const-wide/16", "21s", None),
    0x17: ("const-wide/32", "31i", None),
    0x18: ("const-wide", "51l", None),
    0x19: ("const-wide/high16", "21h", None),
    0x1A: ("const-string", "21c", "string"),
    0x1B: ("const-string/jumbo", "31c", "string"),
    0x1C: ("const-class", "21c", "type"),
    0x1D: ("monitor-enter", "11x", None),
    0x1E: ("monitor-exit", "11x", None),
    0x1F: ("check-cast", "21c", "type"),
    0x20: ("instance-of", "22c", "type"),
    0x21: ("array-length", "12x", None),
    0x22: ("new-instance", "21c", "type"),
    0x23: ("new-array", "22c", "type"),
    0x24: ("filled-new-array", "35c", "type"),
    0x25: ("filled-new-array/range", "3rc", "type"),
    0x26: ("fill-array-data", "31t", None),
    0x27: ("throw", "11x", None),
    0x28: ("goto", "10t", None),
    0x29: ("goto/16", "20t", None),
    0x2A: ("goto/32", "30t", None),
    0x2B: ("packed-switch", "31t", None),
    0x2C: ("sparse-switch", "31t", None),
    0x2D: ("cmpl-float", "23x", None),
    0x2E: ("cmpg-float", "23x", None),
    0x2F: ("cmpl-double", "23x", None),
    0x30: ("cmpg-double", "23x", None),
    0x31: ("cmp-long", "23x", None),
    0x32: ("if-eq", "22t", None),
    0x33: ("if-ne", "22t", None),
    0x34: ("if-lt", "22t", None),
    0x35: ("if-ge", "22t", None),
    0x36: ("if-gt", "22t", None),
    0x37: ("if-le", "22t", None),
    0x38: ("if-eqz", "21t", None),
    0x39: ("if-nez", "21t", None),
    0x3A: ("if-ltz", "21t", None),
    0x3B: ("if-gez", "21t", None),
    0x3C: ("if-gtz", "21t", None),
    0x3D: ("if-lez", "21t", None),
    0x44: ("aget", "23x", None),
    0x45: ("aget-wide", "23x", None),
    0x46: ("aget-object", "23x", None),
    0x47: ("aget-boolean", "23x", None),
    0x48: ("aget-byte", "23x", None),
    0x49: ("aget-char", "23x", None),
    0x4A: ("aget-short", "23x", None),
    0x4B: ("aput", "23x", None),
    0x4C: ("aput-wide", "23x", None),
    0x4D: ("aput-object", "23x", None),
    0x4E: ("aput-boolean", "23x", None),
    0x4F: ("aput-byte", "23x", None),
    0x50: ("aput-char", "23x", None),
    0x51: ("aput-short", "23x", None),
    0x52: ("iget", "22c", "field"),
    0x53: ("iget-wide", "22c", "field"),
    0x54: ("iget-object", "22c", "field"),
    0x55: ("iget-boolean", "22c", "field"),
    0x56: ("iget-byte", "22c", "field"),
    0x57: ("iget-char", "22c", "field"),
    0x58: ("iget-short", "22c", "field"),
    0x59: ("iput", "22c", "field"),
    0x5A: ("iput-wide", "22c", "field"),
    0x5B: ("iput-object", "22c", "field"),
    0x5C: ("iput-boolean", "22c", "field"),
    0x5D: ("iput-byte", "22c", "field"),
    0x5E: ("iput-char", "22c", "field"),
    0x5F: ("iput-short", "22c", "field"),
    0x60: ("sget", "21c", "field"),
    0x61: ("sget-wide", "21c", "field"),
    0x62: ("sget-object", "21c", "field"),
    0x63: ("sget-boolean", "21c", "field"),
    0x64: ("sget-byte", "21c", "field"),
    0x65: ("sget-char", "21c", "field"),
    0x66: ("sget-short", "21c", "field"),
    0x67: ("sput", "21c", "field"),
    0x68: ("sput-wide", "21c", "field"),
    0x69: ("sput-object", "21c", "field"),
    0x6A: ("sput-boolean", "21c", "field"),
    0x6B: ("sput-byte", "21c", "field"),
    0x6C: ("sput-char", "21c", "field"),
    0x6D: ("sput-short", "21c", "field"),
    0x6E: ("invoke-virtual", "35c", "method"),
    0x6F: ("invoke-super", "35c", "method"),
    0x70: ("invoke-direct", "35c", "method"),
    0x71: ("invoke-static", "35c", "method"),
    0x72: ("invoke-interface", "35c", "method"),
    0x74: ("invoke-virtual/range", "3rc", "method"),
    0x75: ("invoke-super/range", "3rc", "method"),
    0x76: ("invoke-direct/range", "3rc", "method"),
    0x77: ("invoke-static/range", "3rc", "method"),
    0x78: ("invoke-interface/range", "3rc", "method"),
    0x7B: ("neg-int", "12x", None),
    0x7C: ("not-int", "12x", None),
    0x7D: ("neg-long", "12x", None),
    0x7E: ("not-long", "12x", None),
    0x7F: ("neg-float", "12x", None),
    0x80: ("neg-double", "12x", None),
    0x81: ("int-to-long", "12x", None),
    0x82: ("int-to-float", "12x", None),
    0x83: ("int-to-double", "12x", None),
    0x84: ("long-to-int", "12x", None),
    0x85: ("long-to-float", "12x", None),
    0x86: ("long-to-double", "12x", None),
    0x87: ("float-to-int", "12x", None),
    0x88: ("float-to-long", "12x", None),
    0x89: ("float-to-double", "12x", None),
    0x8A: ("double-to-int", "12x", None),
    0x8B: ("double-to-long", "12x", None),
    0x8C: ("double-to-float", "12x", None),
    0x8D: ("int-to-byte", "12x", None),
    0x8E: ("int-to-char", "12x", None),
    0x8F: ("int-to-short", "12x", None),
    0x90: ("add-int", "23x", None),
    0x91: ("sub-int", "23x", None),
    0x92: ("mul-int", "23x", None),
    0x93: ("div-int", "23x", None),
    0x94: ("rem-int", "23x", None),
    0x95: ("and-int", "23x", None),
    0x96: ("or-int", "23x", None),
    0x97: ("xor-int", "23x", None),
    0x98: ("shl-int", "23x", None),
    0x99: ("shr-int", "23x", None),
    0x9A: ("ushr-int", "23x", None),
    0x9B: ("add-long", "23x", None),
    0x9C: ("sub-long", "23x", None),
    0x9D: ("mul-long", "23x", None),
    0x9E: ("div-long", "23x", None),
    0x9F: ("rem-long", "23x", None),
    0xA0: ("and-long", "23x", None),
    0xA1: ("or-long", "23x", None),
    0xA2: ("xor-long", "23x", None),
    0xA3: ("shl-long", "23x", None),
    0xA4: ("shr-long", "23x", None),
    0xA5: ("ushr-long", "23x", None),
    0xA6: ("add-float", "23x", None),
    0xA7: ("sub-float", "23x", None),
    0xA8: ("mul-float", "23x", None),
    0xA9: ("div-float", "23x", None),
    0xAA: ("rem-float", "23x", None),
    0xAB: ("add-double", "23x", None),
    0xAC: ("sub-double", "23x", None),
    0xAD: ("mul-double", "23x", None),
    0xAE: ("div-double", "23x", None),
    0xAF: ("rem-double", "23x", None),
    0xB0: ("add-int/2addr", "12x", None),
    0xB1: ("sub-int/2addr", "12x", None),
    0xB2: ("mul-int/2addr", "12x", None),
    0xB3: ("div-int/2addr", "12x", None),
    0xB4: ("rem-int/2addr", "12x", None),
    0xB5: ("and-int/2addr", "12x", None),
    0xB6: ("or-int/2addr", "12x", None),
    0xB7: ("xor-int/2addr", "12x", None),
    0xB8: ("shl-int/2addr", "12x", None),
    0xB9: ("shr-int/2addr", "12x", None),
    0xBA: ("ushr-int/2addr", "12x", None),
    0xBB: ("add-long/2addr", "12x", None),
    0xBC: ("sub-long/2addr", "12x", None),
    0xBD: ("mul-long/2addr", "12x", None),
    0xBE: ("div-long/2addr", "12x", None),
    0xBF: ("rem-long/2addr", "12x", None),
    0xC0: ("and-long/2addr", "12x", None),
    0xC1: ("or-long/2addr", "12x", None),
    0xC2: ("xor-long/2addr", "12x", None),
    0xC3: ("shl-long/2addr", "12x", None),
    0xC4: ("shr-long/2addr", "12x", None),
    0xC5: ("ushr-long/2addr", "12x", None),
    0xC6: ("add-float/2addr", "12x", None),
    0xC7: ("sub-float/2addr", "12x", None),
    0xC8: ("mul-float/2addr", "12x", None),
    0xC9: ("div-float/2addr", "12x", None),
    0xCA: ("rem-float/2addr", "12x", None),
    0xCB: ("add-double/2addr", "12x", None),
    0xCC: ("sub-double/2addr", "12x", None),
    0xCD: ("mul-double/2addr", "12x", None),
    0xCE: ("div-double/2addr", "12x", None),
    0xCF: ("rem-double/2addr", "12x", None),
    0xD0: ("add-int/lit16", "22s", None),
    0xD1: ("rsub-int", "22s", None),
    0xD2: ("mul-int/lit16", "22s", None),
    0xD3: ("div-int/lit16", "22s", None),
    0xD4: ("rem-int/lit16", "22s", None),
    0xD5: ("and-int/lit16", "22s", None),
    0xD6: ("or-int/lit16", "22s", None),
    0xD7: ("xor-int/lit16", "22s", None),
    0xD8: ("add-int/lit8", "22b", None),
    0xD9: ("rsub-int/lit8", "22b", None),
    0xDA: ("mul-int/lit8", "22b", None),
    0xDB: ("div-int/lit8", "22b", None),
    0xDC: ("rem-int/lit8", "22b", None),
    0xDD: ("and-int/lit8", "22b", None),
    0xDE: ("or-int/lit8", "22b", None),
    0xDF: ("xor-int/lit8", "22b", None),
    0xE0: ("shl-int/lit8", "22b", None),
    0xE1: ("shr-int/lit8", "22b", None),
    0xE2: ("ushr-int/lit8", "22b", None),
}


class DexMethodSummary(BaseModel):
    class_name: str
    method_name: str
    descriptor: str
    access_flags: list[str] = Field(default_factory=list)
    code_offset: int
    insns_size: int


class DexDisasmInstruction(BaseModel):
    offset: int
    opcode: int
    mnemonic: str
    operands: str
    comment: str | None = None


class DexMethodDisasm(BaseModel):
    class_name: str
    method_name: str
    descriptor: str
    registers_size: int
    ins_size: int
    outs_size: int
    instructions: list[DexDisasmInstruction] = Field(default_factory=list)


@dataclass
class _DexIndex:
    data: bytes
    endian: str
    string_ids_size: int
    string_ids_off: int
    type_ids_size: int
    type_ids_off: int
    proto_ids_size: int
    proto_ids_off: int
    field_ids_size: int
    field_ids_off: int
    method_ids_size: int
    method_ids_off: int
    class_defs_size: int
    class_defs_off: int
    _string_cache: dict[int, str]
    _type_cache: dict[int, str]
    _proto_cache: dict[int, str]

    def get_string(self, idx: int) -> str:
        cached = self._string_cache.get(idx)
        if cached is not None:
            return cached
        if idx < 0 or idx >= self.string_ids_size:
            return f"string@{idx}"
        str_off = int(
            struct.unpack_from(f"{self.endian}I", self.data, self.string_ids_off + idx * 4)[0]
        )
        if str_off <= 0 or str_off >= len(self.data):
            return f"string@{idx}"
        uleb = _read_uleb128(self.data, str_off)
        if uleb is None:
            return f"string@{idx}"
        _utf16_len, start = uleb
        nul = self.data.find(b"\x00", start, min(len(self.data), start + _MAX_DEX_STRING_BYTES))
        if nul < 0:
            nul = min(len(self.data), start + _MAX_DEX_STRING_BYTES)
        raw = self.data[start:nul].replace(b"\xc0\x80", b"\x00")
        val = raw.decode("utf-8", errors="replace")
        self._string_cache[idx] = val
        return val

    def get_type_descriptor(self, idx: int) -> str:
        cached = self._type_cache.get(idx)
        if cached is not None:
            return cached
        if idx < 0 or idx >= self.type_ids_size:
            return f"type@{idx}"
        desc_idx = int(
            struct.unpack_from(f"{self.endian}I", self.data, self.type_ids_off + idx * 4)[0]
        )
        desc = self.get_string(desc_idx)
        self._type_cache[idx] = desc
        return desc

    def get_proto_descriptor(self, idx: int) -> str:
        cached = self._proto_cache.get(idx)
        if cached is not None:
            return cached
        if idx < 0 or idx >= self.proto_ids_size:
            return f"()proto@{idx}"
        off = self.proto_ids_off + idx * 12
        _shorty_idx, ret_type_idx, params_off = struct.unpack_from(f"{self.endian}III", self.data, off)
        params: list[str] = []
        if params_off > 0 and params_off + 4 <= len(self.data):
            param_count = int(struct.unpack_from(f"{self.endian}I", self.data, params_off)[0])
            if param_count <= 255 and params_off + 4 + param_count * 2 <= len(self.data):
                for i in range(param_count):
                    t_idx = int(
                        struct.unpack_from(f"{self.endian}H", self.data, params_off + 4 + i * 2)[0]
                    )
                    params.append(self.get_type_descriptor(t_idx))
        ret_desc = self.get_type_descriptor(ret_type_idx)
        desc = f"({''.join(params)}){ret_desc}"
        self._proto_cache[idx] = desc
        return desc

    def resolve_field(self, idx: int) -> str:
        if idx < 0 or idx >= self.field_ids_size:
            return f"field@{idx}"
        off = self.field_ids_off + idx * 8
        class_idx, type_idx, name_idx = struct.unpack_from(f"{self.endian}HHI", self.data, off)
        cls_name = _format_class_name(self.get_type_descriptor(class_idx))
        field_name = self.get_string(name_idx)
        field_type = self.get_type_descriptor(type_idx)
        return f"{cls_name}->{field_name}:{field_type}"

    def resolve_method_parts(self, idx: int) -> tuple[str, str, str, str]:
        """Return (formatted_class_name, raw_class_desc, method_name, proto_descriptor)."""
        if idx < 0 or idx >= self.method_ids_size:
            return f"method@{idx}", f"method@{idx}", f"method_{idx}", "()V"
        off = self.method_ids_off + idx * 8
        class_idx, proto_idx, name_idx = struct.unpack_from(f"{self.endian}HHI", self.data, off)
        raw_desc = self.get_type_descriptor(class_idx)
        cls_name = _format_class_name(raw_desc)
        method_name = self.get_string(name_idx)
        proto_desc = self.get_proto_descriptor(proto_idx)
        return cls_name, raw_desc, method_name, proto_desc

    def resolve_method(self, idx: int) -> str:
        cls_name, _raw_desc, method_name, proto_desc = self.resolve_method_parts(idx)
        return f"{cls_name}->{method_name}{proto_desc}"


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


def _format_class_name(desc: str) -> str:
    if desc.startswith("L") and desc.endswith(";") and len(desc) > 2:
        return desc[1:-1].replace("/", ".")
    return desc


def _decode_access_flags(flags: int) -> list[str]:
    return [name for mask, name in _ACCESS_FLAG_NAMES if flags & mask]


def _signed4(val: int) -> int:
    val &= 0xF
    return val - 16 if val >= 8 else val


def _signed8(val: int) -> int:
    val &= 0xFF
    return val - 256 if val >= 128 else val


def _signed16(val: int) -> int:
    val &= 0xFFFF
    return val - 65536 if val >= 32768 else val


def _signed32(val: int) -> int:
    val &= 0xFFFFFFFF
    return val - 0x100000000 if val >= 0x80000000 else val


def _signed64(val: int) -> int:
    val &= 0xFFFFFFFFFFFFFFFF
    return val - 0x10000000000000000 if val >= 0x8000000000000000 else val


def _escape_str(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _parse_dex_index(data: bytes) -> _DexIndex:
    if len(data) < 0x70 or data[:4] != _DEX_PREFIX or data[7:8] != b"\x00":
        raise ValueError("Invalid DEX header magic")
    try:
        version = data[4:7].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid DEX version bytes") from exc
    if not (version.isdigit() and 35 <= int(version) <= 41):
        raise ValueError(f"Unsupported DEX version: {version}")

    endian_tag = int(struct.unpack_from("<I", data, 0x28)[0])
    if endian_tag == 0x12345678:
        endian = "<"
    elif endian_tag == 0x78563412:
        endian = ">"
    else:
        raise ValueError(f"Invalid DEX endian tag: 0x{endian_tag:08x}")

    file_size, header_size = struct.unpack_from(f"{endian}II", data, 0x20)
    if header_size < 0x70 or header_size > len(data) or file_size < 0x70:
        raise ValueError("Invalid DEX header/file size")

    (
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
    ) = struct.unpack_from(f"{endian}12I", data, 0x38)

    table_checks = (
        ("string_ids", string_ids_size, string_ids_off, 4),
        ("type_ids", type_ids_size, type_ids_off, 4),
        ("proto_ids", proto_ids_size, proto_ids_off, 12),
        ("field_ids", field_ids_size, field_ids_off, 8),
        ("method_ids", method_ids_size, method_ids_off, 8),
        ("class_defs", class_defs_size, class_defs_off, 32),
    )
    for name, count, off, elem_size in table_checks:
        if count > 0 and (off < 0x70 or off + count * elem_size > len(data)):
            raise ValueError(f"DEX {name} table out of bounds")

    return _DexIndex(
        data=data,
        endian=endian,
        string_ids_size=string_ids_size,
        string_ids_off=string_ids_off,
        type_ids_size=type_ids_size,
        type_ids_off=type_ids_off,
        proto_ids_size=proto_ids_size,
        proto_ids_off=proto_ids_off,
        field_ids_size=field_ids_size,
        field_ids_off=field_ids_off,
        method_ids_size=method_ids_size,
        method_ids_off=method_ids_off,
        class_defs_size=class_defs_size,
        class_defs_off=class_defs_off,
        _string_cache={},
        _type_cache={},
        _proto_cache={},
    )


def _iter_dex_methods(dex: _DexIndex) -> list[tuple[DexMethodSummary, str]]:
    """Return list of (DexMethodSummary, raw_class_descriptor) from class_defs."""
    results: list[tuple[DexMethodSummary, str]] = []
    data = dex.data
    endian = dex.endian

    for i in range(dex.class_defs_size):
        cdef_off = dex.class_defs_off + i * 32
        class_idx = int(struct.unpack_from(f"{endian}I", data, cdef_off)[0])
        class_data_off = int(struct.unpack_from(f"{endian}I", data, cdef_off + 24)[0])
        if class_data_off == 0 or class_data_off >= len(data):
            continue

        pos = class_data_off
        counts: list[int] = []
        valid = True
        for _ in range(4):
            uleb = _read_uleb128(data, pos)
            if uleb is None:
                valid = False
                break
            val, pos = uleb
            counts.append(val)
        if not valid:
            continue

        static_fields_sz, instance_fields_sz, direct_methods_sz, virtual_methods_sz = counts

        # Skip encoded_field entries (each has 2 ULEB128 values: field_idx_diff, access_flags)
        for _ in range(static_fields_sz + instance_fields_sz):
            u1 = _read_uleb128(data, pos)
            if u1 is None:
                valid = False
                break
            pos = u1[1]
            u2 = _read_uleb128(data, pos)
            if u2 is None:
                valid = False
                break
            pos = u2[1]
        if not valid:
            continue

        fallback_raw_desc = dex.get_type_descriptor(class_idx)

        for method_group_count in (direct_methods_sz, virtual_methods_sz):
            method_idx = 0
            for _ in range(method_group_count):
                u_diff = _read_uleb128(data, pos)
                if u_diff is None:
                    valid = False
                    break
                diff, pos = u_diff
                u_flags = _read_uleb128(data, pos)
                if u_flags is None:
                    valid = False
                    break
                acc_flags, pos = u_flags
                u_code = _read_uleb128(data, pos)
                if u_code is None:
                    valid = False
                    break
                code_off, pos = u_code

                method_idx += diff
                cls_name, raw_desc, method_name, proto_desc = dex.resolve_method_parts(method_idx)
                if not raw_desc or raw_desc.startswith("method@"):
                    raw_desc = fallback_raw_desc
                    cls_name = _format_class_name(raw_desc)

                insns_size = 0
                if code_off > 0 and code_off + 16 <= len(data):
                    insns_size = int(struct.unpack_from(f"{endian}I", data, code_off + 12)[0])

                summary = DexMethodSummary(
                    class_name=cls_name,
                    method_name=method_name,
                    descriptor=proto_desc,
                    access_flags=_decode_access_flags(acc_flags),
                    code_offset=code_off,
                    insns_size=insns_size,
                )
                results.append((summary, raw_desc))
            if not valid:
                break

    return results


def list_dex_methods(
    data: bytes,
    *,
    query: str | None = None,
    limit: int = 200,
) -> list[DexMethodSummary]:
    """Index all defined methods in a DEX binary, optionally filtered by query."""
    dex = _parse_dex_index(data)
    all_methods = _iter_dex_methods(dex)
    q = query.strip().lower() if query else ""

    out: list[DexMethodSummary] = []
    for summary, raw_desc in all_methods:
        if q:
            haystack = (
                f"{summary.class_name}->{summary.method_name}{summary.descriptor} "
                f"{raw_desc}->{summary.method_name}"
            ).lower()
            if q not in haystack:
                continue
        out.append(summary)
        if limit > 0 and len(out) >= limit:
            break
    return out


def _resolve_ref(dex: _DexIndex, ref_kind: str | None, idx: int) -> tuple[str, str | None]:
    if ref_kind == "string":
        text = dex.get_string(idx)
        return f'"{_escape_str(text)}"', text
    if ref_kind == "type":
        desc = dex.get_type_descriptor(idx)
        return desc, _format_class_name(desc)
    if ref_kind == "field":
        resolved = dex.resolve_field(idx)
        return resolved, resolved
    if ref_kind == "method":
        resolved = dex.resolve_method(idx)
        return resolved, resolved
    return f"#{idx}", None


def _disassemble_code_units(
    dex: _DexIndex,
    units: list[int],
    *,
    max_instructions: int,
) -> list[DexDisasmInstruction]:
    insns: list[DexDisasmInstruction] = []
    n = len(units)
    pc = 0

    while pc < n and len(insns) < max_instructions:
        u0 = units[pc]
        op = u0 & 0xFF

        # Handle Dalvik pseudo-instruction payload tables encoded with opcode 0x00
        if u0 == 0x0100 and pc + 1 < n:
            size = units[pc + 1]
            width = min(n - pc, size * 2 + 4)
            insns.append(
                DexDisasmInstruction(
                    offset=pc,
                    opcode=op,
                    mnemonic="packed-switch-payload",
                    operands=f"entries={size}",
                )
            )
            pc += max(width, 1)
            continue
        if u0 == 0x0200 and pc + 1 < n:
            size = units[pc + 1]
            width = min(n - pc, size * 4 + 2)
            insns.append(
                DexDisasmInstruction(
                    offset=pc,
                    opcode=op,
                    mnemonic="sparse-switch-payload",
                    operands=f"entries={size}",
                )
            )
            pc += max(width, 1)
            continue
        if u0 == 0x0300 and pc + 3 < n:
            elem_width = units[pc + 1]
            elem_count = units[pc + 2] | (units[pc + 3] << 16)
            width = min(n - pc, (elem_count * elem_width + 1) // 2 + 4)
            insns.append(
                DexDisasmInstruction(
                    offset=pc,
                    opcode=op,
                    mnemonic="fill-array-data-payload",
                    operands=f"width={elem_width}, count={elem_count}",
                )
            )
            pc += max(width, 1)
            continue

        spec = _DALVIK_OPCODES.get(op)
        if spec is None:
            insns.append(
                DexDisasmInstruction(
                    offset=pc,
                    opcode=op,
                    mnemonic=f"unknown_0x{op:02x}",
                    operands=f"0x{u0:04x}",
                )
            )
            pc += 1
            continue

        mnemonic, fmt, ref_kind = spec
        operands = ""
        comment: str | None = None
        width = 1

        if fmt == "10x":
            width = 1
        elif fmt == "11n":
            width = 1
            va = (u0 >> 8) & 0xF
            lit = _signed4((u0 >> 12) & 0xF)
            operands = f"v{va}, #{lit}"
        elif fmt == "11x":
            width = 1
            va = (u0 >> 8) & 0xFF
            operands = f"v{va}"
        elif fmt == "12x":
            width = 1
            va = (u0 >> 8) & 0xF
            vb = (u0 >> 12) & 0xF
            operands = f"v{va}, v{vb}"
        elif fmt == "10t":
            width = 1
            delta = _signed8((u0 >> 8) & 0xFF)
            target = pc + delta
            operands = f"0x{target:04x}"
            comment = f"rel {delta:+d}"
        elif fmt == "20t":
            width = 2
            if pc + 1 >= n:
                break
            delta = _signed16(units[pc + 1])
            target = pc + delta
            operands = f"0x{target:04x}"
            comment = f"rel {delta:+d}"
        elif fmt == "21c":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xFF
            ref_idx = units[pc + 1]
            ref_text, comment = _resolve_ref(dex, ref_kind, ref_idx)
            operands = f"v{va}, {ref_text}"
        elif fmt == "21s":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xFF
            lit = _signed16(units[pc + 1])
            operands = f"v{va}, #{lit}"
        elif fmt == "21h":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xFF
            shift = 48 if op == 0x19 else 16
            lit = units[pc + 1] << shift
            operands = f"v{va}, #0x{lit:x}"
        elif fmt == "21t":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xFF
            delta = _signed16(units[pc + 1])
            target = pc + delta
            operands = f"v{va}, 0x{target:04x}"
            comment = f"rel {delta:+d}"
        elif fmt == "22x":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xFF
            vb = units[pc + 1]
            operands = f"v{va}, v{vb}"
        elif fmt == "22t":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xF
            vb = (u0 >> 12) & 0xF
            delta = _signed16(units[pc + 1])
            target = pc + delta
            operands = f"v{va}, v{vb}, 0x{target:04x}"
            comment = f"rel {delta:+d}"
        elif fmt == "22b":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xFF
            vb = units[pc + 1] & 0xFF
            lit = _signed8((units[pc + 1] >> 8) & 0xFF)
            operands = f"v{va}, v{vb}, #{lit}"
        elif fmt == "22s":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xF
            vb = (u0 >> 12) & 0xF
            lit = _signed16(units[pc + 1])
            operands = f"v{va}, v{vb}, #{lit}"
        elif fmt == "22c":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xF
            vb = (u0 >> 12) & 0xF
            ref_idx = units[pc + 1]
            ref_text, comment = _resolve_ref(dex, ref_kind, ref_idx)
            operands = f"v{va}, v{vb}, {ref_text}"
        elif fmt == "23x":
            width = 2
            if pc + 1 >= n:
                break
            va = (u0 >> 8) & 0xFF
            vb = units[pc + 1] & 0xFF
            vc = (units[pc + 1] >> 8) & 0xFF
            operands = f"v{va}, v{vb}, v{vc}"
        elif fmt == "30t":
            width = 3
            if pc + 2 >= n:
                break
            delta = _signed32(units[pc + 1] | (units[pc + 2] << 16))
            target = pc + delta
            operands = f"0x{target:04x}"
            comment = f"rel {delta:+d}"
        elif fmt == "32x":
            width = 3
            if pc + 2 >= n:
                break
            operands = f"v{units[pc + 1]}, v{units[pc + 2]}"
        elif fmt == "31i":
            width = 3
            if pc + 2 >= n:
                break
            va = (u0 >> 8) & 0xFF
            lit = _signed32(units[pc + 1] | (units[pc + 2] << 16))
            operands = f"v{va}, #{lit}"
        elif fmt == "31t":
            width = 3
            if pc + 2 >= n:
                break
            va = (u0 >> 8) & 0xFF
            delta = _signed32(units[pc + 1] | (units[pc + 2] << 16))
            target = pc + delta
            operands = f"v{va}, 0x{target:04x}"
            comment = f"rel {delta:+d}"
        elif fmt == "31c":
            width = 3
            if pc + 2 >= n:
                break
            va = (u0 >> 8) & 0xFF
            ref_idx = units[pc + 1] | (units[pc + 2] << 16)
            ref_text, comment = _resolve_ref(dex, ref_kind, ref_idx)
            operands = f"v{va}, {ref_text}"
        elif fmt == "35c":
            width = 3
            if pc + 2 >= n:
                break
            arg_count = (u0 >> 12) & 0xF
            vg = (u0 >> 8) & 0xF
            ref_idx = units[pc + 1]
            u2 = units[pc + 2]
            regs = [
                u2 & 0xF,
                (u2 >> 4) & 0xF,
                (u2 >> 8) & 0xF,
                (u2 >> 12) & 0xF,
                vg,
            ][: min(arg_count, 5)]
            reg_list = ", ".join(f"v{r}" for r in regs)
            ref_text, comment = _resolve_ref(dex, ref_kind, ref_idx)
            operands = f"{{{reg_list}}}, {ref_text}"
        elif fmt == "3rc":
            width = 3
            if pc + 2 >= n:
                break
            arg_count = (u0 >> 8) & 0xFF
            ref_idx = units[pc + 1]
            start_reg = units[pc + 2]
            if arg_count == 0:
                reg_range = ""
            elif arg_count == 1:
                reg_range = f"v{start_reg}"
            else:
                reg_range = f"v{start_reg} .. v{start_reg + arg_count - 1}"
            ref_text, comment = _resolve_ref(dex, ref_kind, ref_idx)
            operands = f"{{{reg_range}}}, {ref_text}"
        elif fmt == "51l":
            width = 5
            if pc + 4 >= n:
                break
            va = (u0 >> 8) & 0xFF
            raw64 = (
                units[pc + 1]
                | (units[pc + 2] << 16)
                | (units[pc + 3] << 32)
                | (units[pc + 4] << 48)
            )
            lit = _signed64(raw64)
            operands = f"v{va}, #{lit}"

        insns.append(
            DexDisasmInstruction(
                offset=pc,
                opcode=op,
                mnemonic=mnemonic,
                operands=operands,
                comment=comment,
            )
        )
        pc += width

    return insns


def _match_dex_method(
    methods: list[tuple[DexMethodSummary, str]],
    target: str,
) -> DexMethodSummary | None:
    q = target.strip()
    if not q:
        return None
    q_low = q.lower()

    exact_matches: list[DexMethodSummary] = []
    partial_matches: list[DexMethodSummary] = []

    for summary, raw_desc in methods:
        forms = (
            f"{summary.class_name}->{summary.method_name}{summary.descriptor}",
            f"{summary.class_name}->{summary.method_name}",
            f"{summary.class_name}.{summary.method_name}",
            f"{raw_desc}->{summary.method_name}{summary.descriptor}",
            f"{raw_desc}->{summary.method_name}",
            summary.method_name,
        )
        if any(f.lower() == q_low for f in forms):
            exact_matches.append(summary)
        elif any(q_low in f.lower() for f in forms):
            partial_matches.append(summary)

    for bucket in (exact_matches, partial_matches):
        if not bucket:
            continue
        with_code = [m for m in bucket if m.code_offset > 0]
        return with_code[0] if with_code else bucket[0]
    return None


def disassemble_dex_method(
    data: bytes,
    class_or_method: str,
    *,
    max_instructions: int = 256,
) -> DexMethodDisasm:
    """Disassemble a single Dalvik method's bytecode from raw DEX bytes."""
    dex = _parse_dex_index(data)
    methods = _iter_dex_methods(dex)
    matched = _match_dex_method(methods, class_or_method)
    if matched is None:
        raise ValueError(f"DEX method not found: {class_or_method}")
    if matched.code_offset == 0:
        raise ValueError(
            f"DEX method {matched.class_name}->{matched.method_name} has no code_item (abstract/native)"
        )
    if matched.code_offset + 16 > len(data):
        raise ValueError(f"Truncated DEX code_item header at offset 0x{matched.code_offset:x}")

    registers_size, ins_size, outs_size, _tries_size, _debug_off, insns_size = struct.unpack_from(
        f"{dex.endian}HHHHII", data, matched.code_offset
    )
    insns_start = matched.code_offset + 16
    insns_end = insns_start + insns_size * 2
    if insns_end > len(data):
        raise ValueError(
            f"Truncated DEX code_item bytecode for {matched.class_name}->{matched.method_name}"
        )

    units = (
        list(struct.unpack_from(f"{dex.endian}{insns_size}H", data, insns_start))
        if insns_size > 0
        else []
    )
    instructions = _disassemble_code_units(dex, units, max_instructions=max_instructions)

    return DexMethodDisasm(
        class_name=matched.class_name,
        method_name=matched.method_name,
        descriptor=matched.descriptor,
        registers_size=registers_size,
        ins_size=ins_size,
        outs_size=outs_size,
        instructions=instructions,
    )


def list_apk_native_libs(path: Path) -> list[dict[str, Any]]:
    """List native shared libraries (.so) bundled inside an APK archive."""
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path}")
    try:
        with zipfile.ZipFile(path, "r") as zf:
            libs: list[dict[str, Any]] = []
            for info in zf.infolist():
                name = info.filename
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue
                parts = name.split("/")
                abi = parts[1] if len(parts) >= 3 else "unknown"
                libs.append(
                    {
                        "name": name,
                        "abi": abi,
                        "filename": parts[-1],
                        "compressed_size": info.compress_size,
                        "uncompressed_size": info.file_size,
                    }
                )
            libs.sort(key=lambda item: str(item["name"]))
            return libs
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid APK archive: {path}") from exc


def extract_apk_entry(path: Path, entry_name: str) -> bytes:
    """Safely extract raw bytes for a named entry inside an APK archive."""
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path}")
    normalized = entry_name.lstrip("/")
    try:
        with zipfile.ZipFile(path, "r") as zf:
            try:
                info = zf.getinfo(normalized)
            except KeyError as exc:
                raise FileNotFoundError(
                    f"APK entry not found: {entry_name}"
                ) from exc
            if info.file_size > _MAX_APK_ENTRY_BYTES:
                raise ValueError(
                    f"APK entry {entry_name} exceeds maximum safe size ({info.file_size} bytes)"
                )
            return zf.read(info)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid APK archive: {path}") from exc
