"""Pure-Python .NET MethodDef indexer and CIL/MSIL bytecode disassembler."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, Field

from rikune.static.managed import (
    _BSJB_MAGIC,
    _CODED_INDEX_TABLES,
    _KNOWN_CLR_STREAMS,
    _clr_table_row_size,
    _read_compressed_uint,
    _read_cstr,
    _read_uint,
)

# Single-byte CIL opcodes: opcode -> (mnemonic, operand_kind)
_CIL_OPCODES: dict[int, tuple[str, str]] = {
    0x00: ("nop", "InlineNone"),
    0x01: ("break", "InlineNone"),
    0x02: ("ldarg.0", "InlineNone"),
    0x03: ("ldarg.1", "InlineNone"),
    0x04: ("ldarg.2", "InlineNone"),
    0x05: ("ldarg.3", "InlineNone"),
    0x06: ("ldloc.0", "InlineNone"),
    0x07: ("ldloc.1", "InlineNone"),
    0x08: ("ldloc.2", "InlineNone"),
    0x09: ("ldloc.3", "InlineNone"),
    0x0A: ("stloc.0", "InlineNone"),
    0x0B: ("stloc.1", "InlineNone"),
    0x0C: ("stloc.2", "InlineNone"),
    0x0D: ("stloc.3", "InlineNone"),
    0x0E: ("ldarg.s", "ShortInlineU"),
    0x0F: ("ldarga.s", "ShortInlineU"),
    0x10: ("starg.s", "ShortInlineU"),
    0x11: ("ldloc.s", "ShortInlineU"),
    0x12: ("ldloca.s", "ShortInlineU"),
    0x13: ("stloc.s", "ShortInlineU"),
    0x14: ("ldnull", "InlineNone"),
    0x15: ("ldc.i4.m1", "InlineNone"),
    0x16: ("ldc.i4.0", "InlineNone"),
    0x17: ("ldc.i4.1", "InlineNone"),
    0x18: ("ldc.i4.2", "InlineNone"),
    0x19: ("ldc.i4.3", "InlineNone"),
    0x1A: ("ldc.i4.4", "InlineNone"),
    0x1B: ("ldc.i4.5", "InlineNone"),
    0x1C: ("ldc.i4.6", "InlineNone"),
    0x1D: ("ldc.i4.7", "InlineNone"),
    0x1E: ("ldc.i4.8", "InlineNone"),
    0x1F: ("ldc.i4.s", "ShortInlineI"),
    0x20: ("ldc.i4", "InlineI"),
    0x21: ("ldc.i8", "InlineI8"),
    0x22: ("ldc.r4", "ShortInlineR"),
    0x23: ("ldc.r8", "InlineR"),
    0x25: ("dup", "InlineNone"),
    0x26: ("pop", "InlineNone"),
    0x27: ("jmp", "InlineMethod"),
    0x28: ("call", "InlineMethod"),
    0x29: ("calli", "InlineSig"),
    0x2A: ("ret", "InlineNone"),
    0x2B: ("br.s", "ShortInlineBrTarget"),
    0x2C: ("brfalse.s", "ShortInlineBrTarget"),
    0x2D: ("brtrue.s", "ShortInlineBrTarget"),
    0x2E: ("beq.s", "ShortInlineBrTarget"),
    0x2F: ("bge.s", "ShortInlineBrTarget"),
    0x30: ("bgt.s", "ShortInlineBrTarget"),
    0x31: ("ble.s", "ShortInlineBrTarget"),
    0x32: ("blt.s", "ShortInlineBrTarget"),
    0x33: ("bne.un.s", "ShortInlineBrTarget"),
    0x34: ("bge.un.s", "ShortInlineBrTarget"),
    0x35: ("bgt.un.s", "ShortInlineBrTarget"),
    0x36: ("ble.un.s", "ShortInlineBrTarget"),
    0x37: ("blt.un.s", "ShortInlineBrTarget"),
    0x38: ("br", "InlineBrTarget"),
    0x39: ("brfalse", "InlineBrTarget"),
    0x3A: ("brtrue", "InlineBrTarget"),
    0x3B: ("beq", "InlineBrTarget"),
    0x3C: ("bge", "InlineBrTarget"),
    0x3D: ("bgt", "InlineBrTarget"),
    0x3E: ("ble", "InlineBrTarget"),
    0x3F: ("blt", "InlineBrTarget"),
    0x40: ("bne.un", "InlineBrTarget"),
    0x41: ("bge.un", "InlineBrTarget"),
    0x42: ("bgt.un", "InlineBrTarget"),
    0x43: ("ble.un", "InlineBrTarget"),
    0x44: ("blt.un", "InlineBrTarget"),
    0x45: ("switch", "InlineSwitch"),
    0x46: ("ldind.i1", "InlineNone"),
    0x47: ("ldind.u1", "InlineNone"),
    0x48: ("ldind.i2", "InlineNone"),
    0x49: ("ldind.u2", "InlineNone"),
    0x4A: ("ldind.i4", "InlineNone"),
    0x4B: ("ldind.u4", "InlineNone"),
    0x4C: ("ldind.i8", "InlineNone"),
    0x4D: ("ldind.i", "InlineNone"),
    0x4E: ("ldind.r4", "InlineNone"),
    0x4F: ("ldind.r8", "InlineNone"),
    0x50: ("ldind.ref", "InlineNone"),
    0x51: ("stind.ref", "InlineNone"),
    0x52: ("stind.i1", "InlineNone"),
    0x53: ("stind.i2", "InlineNone"),
    0x54: ("stind.i4", "InlineNone"),
    0x55: ("stind.i8", "InlineNone"),
    0x56: ("stind.r4", "InlineNone"),
    0x57: ("stind.r8", "InlineNone"),
    0x58: ("add", "InlineNone"),
    0x59: ("sub", "InlineNone"),
    0x5A: ("mul", "InlineNone"),
    0x5B: ("div", "InlineNone"),
    0x5C: ("div.un", "InlineNone"),
    0x5D: ("rem", "InlineNone"),
    0x5E: ("rem.un", "InlineNone"),
    0x5F: ("and", "InlineNone"),
    0x60: ("or", "InlineNone"),
    0x61: ("xor", "InlineNone"),
    0x62: ("shl", "InlineNone"),
    0x63: ("shr", "InlineNone"),
    0x64: ("shr.un", "InlineNone"),
    0x65: ("neg", "InlineNone"),
    0x66: ("not", "InlineNone"),
    0x67: ("conv.i1", "InlineNone"),
    0x68: ("conv.i2", "InlineNone"),
    0x69: ("conv.i4", "InlineNone"),
    0x6A: ("conv.i8", "InlineNone"),
    0x6B: ("conv.r4", "InlineNone"),
    0x6C: ("conv.r8", "InlineNone"),
    0x6D: ("conv.u4", "InlineNone"),
    0x6E: ("conv.u8", "InlineNone"),
    0x6F: ("callvirt", "InlineMethod"),
    0x70: ("cpobj", "InlineType"),
    0x71: ("ldobj", "InlineType"),
    0x72: ("ldstr", "InlineString"),
    0x73: ("newobj", "InlineMethod"),
    0x74: ("castclass", "InlineType"),
    0x75: ("isinst", "InlineType"),
    0x76: ("conv.r.un", "InlineNone"),
    0x79: ("unbox", "InlineType"),
    0x7A: ("throw", "InlineNone"),
    0x7B: ("ldfld", "InlineField"),
    0x7C: ("ldflda", "InlineField"),
    0x7D: ("stfld", "InlineField"),
    0x7E: ("ldsfld", "InlineField"),
    0x7F: ("ldsflda", "InlineField"),
    0x80: ("stsfld", "InlineField"),
    0x81: ("stobj", "InlineType"),
    0x82: ("conv.ovf.i1.un", "InlineNone"),
    0x83: ("conv.ovf.i2.un", "InlineNone"),
    0x84: ("conv.ovf.i4.un", "InlineNone"),
    0x85: ("conv.ovf.i8.un", "InlineNone"),
    0x86: ("conv.ovf.u1.un", "InlineNone"),
    0x87: ("conv.ovf.u2.un", "InlineNone"),
    0x88: ("conv.ovf.u4.un", "InlineNone"),
    0x89: ("conv.ovf.u8.un", "InlineNone"),
    0x8A: ("conv.ovf.i.un", "InlineNone"),
    0x8B: ("conv.ovf.u.un", "InlineNone"),
    0x8C: ("box", "InlineType"),
    0x8D: ("newarr", "InlineType"),
    0x8E: ("ldlen", "InlineNone"),
    0x8F: ("ldelema", "InlineType"),
    0x90: ("ldelem.i1", "InlineNone"),
    0x91: ("ldelem.u1", "InlineNone"),
    0x92: ("ldelem.i2", "InlineNone"),
    0x93: ("ldelem.u2", "InlineNone"),
    0x94: ("ldelem.i4", "InlineNone"),
    0x95: ("ldelem.u4", "InlineNone"),
    0x96: ("ldelem.i8", "InlineNone"),
    0x97: ("ldelem.i", "InlineNone"),
    0x98: ("ldelem.r4", "InlineNone"),
    0x99: ("ldelem.r8", "InlineNone"),
    0x9A: ("ldelem.ref", "InlineNone"),
    0x9B: ("stelem.i", "InlineNone"),
    0x9C: ("stelem.i1", "InlineNone"),
    0x9D: ("stelem.i2", "InlineNone"),
    0x9E: ("stelem.i4", "InlineNone"),
    0x9F: ("stelem.i8", "InlineNone"),
    0xA0: ("stelem.r4", "InlineNone"),
    0xA1: ("stelem.r8", "InlineNone"),
    0xA2: ("stelem.ref", "InlineNone"),
    0xA3: ("ldelem", "InlineType"),
    0xA4: ("stelem", "InlineType"),
    0xA5: ("unbox.any", "InlineType"),
    0xB3: ("conv.ovf.i1", "InlineNone"),
    0xB4: ("conv.ovf.u1", "InlineNone"),
    0xB5: ("conv.ovf.i2", "InlineNone"),
    0xB6: ("conv.ovf.u2", "InlineNone"),
    0xB7: ("conv.ovf.i4", "InlineNone"),
    0xB8: ("conv.ovf.u4", "InlineNone"),
    0xB9: ("conv.ovf.i8", "InlineNone"),
    0xBA: ("conv.ovf.u8", "InlineNone"),
    0xC2: ("refanyval", "InlineType"),
    0xC3: ("ckfinite", "InlineNone"),
    0xC6: ("mkrefany", "InlineType"),
    0xD0: ("ldtoken", "InlineTok"),
    0xD1: ("conv.u2", "InlineNone"),
    0xD2: ("conv.u1", "InlineNone"),
    0xD3: ("conv.i", "InlineNone"),
    0xD4: ("conv.ovf.i", "InlineNone"),
    0xD5: ("conv.ovf.u", "InlineNone"),
    0xD6: ("add.ovf", "InlineNone"),
    0xD7: ("add.ovf.un", "InlineNone"),
    0xD8: ("mul.ovf", "InlineNone"),
    0xD9: ("mul.ovf.un", "InlineNone"),
    0xDA: ("sub.ovf", "InlineNone"),
    0xDB: ("sub.ovf.un", "InlineNone"),
    0xDC: ("endfinally", "InlineNone"),
    0xDD: ("leave", "InlineBrTarget"),
    0xDE: ("leave.s", "ShortInlineBrTarget"),
    0xDF: ("stind.i", "InlineNone"),
    0xE0: ("conv.u", "InlineNone"),
}

# 0xFE-prefixed two-byte CIL opcodes: second_byte -> (mnemonic, operand_kind)
_CIL_FE_OPCODES: dict[int, tuple[str, str]] = {
    0x00: ("arglist", "InlineNone"),
    0x01: ("ceq", "InlineNone"),
    0x02: ("cgt", "InlineNone"),
    0x03: ("cgt.un", "InlineNone"),
    0x04: ("clt", "InlineNone"),
    0x05: ("clt.un", "InlineNone"),
    0x06: ("ldftn", "InlineMethod"),
    0x07: ("ldvirtftn", "InlineMethod"),
    0x09: ("ldarg", "InlineVar"),
    0x0A: ("ldarga", "InlineVar"),
    0x0B: ("starg", "InlineVar"),
    0x0C: ("ldloc", "InlineVar"),
    0x0D: ("ldloca", "InlineVar"),
    0x0E: ("stloc", "InlineVar"),
    0x0F: ("localloc", "InlineNone"),
    0x11: ("endfilter", "InlineNone"),
    0x12: ("unaligned.", "ShortInlineU"),
    0x13: ("volatile.", "InlineNone"),
    0x14: ("tail.", "InlineNone"),
    0x15: ("initobj", "InlineType"),
    0x16: ("constrained.", "InlineType"),
    0x17: ("cpblk", "InlineNone"),
    0x18: ("initblk", "InlineNone"),
    0x1A: ("rethrow", "InlineNone"),
    0x1C: ("sizeof", "InlineType"),
    0x1D: ("refanytype", "InlineNone"),
    0x1E: ("readonly.", "InlineNone"),
}


class DotNetMethodInfo(BaseModel):
    token: str
    type_name: str
    method_name: str
    rva: int
    impl_flags: int
    flags: int


class CilInstruction(BaseModel):
    offset: int
    opcode: str
    operand: str
    comment: str | None = None


class DotNetMethodDisasm(BaseModel):
    token: str
    type_name: str
    method_name: str
    rva: int
    code_size: int
    max_stack: int
    instructions: list[CilInstruction] = Field(default_factory=list)


@dataclass
class _PeSection:
    virtual_address: int
    virtual_size: int
    raw_ptr: int
    raw_size: int


@dataclass
class _DotNetImage:
    data: bytes
    sections: list[_PeSection]
    strings_heap: bytes
    us_heap: bytes
    type_refs: dict[int, str]
    type_defs: dict[int, str]
    fields: dict[int, str]
    methods: list[DotNetMethodInfo]
    method_by_rid: dict[int, DotNetMethodInfo]
    member_refs: dict[int, str]
    module_refs: dict[int, str]

    def rva_to_offset(self, rva: int) -> int | None:
        if rva <= 0:
            return None
        for sec in self.sections:
            span = max(sec.virtual_size, sec.raw_size)
            if sec.virtual_address <= rva < sec.virtual_address + span:
                delta = rva - sec.virtual_address
                if delta < sec.raw_size:
                    off = sec.raw_ptr + delta
                    if 0 <= off < len(self.data):
                        return off
        return None

    def read_user_string(self, token: int) -> str | None:
        if (token >> 24) != 0x70 or not self.us_heap:
            return None
        us_off = token & 0x00FFFFFF
        if us_off <= 0 or us_off >= len(self.us_heap):
            return None
        decoded = _read_compressed_uint(self.us_heap, us_off)
        if decoded is None:
            return None
        byte_len, prefix_len = decoded
        start = us_off + prefix_len
        if start + byte_len > len(self.us_heap):
            return None
        raw = self.us_heap[start : start + (byte_len & ~1)]
        return raw.decode("utf-16-le", errors="replace").rstrip("\x00")

    def resolve_token(self, token: int) -> str | None:
        table = (token >> 24) & 0xFF
        rid = token & 0x00FFFFFF
        if table == 0x06:
            method = self.method_by_rid.get(rid)
            if method is not None:
                return f"{method.type_name}::{method.method_name}"
        elif table == 0x0A:
            return self.member_refs.get(rid)
        elif table == 0x02:
            return self.type_defs.get(rid)
        elif table == 0x01:
            return self.type_refs.get(rid)
        elif table == 0x04:
            return self.fields.get(rid)
        elif table == 0x70:
            return self.read_user_string(token)
        return None


def _parse_pe_sections_and_cli_metadata_rva(data: bytes) -> tuple[list[_PeSection], int | None]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a valid PE binary (missing MZ header)")
    pe_off = int(struct.unpack_from("<I", data, 0x3C)[0])
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Not a valid PE binary (missing PE signature)")

    _machine, num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    opt_off = pe_off + 24
    sec_off = opt_off + opt_size
    if sec_off > len(data):
        raise ValueError("Truncated PE optional header")

    sections: list[_PeSection] = []
    for i in range(num_sections):
        entry_off = sec_off + i * 40
        if entry_off + 40 > len(data):
            break
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, entry_off + 8)
        sections.append(
            _PeSection(
                virtual_address=vaddr,
                virtual_size=vsize,
                raw_ptr=raw_ptr,
                raw_size=raw_size,
            )
        )

    cli_rva = 0
    if opt_size >= 112 and opt_off + 2 <= len(data):
        magic = int(struct.unpack_from("<H", data, opt_off)[0])
        if magic == 0x10B and opt_size >= 96 + 15 * 8:
            num_dirs = int(struct.unpack_from("<I", data, opt_off + 92)[0])
            if num_dirs > 14 and opt_off + 96 + 15 * 8 <= len(data):
                cli_rva = int(struct.unpack_from("<I", data, opt_off + 96 + 14 * 8)[0])
        elif magic == 0x20B and opt_size >= 112 + 15 * 8:
            num_dirs = int(struct.unpack_from("<I", data, opt_off + 108)[0])
            if num_dirs > 14 and opt_off + 112 + 15 * 8 <= len(data):
                cli_rva = int(struct.unpack_from("<I", data, opt_off + 112 + 14 * 8)[0])

    metadata_rva: int | None = None
    if cli_rva > 0:
        for sec in sections:
            span = max(sec.virtual_size, sec.raw_size)
            if sec.virtual_address <= cli_rva < sec.virtual_address + span:
                cli_off = sec.raw_ptr + (cli_rva - sec.virtual_address)
                if cli_off + 16 <= len(data):
                    meta_rva, meta_size = struct.unpack_from("<II", data, cli_off + 8)
                    if meta_rva > 0 and meta_size >= 16:
                        metadata_rva = meta_rva
                break

    return sections, metadata_rva


def _parse_bsjb_streams_at(data: bytes, base: int) -> dict[str, bytes] | None:
    if base < 0 or base + 20 > len(data) or data[base : base + 4] != _BSJB_MAGIC:
        return None
    _sig, _maj, _min, _res, ver_len = struct.unpack_from("<IHHII", data, base)
    if ver_len == 0 or ver_len > 256 or base + 20 + ver_len > len(data):
        return None
    pos = base + 16 + ver_len
    _flags, num_streams = struct.unpack_from("<HH", data, pos)
    if num_streams == 0 or num_streams > 64:
        return None
    pos += 4

    streams: dict[str, bytes] = {}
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
        abs_start = base + s_off
        abs_end = abs_start + s_size
        if s_size > 0 and abs_start >= base and abs_end <= len(data):
            streams[name] = data[abs_start:abs_end]

    if not any(name in _KNOWN_CLR_STREAMS for name in streams):
        return None
    return streams


def _locate_clr_streams(data: bytes, sections: list[_PeSection], metadata_rva: int | None) -> dict[str, bytes]:
    if metadata_rva is not None:
        for sec in sections:
            span = max(sec.virtual_size, sec.raw_size)
            if sec.virtual_address <= metadata_rva < sec.virtual_address + span:
                off = sec.raw_ptr + (metadata_rva - sec.virtual_address)
                streams = _parse_bsjb_streams_at(data, off)
                if streams is not None:
                    return streams
                break

    search_from = 0
    for _ in range(16):
        idx = data.find(_BSJB_MAGIC, search_from)
        if idx < 0:
            break
        streams = _parse_bsjb_streams_at(data, idx)
        if streams is not None:
            return streams
        search_from = idx + 4

    raise ValueError("No valid .NET CLR metadata (BSJB) found in binary")


def _coded_index_size(name: str, rows: dict[int, int]) -> int:
    tag_bits, tables = _CODED_INDEX_TABLES[name]
    threshold = 1 << (16 - tag_bits)
    return 4 if any(rows.get(t, 0) >= threshold for t in tables) else 2


def _parse_dotnet_image(path: Path) -> _DotNetImage:
    if not path.is_file():
        raise FileNotFoundError(f".NET binary not found: {path}")
    data = path.read_bytes()
    sections, metadata_rva = _parse_pe_sections_and_cli_metadata_rva(data)
    streams = _locate_clr_streams(data, sections, metadata_rva)

    strings_heap = streams.get("#Strings", b"")
    us_heap = streams.get("#US", b"")
    tables_stream = streams.get("#~") or streams.get("#-")
    is_uncompressed = "#~" not in streams and "#-" in streams
    if not tables_stream or len(tables_stream) < 24:
        raise ValueError("Missing or truncated CLR #~ metadata tables stream")

    _res, _maj, _min, heap_sizes, _res2, valid_mask, _sorted = struct.unpack_from(
        "<IBBBBQQ", tables_stream, 0
    )
    str_sz = 4 if (heap_sizes & 0x01) else 2
    guid_sz = 4 if (heap_sizes & 0x02) else 2
    blob_sz = 4 if (heap_sizes & 0x04) else 2

    pos = 24
    rows: dict[int, int] = {}
    for tid in range(64):
        if (valid_mask >> tid) & 1:
            if pos + 4 > len(tables_stream):
                raise ValueError("Truncated CLR table row counts")
            count = int(struct.unpack_from("<I", tables_stream, pos)[0])
            if count > 5_000_000:
                raise ValueError(f"Unreasonable CLR table row count: {count}")
            rows[tid] = count
            pos += 4

    if is_uncompressed and (heap_sizes & 0x40) and pos + 4 <= len(tables_stream):
        pos += 4

    def idx_sz(tid: int) -> int:
        return 4 if rows.get(tid, 0) >= 65536 else 2

    type_refs: dict[int, str] = {}
    type_defs: dict[int, str] = {}
    typedef_method_starts: list[tuple[str, int]] = []
    fields: dict[int, str] = {}
    raw_methods: list[tuple[int, int, int, int, str]] = []
    raw_member_refs: list[tuple[int, int, str]] = []
    module_refs: dict[int, str] = {}

    for tid in range(0x21):
        rc = rows.get(tid, 0)
        if rc == 0:
            continue
        row_size = _clr_table_row_size(tid, rows, str_sz, guid_sz, blob_sz)
        if row_size is None or pos + rc * row_size > len(tables_stream):
            break

        if tid == 0x01:  # TypeRef
            rs_sz = _coded_index_size("ResolutionScope", rows)
            for rid in range(1, rc + 1):
                off = pos + (rid - 1) * row_size
                tname = _read_cstr(strings_heap, _read_uint(tables_stream, off + rs_sz, str_sz))
                tns = _read_cstr(
                    strings_heap, _read_uint(tables_stream, off + rs_sz + str_sz, str_sz)
                )
                type_refs[rid] = f"{tns}.{tname}" if tns else tname

        elif tid == 0x02:  # TypeDef
            tdr_sz = _coded_index_size("TypeDefOrRef", rows)
            fld_sz = idx_sz(0x04)
            mth_sz = idx_sz(0x06)
            for rid in range(1, rc + 1):
                off = pos + (rid - 1) * row_size
                tname = _read_cstr(strings_heap, _read_uint(tables_stream, off + 4, str_sz))
                tns = _read_cstr(strings_heap, _read_uint(tables_stream, off + 4 + str_sz, str_sz))
                full = f"{tns}.{tname}" if tns else tname
                type_defs[rid] = full
                mlist_off = off + 4 + 2 * str_sz + tdr_sz + fld_sz
                method_list = _read_uint(tables_stream, mlist_off, mth_sz)
                typedef_method_starts.append((full, method_list))

        elif tid == 0x04:  # Field
            for rid in range(1, rc + 1):
                off = pos + (rid - 1) * row_size
                fname = _read_cstr(strings_heap, _read_uint(tables_stream, off + 2, str_sz))
                fields[rid] = fname

        elif tid == 0x06:  # MethodDef
            for rid in range(1, rc + 1):
                off = pos + (rid - 1) * row_size
                rva, impl_flags, flags = struct.unpack_from("<IHH", tables_stream, off)
                mname = _read_cstr(strings_heap, _read_uint(tables_stream, off + 8, str_sz))
                raw_methods.append((rid, rva, impl_flags, flags, mname))

        elif tid == 0x0A:  # MemberRef
            mrp_sz = _coded_index_size("MemberRefParent", rows)
            for rid in range(1, rc + 1):
                off = pos + (rid - 1) * row_size
                parent_coded = _read_uint(tables_stream, off, mrp_sz)
                mname = _read_cstr(strings_heap, _read_uint(tables_stream, off + mrp_sz, str_sz))
                raw_member_refs.append((rid, parent_coded, mname))

        elif tid == 0x1A:  # ModuleRef
            for rid in range(1, rc + 1):
                off = pos + (rid - 1) * row_size
                module_refs[rid] = _read_cstr(strings_heap, _read_uint(tables_stream, off, str_sz))

        pos += rc * row_size

    # Map each 1-based MethodDef rid to its owning TypeDef name
    owner_by_method_rid: dict[int, str] = {}
    total_methods = len(raw_methods)
    for idx_td, (tname, start_rid) in enumerate(typedef_method_starts):
        if idx_td + 1 < len(typedef_method_starts):
            end_rid = typedef_method_starts[idx_td + 1][1]
        else:
            end_rid = total_methods + 1
        if start_rid < 1:
            continue
        for rid in range(start_rid, min(end_rid, total_methods + 1)):
            owner_by_method_rid[rid] = tname

    methods: list[DotNetMethodInfo] = []
    method_by_rid: dict[int, DotNetMethodInfo] = {}
    for rid, rva, impl_flags, flags, mname in raw_methods:
        info = DotNetMethodInfo(
            token=f"0x06{rid:06x}",
            type_name=owner_by_method_rid.get(rid, "<Module>"),
            method_name=mname,
            rva=rva,
            impl_flags=impl_flags,
            flags=flags,
        )
        methods.append(info)
        method_by_rid[rid] = info

    # Resolve MemberRef parent coded indices (MemberRefParent: 3 tag bits)
    member_refs: dict[int, str] = {}
    for rid, parent_coded, mname in raw_member_refs:
        tag = parent_coded & 0x07
        parent_rid = parent_coded >> 3
        parent_name = ""
        if tag == 0:  # TypeDef
            parent_name = type_defs.get(parent_rid, "")
        elif tag == 1:  # TypeRef
            parent_name = type_refs.get(parent_rid, "")
        elif tag == 2:  # ModuleRef
            parent_name = module_refs.get(parent_rid, "")
        elif tag == 3:  # MethodDef
            m_info = method_by_rid.get(parent_rid)
            if m_info is not None:
                parent_name = f"{m_info.type_name}::{m_info.method_name}"
        elif tag == 4:  # TypeSpec
            parent_name = f"TypeSpec#{parent_rid}"
        member_refs[rid] = f"{parent_name}::{mname}" if parent_name else mname

    return _DotNetImage(
        data=data,
        sections=sections,
        strings_heap=strings_heap,
        us_heap=us_heap,
        type_refs=type_refs,
        type_defs=type_defs,
        fields=fields,
        methods=methods,
        method_by_rid=method_by_rid,
        member_refs=member_refs,
        module_refs=module_refs,
    )


def _escape_str(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _parse_method_body(data: bytes, file_off: int) -> tuple[bytes, int, int]:
    """Parse Tiny or Fat CIL method header and return (il_bytes, code_size, max_stack)."""
    if file_off < 0 or file_off >= len(data):
        raise ValueError(f"Method IL offset out of bounds: 0x{file_off:x}")
    b0 = data[file_off]
    fmt = b0 & 0x03
    if fmt == 0x02:  # Tiny format
        code_size = b0 >> 2
        il_start = file_off + 1
        max_stack = 8
    elif fmt == 0x03:  # Fat format
        if file_off + 12 > len(data):
            raise ValueError(f"Truncated Fat IL method header at 0x{file_off:x}")
        flags_and_size, max_stack, code_size, _local_sig = struct.unpack_from("<HHII", data, file_off)
        hdr_dwords = (flags_and_size >> 12) & 0x0F
        hdr_bytes = max(hdr_dwords * 4, 12)
        il_start = file_off + hdr_bytes
    else:
        raise ValueError(f"Unknown CIL method header format byte: 0x{b0:02x}")

    if il_start + code_size > len(data):
        raise ValueError(
            f"Truncated CIL method body at 0x{file_off:x}: needs {code_size} bytes"
        )
    return data[il_start : il_start + code_size], code_size, max_stack


def _disassemble_cil_bytes(
    image: _DotNetImage,
    il: bytes,
    *,
    max_instructions: int,
) -> list[CilInstruction]:
    instructions: list[CilInstruction] = []
    pos = 0
    end = len(il)

    while pos < end and len(instructions) < max_instructions:
        start_off = pos
        b0 = il[pos]
        pos += 1

        if b0 == 0xFE:
            if pos >= end:
                instructions.append(
                    CilInstruction(offset=start_off, opcode="unknown_0xfe", operand="")
                )
                break
            b1 = il[pos]
            pos += 1
            spec = _CIL_FE_OPCODES.get(b1)
            if spec is None:
                instructions.append(
                    CilInstruction(offset=start_off, opcode=f"unknown_0xfe{b1:02x}", operand="")
                )
                continue
        else:
            spec = _CIL_OPCODES.get(b0)
            if spec is None:
                instructions.append(
                    CilInstruction(offset=start_off, opcode=f"unknown_0x{b0:02x}", operand="")
                )
                continue

        mnemonic, op_kind = spec
        operand = ""
        comment: str | None = None

        if op_kind == "InlineNone":
            pass
        elif op_kind == "ShortInlineI":
            if pos + 1 > end:
                break
            val = struct.unpack_from("<b", il, pos)[0]
            pos += 1
            operand = str(val)
        elif op_kind == "ShortInlineU":
            if pos + 1 > end:
                break
            val = il[pos]
            pos += 1
            operand = str(val)
        elif op_kind == "InlineVar":
            if pos + 2 > end:
                break
            val = struct.unpack_from("<H", il, pos)[0]
            pos += 2
            operand = str(val)
        elif op_kind == "InlineI":
            if pos + 4 > end:
                break
            val = struct.unpack_from("<i", il, pos)[0]
            pos += 4
            operand = str(val)
        elif op_kind == "InlineI8":
            if pos + 8 > end:
                break
            val = struct.unpack_from("<q", il, pos)[0]
            pos += 8
            operand = str(val)
        elif op_kind == "ShortInlineR":
            if pos + 4 > end:
                break
            val = struct.unpack_from("<f", il, pos)[0]
            pos += 4
            operand = f"{val:g}"
        elif op_kind == "InlineR":
            if pos + 8 > end:
                break
            val = struct.unpack_from("<d", il, pos)[0]
            pos += 8
            operand = f"{val:g}"
        elif op_kind == "ShortInlineBrTarget":
            if pos + 1 > end:
                break
            delta = struct.unpack_from("<b", il, pos)[0]
            pos += 1
            target = pos + delta
            operand = f"IL_{target:04x}"
            comment = f"rel {delta:+d}"
        elif op_kind == "InlineBrTarget":
            if pos + 4 > end:
                break
            delta = struct.unpack_from("<i", il, pos)[0]
            pos += 4
            target = pos + delta
            operand = f"IL_{target:04x}"
            comment = f"rel {delta:+d}"
        elif op_kind == "InlineString":
            if pos + 4 > end:
                break
            tok = int(struct.unpack_from("<I", il, pos)[0])
            pos += 4
            text = image.read_user_string(tok)
            if text is not None:
                operand = f'"{_escape_str(text)}"'
                comment = f"token=0x{tok:08x}"
            else:
                operand = f"0x{tok:08x}"
        elif op_kind in ("InlineMethod", "InlineField", "InlineType", "InlineTok", "InlineSig"):
            if pos + 4 > end:
                break
            tok = int(struct.unpack_from("<I", il, pos)[0])
            pos += 4
            resolved = image.resolve_token(tok)
            if resolved is not None:
                operand = resolved
                comment = f"token=0x{tok:08x}"
            else:
                operand = f"0x{tok:08x}"
        elif op_kind == "InlineSwitch":
            if pos + 4 > end:
                break
            count = int(struct.unpack_from("<I", il, pos)[0])
            pos += 4
            if count > 4096 or pos + count * 4 > end:
                break
            deltas = struct.unpack_from(f"<{count}i", il, pos)
            pos += count * 4
            targets = [f"IL_{pos + d:04x}" for d in deltas]
            operand = f"({', '.join(targets)})"

        instructions.append(
            CilInstruction(
                offset=start_off,
                opcode=mnemonic,
                operand=operand,
                comment=comment,
            )
        )

    return instructions


def list_dotnet_methods(
    path: Path,
    *,
    query: str | None = None,
    limit: int = 200,
) -> list[DotNetMethodInfo]:
    """List MethodDef entries in a .NET PE assembly, optionally filtered by query."""
    image = _parse_dotnet_image(path)
    q = query.strip().lower() if query else ""
    out: list[DotNetMethodInfo] = []
    for method in image.methods:
        if q:
            haystack = f"{method.token} {method.type_name}::{method.method_name}".lower()
            if q not in haystack:
                continue
        out.append(method)
        if limit > 0 and len(out) >= limit:
            break
    return out


def _match_dotnet_method(methods: list[DotNetMethodInfo], target: str) -> DotNetMethodInfo | None:
    q = target.strip()
    if not q:
        return None
    q_low = q.lower()
    norm_tok = q_low if q_low.startswith("0x") else f"0x{q_low}"

    exact: list[DotNetMethodInfo] = []
    partial: list[DotNetMethodInfo] = []
    for method in methods:
        forms = (
            method.token.lower(),
            f"{method.type_name}::{method.method_name}".lower(),
            f"{method.type_name}.{method.method_name}".lower(),
            method.method_name.lower(),
        )
        if q_low in forms or norm_tok == method.token.lower():
            exact.append(method)
        elif any(q_low in f for f in forms):
            partial.append(method)

    for bucket in (exact, partial):
        if not bucket:
            continue
        with_rva = [m for m in bucket if m.rva > 0]
        return with_rva[0] if with_rva else bucket[0]
    return None


def disassemble_dotnet_method(
    path: Path,
    target: str,
    *,
    max_instructions: int = 256,
) -> DotNetMethodDisasm:
    """Resolve and disassemble a .NET MethodDef's CIL bytecode."""
    image = _parse_dotnet_image(path)
    method = _match_dotnet_method(image.methods, target)
    if method is None:
        raise ValueError(f".NET method not found: {target}")
    if method.rva == 0:
        raise ValueError(
            f".NET method {method.type_name}::{method.method_name} has no IL body (RVA=0)"
        )
    file_off = image.rva_to_offset(method.rva)
    if file_off is None:
        raise ValueError(
            f"Unable to map RVA 0x{method.rva:x} to file offset for "
            f"{method.type_name}::{method.method_name}"
        )

    il_bytes, code_size, max_stack = _parse_method_body(image.data, file_off)
    instructions = _disassemble_cil_bytes(image, il_bytes, max_instructions=max_instructions)

    return DotNetMethodDisasm(
        token=method.token,
        type_name=method.type_name,
        method_name=method.method_name,
        rva=method.rva,
        code_size=code_size,
        max_stack=max_stack,
        instructions=instructions,
    )
