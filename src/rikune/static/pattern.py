"""Static forensics primitives: wildcard byte search, data xrefs, and payload carving."""

from __future__ import annotations

import base64
import gzip
import io
import lzma
import re
import struct
import zipfile
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from capstone import CS_ARCH_ARM64, CS_ARCH_X86
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG, ARM64_SFT_LSL
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from pydantic import BaseModel, Field

from rikune.core.models import BinaryMetadata, SampleRecord, SectionInfo
from rikune.core.workspace import SampleWorkspace, compute_sha256_bytes
from rikune.static.disasm import _arm64_reg_key, _capstone_engine
from rikune.static.formats import parse_binary_metadata

CarvedKind = Literal[
    "pe",
    "elf",
    "macho",
    "zip",
    "gzip",
    "zstd",
    "xz",
    "squashfs",
    "uimage",
    "fdt",
    "cpio",
    "encoded_blob",
]

_HEX_CHARS = frozenset("0123456789abcdefABCDEF?")
_XREF_CHUNK_BYTES = 256 * 1024
_DEFAULT_MAX_EXEC_BYTES = 12 * 1024 * 1024
_MAX_CARVE_BYTES = 32 * 1024 * 1024
_MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024
_TEXT_LITERAL_RE = re.compile(rb"""b?(?:'([^'\r\n]{512,})'|"([^"\r\n]{512,})")""")

_PE_MACHINES = frozenset({0x014C, 0x8664, 0xAA64})
_KIND_EXT: dict[CarvedKind, str] = {
    "pe": ".exe",
    "elf": ".elf",
    "macho": ".macho",
    "zip": ".zip",
    "gzip": ".gz",
    "zstd": ".zst",
    "xz": ".xz",
    "squashfs": ".sqsh",
    "uimage": ".uimage",
    "fdt": ".dtb",
    "cpio": ".cpio",
    "encoded_blob": ".bin",
}
_MAGIC_RE = re.compile(
    rb"MZ|\x7fELF|\xcf\xfa\xed\xfe|\xce\xfa\xed\xfe|PK\x03\x04|\x1f\x8b\x08|\xfd7zXZ\x00|\x28\xb5\x2f\xfd|hsqs|sqsh|\x27\x05\x19\x56|\xd0\x0d\xfe\xed|070701"
)
_MAGIC_TO_KIND: dict[bytes, CarvedKind] = {
    b"MZ": "pe",
    b"\x7fELF": "elf",
    b"\xcf\xfa\xed\xfe": "macho",
    b"\xce\xfa\xed\xfe": "macho",
    b"PK\x03\x04": "zip",
    b"\x1f\x8b\x08": "gzip",
    b"\xfd7zXZ\x00": "xz",
    b"\x28\xb5\x2f\xfd": "zstd",
    b"hsqs": "squashfs",
    b"sqsh": "squashfs",
    b"\x27\x05\x19\x56": "uimage",
    b"\xd0\x0d\xfe\xed": "fdt",
    b"070701": "cpio",
}


class BytePatternHit(BaseModel):
    file_offset: int
    virtual_address: int | None = None
    section: str | None = None
    matched_hex: str
    context_hex: str


class DataXrefHit(BaseModel):
    insn_address: int
    target_address: int
    mnemonic: str
    op_str: str
    section: str | None = None
    comment: str | None = None


class CarvedPayload(BaseModel):
    kind: CarvedKind
    offset: int
    size: int
    sha256: str
    confidence: Literal["high", "medium"]
    derived_sample_sha256: str | None = None
    filename: str | None = None


class CarveResult(BaseModel):
    sample_sha256: str
    total_found: int
    derived_count: int
    payloads: list[CarvedPayload] = Field(default_factory=list)


def _offset_to_location(
    file_offset: int, sections: list[SectionInfo]
) -> tuple[int | None, str | None]:
    for sec in sections:
        if sec.raw_offset <= file_offset < sec.raw_offset + sec.raw_size:
            va = (
                sec.virtual_address + (file_offset - sec.raw_offset)
                if sec.virtual_address
                else None
            )
            return va, sec.name
    return None, None


# ---------------------------------------------------------------------------
# A. Wildcard Byte Pattern Search
# ---------------------------------------------------------------------------


def compile_byte_pattern(pattern: str) -> re.Pattern[bytes]:
    """Compile an IDA/YARA-style hex byte pattern with '?' / '??' wildcards into a byte regex."""
    tokens = pattern.strip().split()
    if not tokens:
        raise ValueError("Byte pattern must not be empty.")

    parts: list[bytes] = []
    for tok in tokens:
        if tok == "?":
            parts.append(b".")
            continue
        if len(tok) % 2 != 0:
            raise ValueError(
                f"Invalid hex token {tok!r}: expected even-length hex/wildcard token or '?'."
            )
        for i in range(0, len(tok), 2):
            hi, lo = tok[i], tok[i + 1]
            if hi not in _HEX_CHARS or lo not in _HEX_CHARS:
                raise ValueError(f"Invalid hex byte {hi + lo!r} in pattern.")
            if hi == "?" and lo == "?":
                parts.append(b".")
            elif hi != "?" and lo != "?":
                parts.append(f"\\x{int(hi + lo, 16):02x}".encode("ascii"))
            elif hi != "?" and lo == "?":
                base = int(hi, 16) << 4
                parts.append(f"[\\x{base:02x}-\\x{base + 0x0F:02x}]".encode("ascii"))
            else:
                low = int(lo, 16)
                cls = "".join(f"\\x{(h << 4) | low:02x}" for h in range(16))
                parts.append(f"[{cls}]".encode("ascii"))

    return re.compile(b"".join(parts), re.DOTALL)


def search_bytes_pattern(
    path: Path,
    pattern: str,
    *,
    metadata: BinaryMetadata | None = None,
    section: str | None = None,
    limit: int = 100,
    context_bytes: int = 8,
) -> list[BytePatternHit]:
    """Search a sample file for IDA/YARA-style wildcard byte patterns with VA/section mapping."""
    regex = compile_byte_pattern(pattern)
    if limit <= 0:
        return []
    ctx = max(0, context_bytes)

    file_path = Path(path)
    data = file_path.read_bytes()
    meta = metadata if metadata is not None else parse_binary_metadata(file_path)
    sections = [s for s in meta.sections if s.raw_size > 0]

    section_filter = section.lower().strip() if section else None
    if section_filter is not None:
        target_secs = [s for s in sections if section_filter in s.name.lower()]
        ranges = [
            (max(0, s.raw_offset), min(len(data), s.raw_offset + s.raw_size))
            for s in sorted(target_secs, key=lambda s: s.raw_offset)
        ]
    else:
        ranges = [(0, len(data))]

    hits: list[BytePatternHit] = []
    seen_offsets: set[int] = set()
    for start, end in ranges:
        if start >= end:
            continue
        for match in regex.finditer(data, start, end):
            off = match.start()
            if off in seen_offsets:
                continue
            seen_offsets.add(off)
            va, sec_name = _offset_to_location(off, sections)
            ctx_start = max(0, off - ctx)
            ctx_end = min(len(data), match.end() + ctx)
            hits.append(
                BytePatternHit(
                    file_offset=off,
                    virtual_address=va,
                    section=sec_name,
                    matched_hex=match.group().hex(),
                    context_hex=data[ctx_start:ctx_end].hex(),
                )
            )
            if len(hits) >= limit:
                return hits
    return hits


# ---------------------------------------------------------------------------
# B. Static Data Cross-References
# ---------------------------------------------------------------------------


def _match_x86_data_xrefs(
    insn: Any, start_va: int, end_va: int, bits: int
) -> list[tuple[int, str]]:
    matches: list[tuple[int, str]] = []
    addr_mask = 0xFFFFFFFF if bits == 32 else 0xFFFFFFFFFFFFFFFF
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            if op.mem.base == X86_REG_RIP:
                target = int(insn.address + insn.size + op.mem.disp) & addr_mask
                if start_va <= target < end_va:
                    matches.append((target, "rip-relative"))
            elif op.mem.disp != 0:
                target = int(op.mem.disp) & addr_mask
                if start_va <= target < end_va:
                    matches.append((target, "abs-mem"))
        elif op.type == X86_OP_IMM:
            target = int(op.imm) & addr_mask
            if start_va <= target < end_va:
                matches.append((target, "imm"))
    return matches


def _match_arm64_data_xrefs(
    insn: Any, adrp_pages: dict[str, int], start_va: int, end_va: int
) -> list[tuple[int, str]]:
    mnem = str(insn.mnemonic)
    ops = insn.operands
    matches: list[tuple[int, str]] = []

    if mnem == "adrp" and len(ops) >= 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
        adrp_pages[_arm64_reg_key(insn, ops[0].reg)] = int(ops[1].imm)
        return matches

    if mnem == "adr" and len(ops) >= 2 and ops[1].type == ARM64_OP_IMM:
        target = int(ops[1].imm)
        if start_va <= target < end_va:
            matches.append((target, "arm64-adr"))
    elif (
        mnem == "add"
        and len(ops) >= 3
        and ops[0].type == ARM64_OP_REG
        and ops[1].type == ARM64_OP_REG
        and ops[2].type == ARM64_OP_IMM
    ):
        src_key = _arm64_reg_key(insn, ops[1].reg)
        if src_key in adrp_pages:
            imm = int(ops[2].imm)
            if getattr(ops[2].shift, "type", 0) == ARM64_SFT_LSL:
                imm <<= int(ops[2].shift.value)
            target = adrp_pages[src_key] + imm
            if start_va <= target < end_va:
                matches.append((target, "arm64-adrp+add"))
    elif mnem == "mov" and len(ops) >= 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG:
        src_key = _arm64_reg_key(insn, ops[1].reg)
        dst_key = _arm64_reg_key(insn, ops[0].reg)
        if src_key in adrp_pages:
            adrp_pages[dst_key] = adrp_pages[src_key]
            return matches
    elif mnem.startswith(("ldr", "ldu", "ldp", "str", "stu", "stp")):
        if len(ops) >= 2 and ops[1].type == ARM64_OP_IMM:
            target = int(ops[1].imm)
            if start_va <= target < end_va:
                matches.append((target, "arm64-ldr-literal"))
        else:
            for op in ops:
                if op.type == ARM64_OP_MEM:
                    base_key = _arm64_reg_key(insn, op.mem.base)
                    if base_key in adrp_pages:
                        target = adrp_pages[base_key] + int(op.mem.disp)
                        if start_va <= target < end_va:
                            matches.append((target, f"arm64-adrp+{mnem}"))
                            break

    if mnem in ("bl", "blr"):
        adrp_pages.clear()
    else:
        try:
            _, regs_write = insn.regs_access()
        except Exception:
            regs_write = ()
        for reg_id in regs_write:
            adrp_pages.pop(_arm64_reg_key(insn, reg_id), None)

    return matches


def find_data_xrefs(
    path: Path,
    target_va: int,
    *,
    metadata: BinaryMetadata | None = None,
    range_size: int = 1,
    limit: int = 100,
    max_exec_bytes: int = _DEFAULT_MAX_EXEC_BYTES,
) -> list[DataXrefHit]:
    """Scan executable sections with Capstone for static references to [target_va, target_va + range_size)."""
    if range_size <= 0:
        raise ValueError(f"range_size must be positive, got {range_size}")
    if limit <= 0 or max_exec_bytes <= 0:
        return []

    file_path = Path(path)
    data = file_path.read_bytes()
    meta = metadata if metadata is not None else parse_binary_metadata(file_path)
    cs = _capstone_engine(meta.arch, bits=meta.bits or 64, endianness=meta.endianness)
    cs.skipdata = True
    if cs.arch not in (CS_ARCH_X86, CS_ARCH_ARM64):
        return []

    exec_sections = [
        s for s in meta.sections if s.raw_size > 0 and "x" in s.permissions.lower()
    ]
    if not exec_sections:
        return []

    end_va = target_va + range_size
    bits = meta.bits or 64
    hits: list[DataXrefHit] = []
    seen: set[tuple[int, int]] = set()
    budget_left = max_exec_bytes

    for sec in exec_sections:
        if budget_left <= 0 or len(hits) >= limit:
            break
        sec_start = max(0, sec.raw_offset)
        sec_end = min(len(data), sec_start + sec.raw_size)
        if sec_start >= sec_end:
            continue
        sec_limit = min(sec_end - sec_start, budget_left)
        adrp_pages: dict[str, int] = {}

        scan_starts = [0]
        if (
            meta.entry_point
            and sec.virtual_address <= meta.entry_point < sec.virtual_address + (sec_end - sec_start)
        ):
            ep_rel = meta.entry_point - sec.virtual_address
            if ep_rel > 0:
                scan_starts.append(ep_rel)

        for start_rel in scan_starts:
            pos = start_rel
            limit_end = sec_end - sec_start if start_rel > 0 else sec_limit
            while pos < limit_end and len(hits) < limit:
                chunk_end = min(limit_end, pos + _XREF_CHUNK_BYTES)
                chunk = data[sec_start + pos : sec_start + chunk_end]
                chunk_va = sec.virtual_address + pos
                last_end = pos

                for insn in cs.disasm(chunk, chunk_va):
                    last_end = (int(insn.address) - sec.virtual_address) + int(insn.size)
                    if insn.id == 0:
                        adrp_pages.clear()
                        continue
                    if cs.arch == CS_ARCH_X86:
                        matched = _match_x86_data_xrefs(insn, target_va, end_va, bits)
                    else:
                        matched = _match_arm64_data_xrefs(insn, adrp_pages, target_va, end_va)

                    for resolved_va, kind_note in matched:
                        key = (int(insn.address), resolved_va)
                        if key in seen:
                            continue
                        seen.add(key)
                        delta = resolved_va - target_va
                        comment = f"{kind_note} (+0x{delta:x})" if range_size > 1 else kind_note
                        hits.append(
                            DataXrefHit(
                                insn_address=int(insn.address),
                                target_address=resolved_va,
                                mnemonic=insn.mnemonic,
                                op_str=insn.op_str,
                                section=sec.name,
                                comment=comment,
                            )
                        )
                        if len(hits) >= limit:
                            break
                    if len(hits) >= limit:
                        break

                pos = last_end if last_end > pos else chunk_end
        budget_left -= sec_limit

    return hits


# ---------------------------------------------------------------------------
# C. Embedded Payload Carving
# ---------------------------------------------------------------------------


def _validate_pe(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    avail = len(data) - offset
    if avail < 0x40 + 24:
        return None
    e_lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
    if not (0x40 <= e_lfanew <= 0x1000) or e_lfanew + 24 > avail:
        return None
    pe_off = offset + e_lfanew
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None
    machine, num_sections, _, _, _, opt_hdr_size, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    if machine not in _PE_MACHINES or num_sections > 96 or opt_hdr_size < 2:
        return None
    if e_lfanew + 24 + opt_hdr_size + num_sections * 40 > avail:
        return None
    opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    if opt_magic not in (0x010B, 0x020B):
        return None

    sec_table = pe_off + 24 + opt_hdr_size
    max_end = (sec_table - offset) + num_sections * 40
    if opt_hdr_size >= 64:
        size_of_headers = struct.unpack_from("<I", data, pe_off + 24 + 60)[0]
        if size_of_headers <= avail:
            max_end = max(max_end, size_of_headers)

    for i in range(num_sections):
        raw_size, raw_ptr = struct.unpack_from("<II", data, sec_table + i * 40 + 16)
        if raw_size > 0:
            if raw_ptr + raw_size > avail:
                return None
            max_end = max(max_end, raw_ptr + raw_size)

    return (max_end, "high") if max_end <= avail else None


def _validate_elf(
    data: bytes, offset: int, *, allow_fallback: bool = True
) -> tuple[int, Literal["high", "medium"]] | None:
    avail = len(data) - offset
    if avail < 52:
        return None
    ei_class, ei_data, ei_version = data[offset + 4], data[offset + 5], data[offset + 6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        return None
    is_64 = ei_class == 2
    hdr_size = 64 if is_64 else 52
    if avail < hdr_size:
        return None
    endian = "<" if ei_data == 1 else ">"
    e_type, _, e_version = struct.unpack_from(f"{endian}HHI", data, offset + 16)
    if e_type not in (1, 2, 3, 4) or e_version != 1:
        return None

    off_fmt = f"{endian}QQ" if is_64 else f"{endian}II"
    e_phoff, e_shoff = struct.unpack_from(off_fmt, data, offset + (32 if is_64 else 28))
    e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(
        f"{endian}HHHHH", data, offset + (52 if is_64 else 40)
    )
    if e_ehsize not in (0, hdr_size):
        return None

    max_end = hdr_size
    if e_phoff > 0 and e_phnum > 0 and e_phentsize >= (56 if is_64 else 32):
        ph_end = e_phoff + e_phnum * e_phentsize
        if ph_end <= avail:
            max_end = max(max_end, ph_end)
            for i in range(e_phnum):
                p_base = offset + e_phoff + i * e_phentsize
                p_off = struct.unpack_from(f"{endian}{'Q' if is_64 else 'I'}", data, p_base + (8 if is_64 else 4))[0]
                p_filesz = struct.unpack_from(f"{endian}{'Q' if is_64 else 'I'}", data, p_base + (32 if is_64 else 16))[0]
                if p_filesz > 0 and p_off + p_filesz <= avail:
                    max_end = max(max_end, p_off + p_filesz)

    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= (64 if is_64 else 40):
        sh_end = e_shoff + e_shnum * e_shentsize
        if sh_end <= avail:
            max_end = max(max_end, sh_end)
            for i in range(e_shnum):
                s_base = offset + e_shoff + i * e_shentsize
                sh_type = struct.unpack_from(f"{endian}I", data, s_base + 4)[0]
                sh_off, sh_size = struct.unpack_from(off_fmt, data, s_base + (24 if is_64 else 16))
                if sh_type != 8 and sh_size > 0 and sh_off + sh_size <= avail:
                    max_end = max(max_end, sh_off + sh_size)

    if max_end > hdr_size:
        return max_end, "high"
    if not allow_fallback:
        return hdr_size, "medium"
    return min(avail, _next_header_or_cap(data, offset + hdr_size) - offset), "medium"


def _validate_macho(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    avail = len(data) - offset
    is_64 = data[offset : offset + 4] == b"\xcf\xfa\xed\xfe"
    hdr_size = 32 if is_64 else 28
    if avail < hdr_size:
        return None
    _, _, _, filetype, ncmds, sizeofcmds, _ = struct.unpack_from("<IIIIIII", data, offset)
    if not (1 <= filetype <= 12) or not (0 < ncmds <= 1024) or hdr_size + sizeofcmds > avail:
        return None

    max_end = hdr_size + sizeofcmds
    cmd_pos = offset + hdr_size
    cmd_end = cmd_pos + sizeofcmds
    seg_cmd = 0x19 if is_64 else 0x01
    for _ in range(ncmds):
        if cmd_pos + 8 > cmd_end:
            return None
        cmd, cmdsize = struct.unpack_from("<II", data, cmd_pos)
        if cmdsize < 8 or cmd_pos + cmdsize > cmd_end:
            return None
        if cmd == seg_cmd and cmdsize >= (56 if is_64 else 40):
            fileoff, filesize = struct.unpack_from(
                "<QQ" if is_64 else "<II", data, cmd_pos + (40 if is_64 else 32)
            )
            if filesize > 0:
                if fileoff + filesize > avail:
                    return None
                max_end = max(max_end, fileoff + filesize)
        cmd_pos += cmdsize
    return max_end, "high"


def _validate_zip(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    max_end = min(len(data), offset + _MAX_CARVE_BYTES)
    search_pos = offset + 30
    for _ in range(16):
        eocd = data.find(b"PK\x05\x06", search_pos, max_end)
        if eocd == -1 or eocd + 22 > max_end:
            break
        search_pos = eocd + 4
        cd_size, cd_offset, comment_len = struct.unpack_from("<IIH", data, eocd + 12)
        end_pos = eocd + 22 + comment_len
        if end_pos > max_end or offset + cd_offset + cd_size != eocd:
            continue
        if data[offset + cd_offset : offset + cd_offset + 4] != b"PK\x01\x02":
            continue
        try:
            with zipfile.ZipFile(io.BytesIO(data[offset:end_pos])) as zf:
                if zf.infolist() and zf.testzip() is None:
                    return end_pos - offset, "high"
        except (zipfile.BadZipFile, OSError, ValueError):
            continue
    return None


def _stream_decompress_exact(
    data: bytes,
    offset: int,
    *,
    min_size: int,
    decompressor: Any,
    verify: Any,
) -> tuple[int, Literal["high", "medium"]] | None:
    window_end = min(len(data), offset + _MAX_CARVE_BYTES)
    pos = offset
    out_len = 0
    try:
        while pos < window_end and not decompressor.eof:
            chunk = data[pos : min(window_end, pos + 65536)]
            pos += len(chunk)
            out = decompressor.decompress(chunk, _MAX_DECOMPRESSED_BYTES - out_len + 1)
            out_len += len(out)
            if out_len > _MAX_DECOMPRESSED_BYTES:
                return None
        if not decompressor.eof:
            return None
        consumed = (pos - offset) - len(decompressor.unused_data)
        if consumed < min_size:
            return None
        verify(data[offset : offset + consumed])
    except (zlib.error, gzip.BadGzipFile, lzma.LZMAError, EOFError, OSError):
        return None
    return consumed, "high"


def _validate_gzip(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    if offset + 18 > len(data) or (data[offset + 3] & 0xE0) != 0:
        return None
    return _stream_decompress_exact(
        data,
        offset,
        min_size=18,
        decompressor=zlib.decompressobj(16 + zlib.MAX_WBITS),
        verify=gzip.decompress,
    )


def _validate_xz(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    if offset + 32 > len(data):
        return None
    return _stream_decompress_exact(
        data,
        offset,
        min_size=32,
        decompressor=lzma.LZMADecompressor(format=lzma.FORMAT_XZ),
        verify=lambda blob: lzma.decompress(blob, format=lzma.FORMAT_XZ),
    )


def _next_header_or_cap(data: bytes, start: int) -> int:
    cap = min(len(data), start + _MAX_CARVE_BYTES)
    for m in _MAGIC_RE.finditer(data, start, cap):
        kind = _MAGIC_TO_KIND[m.group()]
        if kind == "zstd":
            if m.start() + 6 <= len(data) and (data[m.start() + 4] & 0x08) == 0:
                return m.start()
            continue
        if kind == "elf":
            if _validate_elf(data, m.start(), allow_fallback=False) is not None:
                return m.start()
            continue
        if _validate_kind(kind, data, m.start()) is not None:
            return m.start()
    return cap


def _validate_zstd(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    if offset + 6 > len(data) or (data[offset + 4] & 0x08) != 0:
        return None
    end_pos = _next_header_or_cap(data, offset + 4)
    return (end_pos - offset, "medium") if end_pos > offset + 4 else None


def _validate_squashfs(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    avail = len(data) - offset
    if avail < 96:
        return None
    magic = data[offset : offset + 4]
    endian = "<" if magic == b"hsqs" else ">"
    inodes, _, block_size, _, compression, block_log, _, _, v_major, v_minor = struct.unpack_from(
        f"{endian}IIIH HHHH HH".replace(" ", ""), data, offset + 4
    )
    if v_major != 4 or v_minor > 2 or inodes == 0 or not (1 <= compression <= 6):
        return None
    if block_size < 4096 or block_size > (1 << 20) or (1 << block_log) != block_size:
        return None
    bytes_used = struct.unpack_from(f"{endian}Q", data, offset + 40)[0]
    if bytes_used < 96 or bytes_used > avail:
        return None
    return int(bytes_used), "high"


def _validate_uimage(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    avail = len(data) - offset
    if avail < 64:
        return None
    # U-Boot legacy uImage header (big-endian, 64 bytes)
    _, _, _, ih_size, _, _, _, ih_os, ih_arch, ih_type, ih_comp = struct.unpack_from(
        ">IIIIIIIBBBB", data, offset
    )
    if ih_size == 0 or 64 + ih_size > avail:
        return None
    if ih_os > 30 or ih_arch > 35 or ih_type == 0 or ih_type > 45 or ih_comp > 6:
        return None
    # Validate header CRC32 (with ih_hcrc zeroed) for high confidence
    hdr = bytearray(data[offset : offset + 64])
    expected_hcrc = struct.unpack_from(">I", hdr, 4)[0]
    hdr[4:8] = b"\x00\x00\x00\x00"
    if (zlib.crc32(hdr) & 0xFFFFFFFF) != expected_hcrc:
        return None
    return 64 + int(ih_size), "high"


def _validate_fdt(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    avail = len(data) - offset
    if avail < 40:
        return None
    _, totalsize, off_struct, off_strings, _, version, last_comp = struct.unpack_from(
        ">IIIIIII", data, offset
    )
    if totalsize < 40 or totalsize > avail or totalsize > _MAX_CARVE_BYTES:
        return None
    if version not in (16, 17) or last_comp > version:
        return None
    if not (40 <= off_struct < totalsize and 40 <= off_strings < totalsize):
        return None
    return int(totalsize), "high"


def _validate_cpio(data: bytes, offset: int) -> tuple[int, Literal["high", "medium"]] | None:
    avail = len(data) - offset
    if avail < 110:
        return None
    hdr = data[offset : offset + 110]
    if not all(b in b"0123456789abcdefABCDEF" for b in hdr[6:]):
        return None
    trailer = data.find(b"TRAILER!!!\x00", offset, min(len(data), offset + _MAX_CARVE_BYTES))
    if trailer == -1:
        return None
    end_pos = min(len(data), ((trailer + 11) + 3) & ~3)
    return end_pos - offset, "high"


def _validate_kind(
    kind: CarvedKind, data: bytes, offset: int
) -> tuple[int, Literal["high", "medium"]] | None:
    if kind == "pe":
        return _validate_pe(data, offset)
    if kind == "elf":
        return _validate_elf(data, offset)
    if kind == "macho":
        return _validate_macho(data, offset)
    if kind == "zip":
        return _validate_zip(data, offset)
    if kind == "gzip":
        return _validate_gzip(data, offset)
    if kind == "xz":
        return _validate_xz(data, offset)
    if kind == "squashfs":
        return _validate_squashfs(data, offset)
    if kind == "uimage":
        return _validate_uimage(data, offset)
    if kind == "fdt":
        return _validate_fdt(data, offset)
    if kind == "cpio":
        return _validate_cpio(data, offset)
    return _validate_zstd(data, offset)


def _try_decode_text_encoded_blob(literal: bytes) -> tuple[bytes, str] | None:
    """Decode base85/base64 string literals wrapping gzip/zlib/lzma or binary payloads."""
    decoders = (
        ("b85", base64.b85decode),
        ("b64", lambda b: base64.b64decode(b, validate=True)),
    )
    for enc_name, decode_fn in decoders:
        try:
            decoded = decode_fn(literal)
        except Exception:  # noqa: BLE001
            continue
        if len(decoded) < 16:
            continue
        if decoded.startswith(b"\x1f\x8b\x08"):
            try:
                decompressed = gzip.decompress(decoded)
                if decompressed and len(decompressed) <= _MAX_DECOMPRESSED_BYTES:
                    return decompressed, f"{enc_name}+gzip"
            except Exception:  # noqa: BLE001
                pass
        if decoded[:2] in (b"\x78\x01", b"\x78\x9c", b"\x78\xda"):
            try:
                decompressed = zlib.decompress(decoded)
                if decompressed and len(decompressed) <= _MAX_DECOMPRESSED_BYTES:
                    return decompressed, f"{enc_name}+zlib"
            except Exception:  # noqa: BLE001
                pass
        if decoded.startswith(b"\xfd7zXZ\x00"):
            try:
                decompressed = lzma.decompress(decoded, format=lzma.FORMAT_XZ)
                if decompressed and len(decompressed) <= _MAX_DECOMPRESSED_BYTES:
                    return decompressed, f"{enc_name}+xz"
            except Exception:  # noqa: BLE001
                pass
        if decoded.startswith((b"MZ", b"\x7fELF", b"\x00asm", b"PK\x03\x04")):
            return decoded, enc_name
    return None


def _carve_text_encoded_blobs(
    data: bytes,
    *,
    stem: str,
    parent_sha: str,
    workspace: SampleWorkspace | None,
    derive: bool,
    limit: int,
    min_size: int,
) -> tuple[list[CarvedPayload], int]:
    """Scan UTF-8/ASCII script text for large base64/base85-encoded compressed or binary stages."""
    # Only run text literal carving on mostly-printable files (scripts/droppers).
    sample_head = data[:4096]
    if not sample_head:
        return [], 0
    printable = sum(1 for b in sample_head if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if printable / len(sample_head) < 0.85:
        return [], 0

    payloads: list[CarvedPayload] = []
    derived_count = 0
    for m in _TEXT_LITERAL_RE.finditer(data):
        if len(payloads) >= limit:
            break
        lit_group = 1 if m.group(1) is not None else 2
        decoded_pair = _try_decode_text_encoded_blob(m.group(lit_group))
        if decoded_pair is None:
            continue
        blob, chain = decoded_pair
        if len(blob) < min_size:
            continue
        offset = m.start(lit_group)
        blob_sha = compute_sha256_bytes(blob)
        ext = ".py" if (b"def " in blob[:2048] or b"import " in blob[:2048] or b"__name__" in blob[:2048]) else ".bin"
        fname = f"{stem}.decoded_0x{offset:x}{ext}"
        derived_sha: str | None = None
        if derive and workspace is not None:
            child = workspace.derive_bytes(
                blob,
                filename=fname,
                parent_sha256=parent_sha,
                derivation_note=f"carved {chain} payload from script literal at offset 0x{offset:x}",
            )
            derived_sha = child.sha256
            derived_count += 1
        payloads.append(
            CarvedPayload(
                kind="encoded_blob",
                offset=offset,
                size=len(blob),
                sha256=blob_sha,
                confidence="high",
                derived_sample_sha256=derived_sha,
                filename=fname,
            )
        )
    return payloads, derived_count


def carve_embedded_payloads(
    path: Path,
    *,
    sample: SampleRecord | None = None,
    workspace: SampleWorkspace | None = None,
    derive: bool = False,
    kinds: Sequence[CarvedKind] | None = None,
    limit: int = 50,
    min_size: int = 16,
) -> CarveResult:
    """Scan offsets > 0 for structurally validated embedded payloads and optionally derive them."""
    file_path = Path(path)
    data = file_path.read_bytes()
    parent_sha = sample.sha256 if sample is not None else compute_sha256_bytes(data)
    if limit <= 0 or len(data) < 2:
        return CarveResult(sample_sha256=parent_sha, total_found=0, derived_count=0, payloads=[])

    allowed = set(kinds) if kinds is not None else None
    stem = Path(sample.filename).stem if sample is not None else file_path.stem
    payloads: list[CarvedPayload] = []
    derived_count = 0
    skip_until = 1

    for match in _MAGIC_RE.finditer(data, 1):
        offset = match.start()
        if offset < skip_until:
            continue
        kind = _MAGIC_TO_KIND[match.group()]
        if allowed is not None and kind not in allowed:
            continue
        validated = _validate_kind(kind, data, offset)
        if validated is None:
            continue
        size, confidence = validated
        if size < min_size:
            continue

        blob = data[offset : offset + size]
        blob_sha = compute_sha256_bytes(blob)
        fname = f"{stem}.carved_0x{offset:x}{_KIND_EXT[kind]}"
        derived_sha: str | None = None

        if derive and workspace is not None:
            child = workspace.derive_bytes(
                blob,
                filename=fname,
                parent_sha256=parent_sha,
                derivation_note=f"carved embedded {kind} at offset 0x{offset:x}",
            )
            derived_sha = child.sha256
            derived_count += 1

        payloads.append(
            CarvedPayload(
                kind=kind,
                offset=offset,
                size=size,
                sha256=blob_sha,
                confidence=confidence,
                derived_sample_sha256=derived_sha,
                filename=fname,
            )
        )
        skip_until = offset + size
        if len(payloads) >= limit:
            break

    if len(payloads) < limit and (allowed is None or "encoded_blob" in allowed):
        enc_payloads, enc_derived = _carve_text_encoded_blobs(
            data,
            stem=stem,
            parent_sha=parent_sha,
            workspace=workspace,
            derive=derive,
            limit=limit - len(payloads),
            min_size=min_size,
        )
        payloads.extend(enc_payloads)
        derived_count += enc_derived

    return CarveResult(
        sample_sha256=parent_sha,
        total_found=len(payloads),
        derived_count=derived_count,
        payloads=payloads,
    )
