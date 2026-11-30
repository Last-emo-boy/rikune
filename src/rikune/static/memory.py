"""Structured memory and raw-offset reader for binary samples."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from rikune.core.models import BinaryMetadata, SectionInfo

MemoryFormat = Literal[
    "hexdump",
    "hex",
    "u32",
    "u64",
    "i8",
    "i16",
    "i32",
    "f32",
    "f64",
    "ascii",
    "utf16",
]

_HEX_RAW_PREVIEW_LIMIT = 4096


class MemoryReadResult(BaseModel):
    address: int
    file_offset: int | None
    section: str | None
    requested_length: int
    actual_length: int
    format: MemoryFormat
    data: Any
    hex_raw: str
    note: str | None = None


def _find_section_by_va(vaddr: int, metadata: BinaryMetadata) -> SectionInfo | None:
    for sec in metadata.sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= vaddr < sec.virtual_address + span:
            return sec
    return None


def _find_section_by_offset(file_offset: int, metadata: BinaryMetadata) -> SectionInfo | None:
    for sec in metadata.sections:
        if sec.raw_offset <= file_offset < sec.raw_offset + sec.raw_size:
            return sec
    return None


def _format_hexdump(buf: bytes, base_address: int) -> str:
    lines: list[str] = []
    for off in range(0, len(buf), 16):
        chunk = buf[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"0x{base_address + off:012x}: {hex_part:<47} |{ascii_part}|")
    return "\n".join(lines)


def _format_ascii(buf: bytes) -> str:
    trimmed = buf.rstrip(b"\x00")
    return "".join(
        chr(b) if (0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D)) else "." for b in trimmed
    )


def _format_utf16(buf: bytes, endianness: str) -> str:
    even_len = len(buf) - (len(buf) % 2)
    if even_len == 0:
        return ""
    encoding = "utf-16be" if endianness == "big" else "utf-16le"
    decoded = buf[:even_len].decode(encoding, errors="replace").rstrip("\x00")
    return "".join(ch if (ch.isprintable() or ch in "\t\n\r") else "." for ch in decoded)


def _format_memory(
    buf: bytes,
    *,
    base_address: int,
    fmt: MemoryFormat,
    endianness: str,
) -> Any:
    if fmt == "hexdump":
        return _format_hexdump(buf, base_address)
    if fmt == "hex":
        return buf.hex()
    if fmt == "u32":
        prefix = ">" if endianness == "big" else "<"
        count = len(buf) // 4
        return list(struct.unpack(f"{prefix}{count}I", buf[: count * 4]))
    if fmt == "u64":
        prefix = ">" if endianness == "big" else "<"
        count = len(buf) // 8
        return list(struct.unpack(f"{prefix}{count}Q", buf[: count * 8]))
    if fmt == "i8":
        return list(struct.unpack(f"{len(buf)}b", buf))
    if fmt == "i16":
        prefix = ">" if endianness == "big" else "<"
        count = len(buf) // 2
        return list(struct.unpack(f"{prefix}{count}h", buf[: count * 2]))
    if fmt == "i32":
        prefix = ">" if endianness == "big" else "<"
        count = len(buf) // 4
        return list(struct.unpack(f"{prefix}{count}i", buf[: count * 4]))
    if fmt == "f32":
        prefix = ">" if endianness == "big" else "<"
        count = len(buf) // 4
        return list(struct.unpack(f"{prefix}{count}f", buf[: count * 4]))
    if fmt == "f64":
        prefix = ">" if endianness == "big" else "<"
        count = len(buf) // 8
        return list(struct.unpack(f"{prefix}{count}d", buf[: count * 8]))
    if fmt == "ascii":
        return _format_ascii(buf)
    if fmt == "utf16":
        return _format_utf16(buf, endianness)
    raise ValueError(f"Unsupported memory format: {fmt}")


def read_sample_memory(
    path: Path,
    metadata: BinaryMetadata,
    *,
    address: int | None = None,
    file_offset: int | None = None,
    length: int = 256,
    fmt: MemoryFormat = "hexdump",
    max_bytes: int = 262144,
) -> MemoryReadResult:
    """Read bytes from a sample by virtual address (including .bss zero-fill) or file offset."""
    if length <= 0:
        raise ValueError(f"length must be positive, got {length}")
    if max_bytes <= 0:
        raise ValueError(f"max_bytes must be positive, got {max_bytes}")

    raw = path.read_bytes()
    read_len = min(length, max_bytes)
    notes: list[str] = []
    if length > max_bytes:
        notes.append(f"clamped to max_bytes={max_bytes}")

    section_name: str | None = None
    resolved_file_offset: int | None = None
    effective_address: int

    if file_offset is not None:
        if file_offset < 0 or file_offset >= len(raw):
            raise ValueError(
                f"File offset 0x{file_offset:x} is outside sample bounds ({len(raw)} bytes)"
            )
        buf = raw[file_offset : file_offset + read_len]
        resolved_file_offset = file_offset
        sec = _find_section_by_offset(file_offset, metadata)
        if sec is not None:
            section_name = sec.name
            effective_address = (
                address
                if address is not None
                else sec.virtual_address + (file_offset - sec.raw_offset)
            )
        else:
            effective_address = address if address is not None else file_offset
    else:
        if address is not None:
            target_va = address
        elif metadata.entry_point and _find_section_by_va(metadata.entry_point, metadata) is not None:
            target_va = metadata.entry_point
        else:
            target_va = 0

        sec = _find_section_by_va(target_va, metadata)
        if sec is not None:
            section_name = sec.name
            effective_address = target_va
            sec_span = max(sec.virtual_size, sec.raw_size)
            delta = target_va - sec.virtual_address
            to_read = min(read_len, sec_span - delta)

            if delta < sec.raw_size:
                resolved_file_offset = sec.raw_offset + delta
                file_take = min(to_read, sec.raw_size - delta)
                file_slice = (
                    raw[resolved_file_offset : resolved_file_offset + file_take]
                    if 0 <= resolved_file_offset < len(raw)
                    else b""
                )
                if len(file_slice) < to_read:
                    buf = file_slice + b"\x00" * (to_read - len(file_slice))
                    notes.append("zero-filled virtual/bss tail")
                else:
                    buf = file_slice
            else:
                resolved_file_offset = None
                buf = b"\x00" * to_read
                notes.append("zero-filled virtual/bss tail")
        elif not metadata.sections:
            if target_va < 0 or target_va >= len(raw):
                raise ValueError(
                    f"Address 0x{target_va:x} is outside sample bounds ({len(raw)} bytes)"
                )
            resolved_file_offset = target_va
            effective_address = target_va
            buf = raw[target_va : target_va + read_len]
        else:
            raise ValueError(f"Virtual address 0x{target_va:x} is not mapped in any section")

    formatted = _format_memory(
        buf,
        base_address=effective_address,
        fmt=fmt,
        endianness=metadata.endianness,
    )
    if len(buf) > _HEX_RAW_PREVIEW_LIMIT:
        notes.append(
            f"hex_raw is a {_HEX_RAW_PREVIEW_LIMIT}-byte preview of {len(buf)} bytes"
        )
    return MemoryReadResult(
        address=effective_address,
        file_offset=resolved_file_offset,
        section=section_name,
        requested_length=length,
        actual_length=len(buf),
        format=fmt,
        data=formatted,
        hex_raw=buf[:_HEX_RAW_PREVIEW_LIMIT].hex(),
        note="; ".join(notes) if notes else None,
    )
