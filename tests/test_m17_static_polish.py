"""Tests for M17 static polish: compact .pdata, PE TLS callbacks, top_strings filtering, memory formats, and disasm sizing."""

from __future__ import annotations

import math
import struct
from pathlib import Path

from rikune.core.models import BinaryMetadata, SampleRecord, SectionInfo
from rikune.static.disasm import disassemble_bytes, disassemble_sample
from rikune.static.formats import extract_pe64_pdata, parse_binary_metadata
from rikune.static.heuristics import build_static_triage
from rikune.static.memory import read_sample_memory

IMAGE_BASE = 0x140000000
TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
PDATA_RVA = 0x3000


def _build_pe64_with_pdata_and_tls(
    *,
    pdata_count: int = 200,
    tls_callbacks: list[int] | None = None,
) -> bytes:
    """Build a minimal valid PE32+ image with N .pdata records and optional TLS callbacks."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 3, 0x65000000, 0, 0, 0xF0, 0x0022)

    pdata_vsize = pdata_count * 12
    pdata_raw_size = max(0x200, ((pdata_vsize + 0x1FF) // 0x200) * 0x200)
    pdata_vspan = ((max(0x200, pdata_vsize) + 0xFFF) // 0x1000) * 0x1000
    size_of_image = PDATA_RVA + pdata_vspan

    opt_fixed = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B,  # PE32+
        14,
        0,
        0x200,
        0x200 + pdata_raw_size,
        0,
        TEXT_RVA,
        TEXT_RVA,
        IMAGE_BASE,
        0x1000,
        0x200,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        size_of_image,
        0x200,
        0,
        3,
        0x8160,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )

    dirs = bytearray(128)
    if pdata_count > 0:
        struct.pack_into("<II", dirs, 3 * 8, PDATA_RVA, pdata_vsize)  # Exception Directory
    if tls_callbacks:
        struct.pack_into("<II", dirs, 9 * 8, RDATA_RVA, 40)  # TLS Directory (PE32+: 40 bytes)

    def _sec_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_off: int, chars: int) -> bytes:
        return struct.pack(
            "<8sIIIIIIHHI",
            name.ljust(8, b"\x00"),
            vsize,
            rva,
            raw_size,
            raw_off,
            0,
            0,
            0,
            0,
            chars,
        )

    sec_hdrs = (
        _sec_hdr(b".text", 0x200, TEXT_RVA, 0x200, 0x200, 0x60000020)
        + _sec_hdr(b".rdata", 0x200, RDATA_RVA, 0x200, 0x400, 0x40000040)
        + _sec_hdr(b".pdata", max(12, pdata_vsize), PDATA_RVA, pdata_raw_size, 0x600, 0x40000040)
    )
    headers = (bytes(dos) + pe_sig + coff + opt_fixed + bytes(dirs) + sec_hdrs).ljust(0x200, b"\x00")

    text = bytearray(0x200)
    text[0] = 0xC3  # ret

    rdata = bytearray(0x200)
    if tls_callbacks:
        tls_index_va = IMAGE_BASE + RDATA_RVA + 0x80
        tls_callbacks_va = IMAGE_BASE + RDATA_RVA + 0x100
        # IMAGE_TLS_DIRECTORY64: StartRaw, EndRaw, AddressOfIndex, AddressOfCallBacks, ZeroFill, Chars
        struct.pack_into("<QQQQII", rdata, 0x00, 0, 0, tls_index_va, tls_callbacks_va, 0, 0)
        for idx, cb_va in enumerate(tls_callbacks):
            struct.pack_into("<Q", rdata, 0x100 + idx * 8, cb_va)
        struct.pack_into("<Q", rdata, 0x100 + len(tls_callbacks) * 8, 0)

    pdata = bytearray(pdata_raw_size)
    for idx in range(pdata_count):
        begin_rva = TEXT_RVA + idx * 0x20
        end_rva = begin_rva + 0x18
        unwind_rva = RDATA_RVA + 0x180
        struct.pack_into("<III", pdata, idx * 12, begin_rva, end_rva, unwind_rva)

    return headers + bytes(text) + bytes(rdata) + bytes(pdata)


# ---------------------------------------------------------------------------
# .pdata Compactness & On-Demand Extraction + PE TLS Callbacks
# ---------------------------------------------------------------------------


def test_pe64_large_pdata_is_compacted_and_extractable_on_demand(tmp_path: Path) -> None:
    pe_path = tmp_path / "large_pdata.exe"
    pe_path.write_bytes(_build_pe64_with_pdata_and_tls(pdata_count=200))

    meta = parse_binary_metadata(pe_path)
    assert meta.file_format == "pe"
    assert meta.extra["pdata_function_count"] == 200
    assert len(meta.extra["pdata_sample"]) == 16
    assert "pdata_functions" not in meta.extra

    # On-demand extraction recovers all 200 RUNTIME_FUNCTION records cleanly
    full_pdata = extract_pe64_pdata(pe_path)
    assert len(full_pdata) == 200
    assert full_pdata[0] == {
        "address": IMAGE_BASE + TEXT_RVA,
        "size": 0x18,
        "name": f"pdata_{IMAGE_BASE + TEXT_RVA:x}",
    }
    assert full_pdata[-1]["address"] == IMAGE_BASE + TEXT_RVA + 199 * 0x20

    # Also works when metadata is supplied, and returns [] for non-PE metadata
    assert len(extract_pe64_pdata(pe_path, metadata=meta)) == 200
    raw_meta = BinaryMetadata(file_format="raw", arch="unknown", bits=0)
    assert extract_pe64_pdata(pe_path, metadata=raw_meta) == []


def test_pe64_tls_callbacks_extracted_and_surfaced_in_triage(tmp_path: Path) -> None:
    callbacks = [IMAGE_BASE + TEXT_RVA + 0x10, IMAGE_BASE + TEXT_RVA + 0x40]
    pe_path = tmp_path / "tls_sample.exe"
    pe_path.write_bytes(_build_pe64_with_pdata_and_tls(pdata_count=2, tls_callbacks=callbacks))

    meta = parse_binary_metadata(pe_path)
    assert meta.extra["has_tls"] is True
    assert meta.extra["tls_callbacks"] == callbacks

    sample = SampleRecord(
        sha256="d" * 64,
        filename=pe_path.name,
        size=pe_path.stat().st_size,
        file_format=meta.file_format,
        arch=meta.arch,
        bits=meta.bits,
        endianness=meta.endianness,
        stored_path=str(pe_path),
    )
    report = build_static_triage(sample, pe_path, meta)
    tls_finding = next((f for f in report.findings if f.kind == "tls_callbacks"), None)
    assert tls_finding is not None
    assert tls_finding.severity == "medium"
    assert tls_finding.evidence["callbacks"] == [hex(cb) for cb in callbacks]


# ---------------------------------------------------------------------------
# Signed Integer & Floating-Point Memory Formats + Large hex_raw Preview Note
# ---------------------------------------------------------------------------


def test_read_sample_memory_signed_int_and_float_formats_le_and_be(tmp_path: Path) -> None:
    for endianness, prefix in (("little", "<"), ("big", ">")):
        payload = bytearray()
        payload += struct.pack("4b", -128, -1, 0, 127)  # offset 0x00: i8
        payload += struct.pack(f"{prefix}3h", -32768, -42, 12345)  # offset 0x04: i16
        payload += struct.pack(f"{prefix}2i", -1000000, 424242)  # offset 0x0A: i32
        payload += struct.pack(f"{prefix}2f", -3.25, 1.5)  # offset 0x12: f32
        payload += struct.pack(f"{prefix}2d", -123456.789, 3.141592653589793)  # offset 0x1A: f64

        blob = tmp_path / f"typed_{endianness}.bin"
        blob.write_bytes(bytes(payload))
        meta = BinaryMetadata(
            file_format="raw",
            arch="x86_64",
            bits=64,
            endianness="big" if endianness == "big" else "little",
        )

        i8_res = read_sample_memory(blob, meta, file_offset=0x00, length=4, fmt="i8")
        assert i8_res.data == [-128, -1, 0, 127]

        i16_res = read_sample_memory(blob, meta, file_offset=0x04, length=6, fmt="i16")
        assert i16_res.data == [-32768, -42, 12345]

        i32_res = read_sample_memory(blob, meta, file_offset=0x0A, length=8, fmt="i32")
        assert i32_res.data == [-1000000, 424242]

        f32_res = read_sample_memory(blob, meta, file_offset=0x12, length=8, fmt="f32")
        assert len(f32_res.data) == 2
        assert math.isclose(f32_res.data[0], -3.25, rel_tol=1e-6)
        assert math.isclose(f32_res.data[1], 1.5, rel_tol=1e-6)

        f64_res = read_sample_memory(blob, meta, file_offset=0x1A, length=16, fmt="f64")
        assert len(f64_res.data) == 2
        assert math.isclose(f64_res.data[0], -123456.789, rel_tol=1e-12)
        assert math.isclose(f64_res.data[1], 3.141592653589793, rel_tol=1e-12)


def test_read_sample_memory_large_hex_full_data_and_preview_note(tmp_path: Path) -> None:
    blob = tmp_path / "bulk_table.bin"
    raw = bytes((i * 37) & 0xFF for i in range(100_000))
    blob.write_bytes(raw)
    meta = BinaryMetadata(file_format="raw", arch="x86_64", bits=64)

    res = read_sample_memory(blob, meta, file_offset=0, length=8192, fmt="hex")
    assert res.actual_length == 8192
    assert len(res.data) == 16384
    assert res.data == raw[:8192].hex()
    assert len(res.hex_raw) == 4096 * 2
    assert res.note is not None
    assert "hex_raw" in res.note
    assert "4096" in res.note

    # Default max_bytes is now 256 KiB, so a 96 KiB bulk read succeeds without clamping
    bulk = read_sample_memory(blob, meta, file_offset=0, length=98304, fmt="hex")
    assert bulk.actual_length == 98304
    assert len(bulk.data) == 98304 * 2


# ---------------------------------------------------------------------------
# Disassembly Window Auto-Sizing & Truncated Multi-Byte Tail Handling
# ---------------------------------------------------------------------------


def test_disassemble_sample_auto_sizes_window_for_max_instructions(tmp_path: Path) -> None:
    # 60 x 10-byte x86_64 `movabs rax, 0x1122334455667788` instructions = 600 bytes (> old 256-byte default)
    movabs_insn = bytes.fromhex("48b88877665544332211")
    code = movabs_insn * 60

    sample_path = tmp_path / "long_func.bin"
    sample_path.write_bytes(code)
    meta = BinaryMetadata(
        file_format="raw",
        arch="x86_64",
        bits=64,
        entry_point=0x401000,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=0x401000,
                virtual_size=len(code),
                raw_offset=0,
                raw_size=len(code),
                entropy=4.0,
                permissions="r-x",
            )
        ],
    )

    insns = disassemble_sample(sample_path, meta, address=0x401000, byte_length=None, max_instructions=50)
    assert len(insns) == 50
    assert all(i.mnemonic == "movabs" for i in insns)
    assert insns[-1].address == 0x401000 + 49 * 10


def test_disassemble_stops_cleanly_on_truncated_multibyte_tail() -> None:
    # 32 NOPs followed by a truncated 5-byte `call rel32` (\xe8\x01\x02) at the end of a window
    chunk = b"\x90" * 32 + b"\xe8\x01\x02"
    insns = disassemble_bytes(chunk, arch="x86_64", base_address=0x401000, max_instructions=64)

    assert len(insns) == 32
    assert all(i.mnemonic == "nop" for i in insns)
    assert not any(i.mnemonic == ".byte" for i in insns)


# ---------------------------------------------------------------------------
# High-Signal top_strings Readability Filtering
# ---------------------------------------------------------------------------


def test_build_static_triage_filters_high_entropy_symbol_garbage_from_top_strings(
    tmp_path: Path,
) -> None:
    garbage_strings = [
        b"~qN`3*v",
        b"~qN\\`3*v",
        b"!@#$%^&*()",
        b"x~{|}z;<>?",
        b"1$%2^&3*+",
    ]
    readable_strings = [
        b"https://telemetry.example.invalid/checkin",
        b"InitializeSessionKey",
        b"Error: handshake verification failed",
    ]
    payload = b"\x00".join(garbage_strings + readable_strings) + b"\x00"
    blob_path = tmp_path / "noisy_rdata.bin"
    blob_path.write_bytes(payload)

    meta = BinaryMetadata(
        file_format="raw",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(
                name=".rdata",
                virtual_address=0x402000,
                virtual_size=len(payload),
                raw_offset=0,
                raw_size=len(payload),
                entropy=5.0,
                permissions="r--",
            )
        ],
    )
    sample = SampleRecord(
        sha256="e" * 64,
        filename=blob_path.name,
        size=len(payload),
        file_format="raw",
        stored_path=str(blob_path),
    )

    report = build_static_triage(sample, blob_path, meta)
    for expected in readable_strings:
        assert expected.decode("ascii") in report.top_strings
    for noise in garbage_strings:
        assert noise.decode("ascii") not in report.top_strings
