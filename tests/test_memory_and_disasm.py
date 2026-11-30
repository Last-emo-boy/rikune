"""Tests for structured memory reads and smart Capstone disassembly."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    ExportEntry,
    ImportEntry,
    SectionInfo,
)
from rikune.static.disasm import disassemble_bytes, disassemble_sample
from rikune.static.memory import read_sample_memory


def _make_sample_and_metadata(
    tmp_path: Path,
    *,
    endianness: str = "little",
) -> tuple[Path, BinaryMetadata]:
    """Build a synthetic multi-section binary image on disk with .text, .rdata, and .data/.bss."""
    prefix = ">" if endianness == "big" else "<"
    utf16_enc = "utf-16be" if endianness == "big" else "utf-16le"

    # Layout in file (each raw block = 0x100 bytes):
    #   0x000..0x100 : .text  (VA 0x140001000, r-x)
    #   0x100..0x200 : .rdata (VA 0x14001f000, r--)
    #   0x200..0x210 : .data  (VA 0x140020000, rw-, raw_size=0x10, virtual_size=0x40 -> 0x30 .bss tail)
    text_bytes = (
        bytes.fromhex("ff1500100000")  # 0x140001000: call qword ptr [rip + 0x1000] -> 0x140002006
        + bytes.fromhex("488d05f3df0100")  # 0x140001006: lea rax, [rip + 0x1dff3] -> 0x14001f000
        + bytes.fromhex("e800010000")  # 0x14000100d: call 0x140001112
        + bytes.fromhex("eb02")  # 0x140001012: jmp 0x140001016
        + bytes.fromhex("9090")  # 0x140001014: nop; nop
        + bytes.fromhex("c3")  # 0x140001016: ret
    ).ljust(0x100, b"\x90")

    rdata_payload = bytearray(0x100)
    ascii_msg = b"SecretC2Beacon\x00"
    rdata_payload[0 : len(ascii_msg)] = ascii_msg

    # Structured u32 & u64 values at +0x20 and +0x40
    rdata_payload[0x20:0x28] = struct.pack(f"{prefix}2I", 0x11223344, 0xAABBCCDD)
    rdata_payload[0x40:0x50] = struct.pack(f"{prefix}2Q", 0x0102030405060708, 0xCAFEBABEDEADBEEF)

    # UTF-16 string at +0x60
    utf16_bytes = "WidePayload".encode(utf16_enc) + b"\x00\x00"
    rdata_payload[0x60 : 0x60 + len(utf16_bytes)] = utf16_bytes

    data_raw = bytes(range(0x10))

    sample = tmp_path / f"sample_{endianness}.bin"
    sample.write_bytes(text_bytes + bytes(rdata_payload) + data_raw)

    metadata = BinaryMetadata(
        file_format="pe",
        arch="x86_64",
        bits=64,
        endianness="big" if endianness == "big" else "little",
        entry_point=0x140001000,
        image_base=0x140000000,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=0x140001000,
                virtual_size=0x100,
                raw_offset=0x0,
                raw_size=0x100,
                entropy=4.0,
                permissions="r-x",
            ),
            SectionInfo(
                name=".rdata",
                virtual_address=0x14001F000,
                virtual_size=0x100,
                raw_offset=0x100,
                raw_size=0x100,
                entropy=3.5,
                permissions="r--",
            ),
            SectionInfo(
                name=".data",
                virtual_address=0x140020000,
                virtual_size=0x40,
                raw_offset=0x200,
                raw_size=0x10,
                entropy=2.0,
                permissions="rw-",
            ),
        ],
        imports=[
            ImportEntry(
                library="kernel32.dll",
                name="CheckRemoteDebuggerPresent",
                address=0x2006,  # RVA -> image_base + 0x2006 = 0x140002006
            ),
        ],
        exports=[
            ExportEntry(
                name="VerifyLicense",
                address=0x140001112,
                ordinal=1,
            ),
        ],
    )
    return sample, metadata


# ---------------------------------------------------------------------------
# Memory Reader Tests
# ---------------------------------------------------------------------------


def test_read_sample_memory_all_six_formats_little_and_big_endian(tmp_path: Path) -> None:
    sample, meta = _make_sample_and_metadata(tmp_path, endianness="little")

    # 1. hexdump via VA
    hd = read_sample_memory(sample, meta, address=0x14001F000, length=32, fmt="hexdump")
    assert hd.address == 0x14001F000
    assert hd.file_offset == 0x100
    assert hd.section == ".rdata"
    assert hd.actual_length == 32
    assert hd.format == "hexdump"
    lines = hd.data.splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("0x00014001f000: 53 65 63 72 65 74 43 32")
    assert "|SecretC2Beacon..|" in lines[0]
    assert lines[1].startswith("0x00014001f010:")

    # 2. hex via file_offset
    hx = read_sample_memory(sample, meta, file_offset=0x200, length=8, fmt="hex")
    assert hx.address == 0x140020000
    assert hx.file_offset == 0x200
    assert hx.section == ".data"
    assert hx.data == "0001020304050607"
    assert hx.hex_raw == "0001020304050607"

    # 3. u32 (little endian)
    u32_le = read_sample_memory(sample, meta, address=0x14001F020, length=8, fmt="u32")
    assert u32_le.data == [0x11223344, 0xAABBCCDD]

    # 4. u64 (little endian)
    u64_le = read_sample_memory(sample, meta, address=0x14001F040, length=16, fmt="u64")
    assert u64_le.data == [0x0102030405060708, 0xCAFEBABEDEADBEEF]

    # 5. ascii
    asc = read_sample_memory(sample, meta, address=0x14001F000, length=20, fmt="ascii")
    assert asc.data == "SecretC2Beacon"

    # 6. utf16 (little endian)
    u16_le = read_sample_memory(sample, meta, address=0x14001F060, length=24, fmt="utf16")
    assert u16_le.data == "WidePayload"

    # Big-endian u32, u64, utf16
    be_sample, be_meta = _make_sample_and_metadata(tmp_path, endianness="big")
    assert read_sample_memory(be_sample, be_meta, address=0x14001F020, length=8, fmt="u32").data == [
        0x11223344,
        0xAABBCCDD,
    ]
    assert read_sample_memory(be_sample, be_meta, address=0x14001F040, length=16, fmt="u64").data == [
        0x0102030405060708,
        0xCAFEBABEDEADBEEF,
    ]
    assert (
        read_sample_memory(be_sample, be_meta, address=0x14001F060, length=24, fmt="utf16").data
        == "WidePayload"
    )


def test_read_sample_memory_bss_zero_fill(tmp_path: Path) -> None:
    sample, meta = _make_sample_and_metadata(tmp_path)

    # Read crossing from raw_size (0x10) into virtual/bss tail (up to virtual_size 0x40)
    spanning = read_sample_memory(sample, meta, address=0x140020008, length=24, fmt="hex")
    assert spanning.section == ".data"
    assert spanning.file_offset == 0x208
    assert spanning.actual_length == 24
    assert spanning.data == "08090a0b0c0d0e0f" + ("00" * 16)
    assert spanning.note == "zero-filled virtual/bss tail"

    # Read purely inside the .bss tail beyond raw_size
    pure_bss = read_sample_memory(sample, meta, address=0x140020020, length=64, fmt="hex")
    assert pure_bss.section == ".data"
    assert pure_bss.file_offset is None
    assert pure_bss.requested_length == 64
    assert pure_bss.actual_length == 32  # clamped to remaining virtual_size (0x40 - 0x20)
    assert pure_bss.data == "00" * 32
    assert pure_bss.note == "zero-filled virtual/bss tail"


def test_read_sample_memory_bounds_and_limits(tmp_path: Path) -> None:
    sample, meta = _make_sample_and_metadata(tmp_path)

    with pytest.raises(ValueError, match="not mapped"):
        read_sample_memory(sample, meta, address=0xDEADBEEF, length=16)

    with pytest.raises(ValueError, match="outside sample bounds"):
        read_sample_memory(sample, meta, file_offset=0x99999, length=16)

    with pytest.raises(ValueError, match="outside sample bounds"):
        read_sample_memory(sample, meta, file_offset=-4, length=16)

    with pytest.raises(ValueError, match="positive"):
        read_sample_memory(sample, meta, address=0x14001F000, length=0)

    # hex_raw capped at 4096 bytes (8192 hex chars) and max_bytes respected
    big_blob = tmp_path / "big.bin"
    big_blob.write_bytes(b"\xAB" * 6000)
    raw_meta = BinaryMetadata(file_format="raw", arch="x86_64", bits=64)
    res = read_sample_memory(big_blob, raw_meta, file_offset=0, length=5000, fmt="hex", max_bytes=4500)
    assert res.requested_length == 5000
    assert res.actual_length == 4500
    assert len(res.hex_raw) == 4096 * 2
    assert res.note is not None and "max_bytes=4500" in res.note


# ---------------------------------------------------------------------------
# Smart Disassembly Tests
# ---------------------------------------------------------------------------


def test_disassemble_x64_rip_relative_import_string_and_export(tmp_path: Path) -> None:
    sample, meta = _make_sample_and_metadata(tmp_path)

    insns = disassemble_sample(sample, meta, address=0x140001000, byte_length=32, max_instructions=10)
    # 0: call qword ptr [rip + 0x1000] at 0x140001000 (size 6) -> 0x140002006
    assert insns[0].mnemonic == "call"
    assert insns[0].target_address == 0x140002006
    assert insns[0].comment == "0x140002006 -> import:CheckRemoteDebuggerPresent"

    # 1: lea rax, [rip + 0x1dff3] at 0x140001006 (size 7) -> 0x14001f000 (.rdata string)
    assert insns[1].mnemonic == "lea"
    assert insns[1].target_address == 0x14001F000
    assert insns[1].comment == "0x14001f000 -> 'SecretC2Beacon'"

    # 2: direct call 0x140001112 -> export:VerifyLicense
    assert insns[2].mnemonic == "call"
    assert insns[2].target_address == 0x140001112
    assert insns[2].comment == "0x140001112 -> export:VerifyLicense"

    # 3: direct jmp 0x140001016 -> target resolved, no redundant comment
    assert insns[3].mnemonic == "jmp"
    assert insns[3].target_address == 0x140001016
    assert insns[3].comment is None


def test_disassemble_live_annotations_and_unannotated_rip_fallback(tmp_path: Path) -> None:
    sample, meta = _make_sample_and_metadata(tmp_path)
    annotations = [
        AnnotationRecord(
            id="ann-1",
            sample_sha256="deadbeef",
            address=0x140001112,
            kind="rename",
            value="check_anti_debug_gate",
        ),
        AnnotationRecord(
            id="ann-2",
            sample_sha256="deadbeef",
            address=0x14001F000,
            kind="decoded_value",
            value="https://c2.invalid/v1",
        ),
    ]

    insns = disassemble_sample(
        sample,
        meta,
        address=0x140001000,
        byte_length=32,
        max_instructions=10,
        annotations=annotations,
    )
    assert insns[1].comment == "0x14001f000 -> decoded:https://c2.invalid/v1"
    assert insns[2].comment == "0x140001112 -> check_anti_debug_gate"

    # Bare RIP-relative instruction without metadata still records the computed hex target
    bare_lea = bytes.fromhex("488d0500100000")  # lea rax, [rip + 0x1000]
    bare_insns = disassemble_bytes(bare_lea, arch="x86_64", base_address=0x401000)
    assert len(bare_insns) == 1
    assert bare_insns[0].target_address == 0x402007
    assert bare_insns[0].comment == "0x402007"


def test_disassemble_x64_import_exact_va_and_no_exec_string_preview() -> None:
    # Import with full VA (e.g. ELF/Mach-O or already-rebased PE)
    meta = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        image_base=0x400000,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=0x401000,
                virtual_size=0x100,
                raw_offset=0,
                raw_size=0x100,
                entropy=4.0,
                permissions="r-x",
            ),
        ],
        imports=[
            ImportEntry(library="libc.so.6", name="ptrace", address=0x402006),
        ],
    )
    # 0x401000: call [rip + 0x1000] -> 0x402006; 0x401006: lea rax, [rip + 0x10] -> 0x40101d (.text!)
    code = bytes.fromhex("ff1500100000488d0510000000")
    raw = code.ljust(0x1D, b"\x90") + b"NotARdataString\x00"
    insns = disassemble_bytes(code, arch="x86_64", base_address=0x401000, metadata=meta, raw_bytes=raw)
    assert insns[0].target_address == 0x402006
    assert insns[0].comment == "0x402006 -> import:ptrace"
    # Executable section should NOT emit a string preview, only the computed hex address
    assert insns[1].target_address == 0x40101D
    assert insns[1].comment == "0x40101d"


def test_disassemble_arm64_adrp_add_ldr_and_branches() -> None:
    # Base VA = 0x100001000
    # 0x100001000: adrp x0, #0x100003000    (0xd0000000 -> page = 0x100003000)
    # 0x100001004: add  x0, x0, #0x123      (0x91048c00 -> target = 0x100003123; overwrites x0)
    # 0x100001008: ldr  x1, [x0, #0x40]     (0xf9402001 -> x0 was overwritten, must NOT resolve to 0x100003040)
    # 0x10000100c: adrp x2, #0x100003000    (0xd0000002 -> page = 0x100003000)
    # 0x100001010: ldr  x3, [x2, #0x40]     (0xf9402043 -> target = 0x100003040)
    # 0x100001014: bl   #0x100001114        (0x94000040 -> direct call)
    # 0x100001018: b    #0x100001038        (0x14000008 -> direct branch)
    code = struct.pack(
        "<IIIIIII",
        0xD0000000,
        0x91048C00,
        0xF9402001,
        0xD0000002,
        0xF9402043,
        0x94000040,
        0x14000008,
    )
    meta = BinaryMetadata(
        file_format="macho",
        arch="arm64",
        bits=64,
        image_base=0x100000000,
        sections=[
            SectionInfo(
                name="__cstring",
                virtual_address=0x100003000,
                virtual_size=0x200,
                raw_offset=0,
                raw_size=0x200,
                entropy=3.0,
                permissions="r--",
            ),
        ],
        imports=[
            ImportEntry(library="libSystem.B.dylib", name="sysctl", address=0x100003040),
        ],
    )
    raw = bytearray(0x200)
    msg = b"ARM64BannerString\x00"
    raw[0x123 : 0x123 + len(msg)] = msg

    annotations = [
        AnnotationRecord(
            id="arm-ann-1",
            sample_sha256="cafebabe",
            address=0x100001114,
            kind="rename",
            value="decrypt_payload",
        ),
    ]

    insns = disassemble_bytes(
        code,
        arch="arm64",
        base_address=0x100001000,
        metadata=meta,
        raw_bytes=bytes(raw),
        annotations=annotations,
    )

    assert insns[0].mnemonic == "adrp"
    assert insns[0].target_address is None

    assert insns[1].mnemonic == "add"
    assert insns[1].target_address == 0x100003123
    assert insns[1].comment == "0x100003123 -> 'ARM64BannerString'"

    assert insns[2].mnemonic == "ldr"
    assert insns[2].target_address is None

    assert insns[3].mnemonic == "adrp"
    assert insns[3].target_address is None

    assert insns[4].mnemonic == "ldr"
    assert insns[4].target_address == 0x100003040
    assert insns[4].comment == "0x100003040 -> import:sysctl"

    assert insns[5].mnemonic == "bl"
    assert insns[5].target_address == 0x100001114
    assert insns[5].comment == "0x100001114 -> decrypt_payload"

    assert insns[6].mnemonic == "b"
    assert insns[6].target_address == 0x100001038
    assert insns[6].comment is None
