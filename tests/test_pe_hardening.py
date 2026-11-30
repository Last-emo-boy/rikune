"""Tests for PE64 hardening: VA import normalization, .pdata recovery, string filtering, heuristics, and YARA rules."""

from __future__ import annotations

import struct
from pathlib import Path

from rikune.core.models import BinaryMetadata, SampleRecord, SectionInfo
from rikune.engine import RikuneEngine
from rikune.static.formats import parse_binary_metadata
from rikune.static.heuristics import build_static_triage
from rikune.static.strings import extract_strings

IMAGE_BASE = 0x140000000
TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
PDATA_RVA = 0x3000
IAT_RVA = 0x2050
ASCII_STR_RVA = 0x2120
UTF16_STR_RVA = 0x2160


def _build_pe64_fixture(*, include_exception_dir: bool = True) -> bytes:
    """Build a minimal valid PE32+ binary with .text, .rdata (IAT + strings), and .pdata."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    stub = b"This program cannot be run in DOS mode.\r\r\n$"
    dos[0x40 : 0x40 + len(stub)] = stub

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 3, 0x65000000, 0, 0, 0xF0, 0x0022)

    opt_fixed = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B,  # PE32+
        14,
        0,
        0x200,  # SizeOfCode
        0x400,  # SizeOfInitializedData
        0,
        TEXT_RVA,  # AddressOfEntryPoint
        TEXT_RVA,  # BaseOfCode
        IMAGE_BASE,
        0x1000,  # SectionAlignment
        0x200,  # FileAlignment
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        0x4000,  # SizeOfImage
        0x200,  # SizeOfHeaders
        0,
        3,  # Subsystem CUI
        0x8160,  # DllCharacteristics (DYNAMIC_BASE | NX_COMPAT | ...)
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )

    # 3 valid RUNTIME_FUNCTION records + 4 invalid/duplicate records = 7 * 12 = 84 bytes
    pdata_records = [
        (0x1000, 0x1040, 0x21C0),  # valid: VA 0x140001000, size 0x40
        (0x1040, 0x10B0, 0x21D0),  # valid: VA 0x140001040, size 0x70
        (0x1100, 0x1120, 0x21E0),  # valid: VA 0x140001100, size 0x20
        (0x0000, 0x0000, 0x0000),  # invalid: zero begin_rva
        (0x1080, 0x1040, 0x21E8),  # invalid: end <= begin
        (0x1200, 0x2200000, 0x21F0),  # invalid: size > 0x1000000
        (0x1000, 0x1040, 0x21C0),  # duplicate begin_rva
    ]
    pdata_size = len(pdata_records) * 12

    dirs = bytearray(128)
    struct.pack_into("<II", dirs, 1 * 8, RDATA_RVA, 40)  # Import Directory
    if include_exception_dir:
        struct.pack_into("<II", dirs, 3 * 8, PDATA_RVA, pdata_size)  # Exception Directory
    struct.pack_into("<II", dirs, 12 * 8, IAT_RVA, 32)  # IAT (3 entries + null)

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
        + _sec_hdr(b".pdata", pdata_size, PDATA_RVA, 0x200, 0x600, 0x40000040)
    )
    headers = (bytes(dos) + pe_sig + coff + opt_fixed + bytes(dirs) + sec_hdrs).ljust(0x200, b"\x00")

    # .text: x64 prologue ASCII noise + ret
    text = bytearray(0x200)
    noise1 = b"@SUVWATAUAVAWH\x00"
    noise2 = b"AVWSH_NOISE_TEXT_ONLY\x00"
    text[0x04 : 0x04 + len(noise1)] = noise1
    text[0x20 : 0x20 + len(noise2)] = noise2
    text[0x40] = 0xC3

    # .rdata: Import table + real strings
    rdata = bytearray(0x200)
    ilt_off = 0x30
    iat_off = IAT_RVA - RDATA_RVA  # 0x50
    dll_off = 0x78
    fn1_off = 0x90
    fn2_off = 0xB0
    fn3_off = 0xD0

    struct.pack_into(
        "<IIIII",
        rdata,
        0x00,
        RDATA_RVA + ilt_off,
        0,
        0,
        RDATA_RVA + dll_off,
        RDATA_RVA + iat_off,
    )
    thunk_rvas = (RDATA_RVA + fn1_off, RDATA_RVA + fn2_off, RDATA_RVA + fn3_off, 0)
    struct.pack_into("<QQQQ", rdata, ilt_off, *thunk_rvas)
    struct.pack_into("<QQQQ", rdata, iat_off, *thunk_rvas)

    dll_name = b"KERNEL32.dll\x00"
    rdata[dll_off : dll_off + len(dll_name)] = dll_name

    for off, name in (
        (fn1_off, b"GetThreadContext\x00"),
        (fn2_off, b"VirtualProtect\x00"),
        (fn3_off, b"GetTickCount64\x00"),
    ):
        entry = struct.pack("<H", 0) + name
        rdata[off : off + len(entry)] = entry

    real_ascii = b"https://c2.example.invalid/stage2\x00"
    ascii_off = ASCII_STR_RVA - RDATA_RVA
    rdata[ascii_off : ascii_off + len(real_ascii)] = real_ascii

    real_utf16 = "ConfigRegistryKey".encode("utf-16le") + b"\x00\x00"
    utf16_off = UTF16_STR_RVA - RDATA_RVA
    rdata[utf16_off : utf16_off + len(real_utf16)] = real_utf16

    # .pdata
    pdata = bytearray(0x200)
    for idx, (begin_rva, end_rva, unwind_rva) in enumerate(pdata_records):
        struct.pack_into("<III", pdata, idx * 12, begin_rva, end_rva, unwind_rva)

    return headers + bytes(text) + bytes(rdata) + bytes(pdata)


def test_pe64_import_addresses_normalized_to_va(tmp_path: Path) -> None:
    pe_path = tmp_path / "sample64.exe"
    pe_path.write_bytes(_build_pe64_fixture())

    meta = parse_binary_metadata(pe_path)
    assert meta.file_format == "pe"
    assert meta.arch == "x86_64"
    assert meta.bits == 64
    assert meta.image_base == IMAGE_BASE

    by_name = {imp.name: imp for imp in meta.imports}
    assert set(by_name) == {"GetThreadContext", "VirtualProtect", "GetTickCount64"}
    assert by_name["GetThreadContext"].address == IMAGE_BASE + IAT_RVA
    assert by_name["VirtualProtect"].address == IMAGE_BASE + IAT_RVA + 8
    assert by_name["GetTickCount64"].address == IMAGE_BASE + IAT_RVA + 16
    for imp in meta.imports:
        assert imp.address is not None
        assert imp.address >= meta.image_base


def test_pe64_pdata_runtime_functions_recovered(tmp_path: Path) -> None:
    expected = [
        {"address": IMAGE_BASE + 0x1000, "size": 0x40, "name": f"pdata_{IMAGE_BASE + 0x1000:x}"},
        {"address": IMAGE_BASE + 0x1040, "size": 0x70, "name": f"pdata_{IMAGE_BASE + 0x1040:x}"},
        {"address": IMAGE_BASE + 0x1100, "size": 0x20, "name": f"pdata_{IMAGE_BASE + 0x1100:x}"},
    ]

    pe_with_dir = tmp_path / "with_exc_dir.exe"
    pe_with_dir.write_bytes(_build_pe64_fixture(include_exception_dir=True))
    meta_dir = parse_binary_metadata(pe_with_dir)
    assert meta_dir.extra["pdata_functions"] == expected

    # Fallback to .pdata section when Exception DataDirectory is absent/zeroed
    pe_sec_only = tmp_path / "pdata_sec_only.exe"
    pe_sec_only.write_bytes(_build_pe64_fixture(include_exception_dir=False))
    meta_sec = parse_binary_metadata(pe_sec_only)
    assert meta_sec.extra["pdata_functions"] == expected


def test_extract_strings_virtual_address_section_and_exclude_executable(tmp_path: Path) -> None:
    pe_path = tmp_path / "strings64.exe"
    pe_path.write_bytes(_build_pe64_fixture())
    meta = parse_binary_metadata(pe_path)

    # Filter to .rdata only
    rdata_hits = extract_strings(pe_path, metadata=meta, section=".rdata", limit=100)
    assert len(rdata_hits) > 0
    assert all(h.section == ".rdata" for h in rdata_hits)

    ascii_hit = next(h for h in rdata_hits if h.value == "https://c2.example.invalid/stage2")
    assert ascii_hit.encoding == "ascii"
    assert ascii_hit.virtual_address == IMAGE_BASE + ASCII_STR_RVA

    utf16_hit = next(h for h in rdata_hits if h.value == "ConfigRegistryKey")
    assert utf16_hit.encoding == "utf-16le"
    assert utf16_hit.virtual_address == IMAGE_BASE + UTF16_STR_RVA

    # Case-insensitive substring section match
    sub_hits = extract_strings(pe_path, metadata=meta, section="RDATA", limit=100)
    assert [h.value for h in sub_hits] == [h.value for h in rdata_hits]

    # exclude_executable=True removes .text noise while keeping .rdata strings
    non_exec_hits = extract_strings(pe_path, metadata=meta, exclude_executable=True, limit=100)
    non_exec_vals = {h.value for h in non_exec_hits}
    assert "@SUVWATAUAVAWH" not in non_exec_vals
    assert "AVWSH_NOISE_TEXT_ONLY" not in non_exec_vals
    assert "https://c2.example.invalid/stage2" in non_exec_vals
    assert "ConfigRegistryKey" in non_exec_vals

    # Default behavior preserves backward compatibility (includes .text strings)
    all_hits = extract_strings(pe_path, metadata=meta, limit=100)
    all_vals = {h.value for h in all_hits}
    assert "@SUVWATAUAVAWH" in all_vals
    text_hit = next(h for h in all_hits if h.value == "@SUVWATAUAVAWH")
    assert text_hit.section == ".text"
    assert text_hit.virtual_address == IMAGE_BASE + TEXT_RVA + 0x04


def test_build_static_triage_pe_heuristics_and_top_strings(tmp_path: Path) -> None:
    pe_path = tmp_path / "triage64.exe"
    pe_path.write_bytes(_build_pe64_fixture())
    meta = parse_binary_metadata(pe_path)
    sample = SampleRecord(
        sha256="a" * 64,
        filename=pe_path.name,
        size=pe_path.stat().st_size,
        file_format=meta.file_format,
        arch=meta.arch,
        bits=meta.bits,
        endianness=meta.endianness,
        stored_path=str(pe_path),
    )

    report = build_static_triage(sample, pe_path, meta)

    # .text noise is excluded from top_strings while real .rdata strings are retained
    assert "@SUVWATAUAVAWH" not in report.top_strings
    assert "AVWSH_NOISE_TEXT_ONLY" not in report.top_strings
    assert "https://c2.example.invalid/stage2" in report.top_strings

    # GetThreadContext & GetTickCount64 -> anti_debug (high)
    assert "anti_debug" in report.suspicious_imports
    assert "GetThreadContext" in report.suspicious_imports["anti_debug"]
    assert "GetTickCount64" in report.suspicious_imports["anti_debug"]
    anti_debug_finding = next(f for f in report.findings if f.kind == "imports_anti_debug")
    assert anti_debug_finding.severity == "high"

    # VirtualProtect -> memory_protection (medium)
    assert "memory_protection" in report.suspicious_imports
    assert "VirtualProtect" in report.suspicious_imports["memory_protection"]
    mem_prot_finding = next(f for f in report.findings if f.kind == "imports_memory_protection")
    assert mem_prot_finding.severity == "medium"


def test_build_static_triage_falls_back_when_only_executable_strings_exist(tmp_path: Path) -> None:
    blob_path = tmp_path / "exec_only.bin"
    payload = b"EXEC_ONLY_FALLBACK_STRING\x00" + b"\x90" * 64
    blob_path.write_bytes(payload)

    meta = BinaryMetadata(
        file_format="raw",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=0x401000,
                virtual_size=len(payload),
                raw_offset=0,
                raw_size=len(payload),
                entropy=1.0,
                permissions="r-x",
            )
        ],
    )
    sample = SampleRecord(
        sha256="b" * 64,
        filename=blob_path.name,
        size=len(payload),
        file_format="raw",
        stored_path=str(blob_path),
    )

    report = build_static_triage(sample, blob_path, meta)
    assert "EXEC_ONLY_FALLBACK_STRING" in report.top_strings


def test_default_yara_rules_drop_test_rule_and_keep_pe_file(engine: RikuneEngine, tmp_path: Path) -> None:
    pe_path = tmp_path / "yara64.exe"
    pe_path.write_bytes(_build_pe64_fixture())
    sample = engine.open_sample(pe_path)

    matches = engine.scan_yara(sample.sha256)
    rule_names = {m.rule for m in matches}
    assert "PE_File" in rule_names
    assert "Test_Rule" not in rule_names

    elf_path = tmp_path / "stub.elf"
    elf_path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    elf_sample = engine.open_sample(elf_path)
    elf_rules = {m.rule for m in engine.scan_yara(elf_sample.sha256)}
    assert "ELF_File" in elf_rules
    assert "PE_File" not in elf_rules

    macho_path = tmp_path / "stub.macho"
    macho_path.write_bytes(struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0))
    macho_sample = engine.open_sample(macho_path)
    macho_rules = {m.rule for m in engine.scan_yara(macho_sample.sha256)}
    assert "MachO_File" in macho_rules
    assert "PE_File" not in macho_rules
