"""Tests for wildcard byte search, static data xrefs, and embedded payload carving."""

from __future__ import annotations

import gzip
import io
import lzma
import platform
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

import pytest

from rikune.core.models import BinaryMetadata, SectionInfo
from rikune.core.workspace import compute_sha256_bytes
from rikune.engine import RikuneEngine
from rikune.static.formats import parse_binary_metadata
from rikune.static.pattern import (
    carve_embedded_payloads,
    compile_byte_pattern,
    find_data_xrefs,
    search_bytes_pattern,
)

_XREF_TEST_C = r"""
#include <stdint.h>
#include <stdio.h>

const uint64_t SECRET_TABLE[8] = {
    0x1122334455667788ULL,
    0x99aabbccddeeff00ULL,
    0xdeadbeefcafebabeULL,
    0x0123456789abcdefULL,
    0xfedcba9876543210ULL,
    0x13579bdf2468ace0ULL,
    0x0eca8642fdb97531ULL,
    0x55aa55aa55aa55aaULL,
};

__attribute__((noinline))
uint64_t lookup_secret(unsigned idx) {
    return SECRET_TABLE[idx & 7] ^ SECRET_TABLE[(idx + 1) & 7];
}

int main(int argc, char **argv) {
    (void)argv;
    printf("%llx\n", (unsigned long long)lookup_secret((unsigned)argc));
    return 0;
}
"""


def _build_minimal_pe64(code: bytes = b"\x48\x31\xc0\xc3") -> bytes:
    """Build a structurally valid minimal PE32+ (AMD64) binary of size 0x400."""
    e_lfanew = 0x80
    size_of_headers = 0x200
    raw_size = 0x200

    buf = bytearray(size_of_headers + raw_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # PE signature + COFF header
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    opt_hdr_size = 0xF0
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        0x8664,  # AMD64
        1,  # NumberOfSections
        0,
        0,
        0,
        opt_hdr_size,
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # Optional Header (PE32+)
    opt = e_lfanew + 24
    struct.pack_into("<H", buf, opt, 0x020B)  # PE32+
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", buf, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", buf, opt + 36, 0x200)  # FileAlignment
    struct.pack_into("<I", buf, opt + 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", buf, opt + 60, size_of_headers)  # SizeOfHeaders
    struct.pack_into("<H", buf, opt + 68, 3)  # IMAGE_SUBSYSTEM_WINDOWS_CUI
    struct.pack_into("<I", buf, opt + 108, 16)  # NumberOfRvaAndSizes

    # Section header (.text)
    sec = opt + opt_hdr_size
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into(
        "<IIIIIIHHI",
        buf,
        sec + 8,
        len(code),  # VirtualSize
        0x1000,  # VirtualAddress
        raw_size,  # SizeOfRawData
        size_of_headers,  # PointerToRawData
        0,
        0,
        0,
        0,
        0x60000020,  # CODE | EXECUTE | READ
    )
    buf[size_of_headers : size_of_headers + len(code)] = code
    return bytes(buf)


def _build_minimal_elf64(payload: bytes = b"\x90\x90\xc3") -> bytes:
    """Build a structurally valid minimal ELF64 binary with one PT_LOAD program header."""
    ehdr_size = 64
    phdr_size = 56
    code_off = 0x100
    total = code_off + 0x40
    buf = bytearray(total)

    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", buf, 16, 2, 0x3E, 1)  # ET_EXEC, EM_X86_64, EV_CURRENT
    struct.pack_into("<QQQ", buf, 24, 0x401000, ehdr_size, 0)  # e_entry, e_phoff, e_shoff
    struct.pack_into("<IHHHHHH", buf, 48, 0, ehdr_size, phdr_size, 1, 64, 0, 0)

    # Single PT_LOAD segment covering file [0, total)
    struct.pack_into("<IIQQQQQQ", buf, ehdr_size, 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    buf[code_off : code_off + len(payload)] = payload
    return bytes(buf)


def _build_sample_zip() -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("stage2/config.json", '{"c2": "127.0.0.1", "port": 8443}')
        zf.writestr("stage2/readme.txt", "embedded multi-file zip payload")
    return bio.getvalue()


# ---------------------------------------------------------------------------
# A. Wildcard Byte Pattern Search Tests
# ---------------------------------------------------------------------------


def test_search_bytes_pattern_exact_wildcards_nibbles_and_sections(tmp_path: Path) -> None:
    blob = bytearray(0x300)
    # .text at [0x100, 0x200) -> VA 0x401000
    blob[0x110:0x119] = bytes.fromhex("488b0511223344ffd0")
    blob[0x130:0x139] = bytes.fromhex("488b05aabbccddffd0")
    blob[0x150:0x159] = bytes.fromhex("65488b042560000000")
    # .rodata at [0x200, 0x300) -> VA 0x402000
    blob[0x210:0x219] = bytes.fromhex("488b0599887766ffd0")
    blob[0x240:0x244] = bytes.fromhex("7f454c46")
    blob[0x260:0x264] = bytes.fromhex("4a8bf5aa")

    sample = tmp_path / "sample.bin"
    sample.write_bytes(bytes(blob))
    meta = BinaryMetadata(
        file_format="raw",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=0x401000,
                virtual_size=0x100,
                raw_offset=0x100,
                raw_size=0x100,
                entropy=4.0,
                permissions="r-x",
            ),
            SectionInfo(
                name=".rodata",
                virtual_address=0x402000,
                virtual_size=0x100,
                raw_offset=0x200,
                raw_size=0x100,
                entropy=3.0,
                permissions="r--",
            ),
        ],
    )

    # Exact contiguous hex (PEB access pattern)
    peb_hits = search_bytes_pattern(sample, "65488b042560000000", metadata=meta, context_bytes=4)
    assert len(peb_hits) == 1
    assert peb_hits[0].file_offset == 0x150
    assert peb_hits[0].virtual_address == 0x401050
    assert peb_hits[0].section == ".text"
    assert peb_hits[0].matched_hex == "65488b042560000000"
    assert peb_hits[0].matched_hex in peb_hits[0].context_hex
    assert len(bytes.fromhex(peb_hits[0].context_hex)) == 9 + 8

    # Spaced exact hex
    elf_hits = search_bytes_pattern(sample, "7f 45 4c 46", metadata=meta)
    assert len(elf_hits) == 1
    assert elf_hits[0].file_offset == 0x240
    assert elf_hits[0].virtual_address == 0x402040
    assert elf_hits[0].section == ".rodata"

    # Full-byte '??' wildcards across whole file vs filtered to .text
    all_wild = search_bytes_pattern(sample, "48 8b 05 ?? ?? ?? ?? ff d0", metadata=meta)
    assert [h.file_offset for h in all_wild] == [0x110, 0x130, 0x210]
    assert [h.virtual_address for h in all_wild] == [0x401010, 0x401030, 0x402010]

    text_only = search_bytes_pattern(
        sample, "48 8B 05 ?? ?? ?? ?? FF D0", metadata=meta, section=".text"
    )
    assert [h.file_offset for h in text_only] == [0x110, 0x130]
    assert all(h.section == ".text" for h in text_only)

    # Single-nibble '?' wildcards + standalone '?' wildcard token
    nibble_hits = search_bytes_pattern(sample, "4? 8b ?5 ? ", metadata=meta, section=".rodata")
    assert any(h.file_offset == 0x260 and h.matched_hex == "4a8bf5aa" for h in nibble_hits)

    # Limit cap
    limited = search_bytes_pattern(sample, "48 8b 05 ? ? ? ? ff d0", metadata=meta, limit=2)
    assert len(limited) == 2


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "",
        "   ",
        "48 8b 0",
        "GG HH",
        "0x48 0x8b",
        "48 8b z?",
        "123",
    ],
)
def test_search_bytes_pattern_invalid_patterns_raise(tmp_path: Path, bad_pattern: str) -> None:
    sample = tmp_path / "dummy.bin"
    sample.write_bytes(b"\x00" * 16)
    with pytest.raises(ValueError):
        compile_byte_pattern(bad_pattern)
    with pytest.raises(ValueError):
        search_bytes_pattern(sample, bad_pattern)


# ---------------------------------------------------------------------------
# B. Static Data Cross-References Tests
# ---------------------------------------------------------------------------


def _compile_xref_binary(tmp_path: Path, extra_args: list[str] | None = None) -> Path | None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        return None
    src = tmp_path / "xref_target.c"
    src.write_text(_XREF_TEST_C, encoding="utf-8")
    suffix = "_".join(extra_args).replace("-", "").replace(" ", "_") if extra_args else "native"
    out_bin = tmp_path / f"xref_target_{suffix}"
    cmd = [cc, "-O1", *(extra_args or []), "-o", str(out_bin), str(src)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not out_bin.is_file():
        return None
    return out_bin


def test_find_data_xrefs_native_compiled_binary(tmp_path: Path) -> None:
    out_bin = _compile_xref_binary(tmp_path)
    if out_bin is None:
        pytest.skip("C compiler not available to build xref test fixture")

    meta = parse_binary_metadata(out_bin)
    # Locate SECRET_TABLE via its first 16 bytes in little-endian
    table_hits = search_bytes_pattern(
        out_bin,
        "88 77 66 55 44 33 22 11 00 ff ee dd cc bb aa 99",
        metadata=meta,
    )
    assert table_hits, "Could not locate SECRET_TABLE in compiled binary"
    table_va = table_hits[0].virtual_address
    assert table_va is not None

    xrefs = find_data_xrefs(out_bin, table_va, metadata=meta, range_size=64)
    assert len(xrefs) >= 1
    for hit in xrefs:
        assert table_va <= hit.target_address < table_va + 64
        assert hit.section is not None
        assert hit.mnemonic

    if meta.arch == "arm64":
        assert any(h.mnemonic in ("add", "adr", "ldr", "ldp") for h in xrefs)
    elif meta.arch == "x86_64":
        assert any(h.mnemonic in ("lea", "mov") for h in xrefs)


def test_find_data_xrefs_x86_64_compiled_binary(tmp_path: Path) -> None:
    extra = ["-arch", "x86_64"] if platform.system() == "Darwin" else None
    out_bin = _compile_xref_binary(tmp_path, extra_args=extra)
    if out_bin is None:
        pytest.skip("x86_64 C cross-compilation not available on this host")

    meta = parse_binary_metadata(out_bin)
    if meta.arch != "x86_64":
        pytest.skip(f"Compiled binary arch is {meta.arch}, not x86_64")

    table_hits = search_bytes_pattern(
        out_bin,
        "88 77 66 55 44 33 22 11 00 ff ee dd cc bb aa 99",
        metadata=meta,
    )
    assert table_hits and table_hits[0].virtual_address is not None
    table_va = table_hits[0].virtual_address

    xrefs = find_data_xrefs(out_bin, table_va, metadata=meta, range_size=64)
    assert len(xrefs) >= 1
    assert all(table_va <= h.target_address < table_va + 64 for h in xrefs)
    assert any(h.mnemonic in ("lea", "mov") and "rip" in h.op_str.lower() for h in xrefs)


def test_find_data_xrefs_synthetic_x86_abs_and_rip_operands(tmp_path: Path) -> None:
    # Assemble raw x86_64 code at VA 0x401000:
    # 0x401000: 48 8d 05 f9 1f 00 00   -> lea rax, [rip + 0x1ff9] (target = 0x403000)
    # 0x401007: bf 08 30 40 00         -> mov edi, 0x403008       (target = 0x403008)
    # 0x40100c: 8b 04 25 10 30 40 00   -> mov eax, [0x403010]     (target = 0x403010)
    # 0x401013: c3                     -> ret
    code = bytes.fromhex("488d05f91f0000bf083040008b042510304000c3")
    sample = tmp_path / "synth_x64.bin"
    sample.write_bytes(code)
    meta = BinaryMetadata(
        file_format="raw",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=0x401000,
                virtual_size=len(code),
                raw_offset=0,
                raw_size=len(code),
                entropy=5.0,
                permissions="r-x",
            )
        ],
    )

    exact = find_data_xrefs(sample, 0x403000, metadata=meta, range_size=1)
    assert len(exact) == 1
    assert exact[0].insn_address == 0x401000
    assert exact[0].target_address == 0x403000
    assert exact[0].mnemonic == "lea"

    table = find_data_xrefs(sample, 0x403000, metadata=meta, range_size=0x20)
    assert [(h.insn_address, h.target_address) for h in table] == [
        (0x401000, 0x403000),
        (0x401007, 0x403008),
        (0x40100C, 0x403010),
    ]

    with pytest.raises(ValueError):
        find_data_xrefs(sample, 0x403000, metadata=meta, range_size=0)


# ---------------------------------------------------------------------------
# C. Embedded Payload Carving & Lineage Tests
# ---------------------------------------------------------------------------


def test_carve_embedded_payloads_and_lineage(tmp_path: Path, engine: RikuneEngine) -> None:
    outer_pe = _build_minimal_pe64(b"\x90\xc3")
    embedded_zip = _build_sample_zip()
    embedded_gzip = gzip.compress(b"embedded gzip config payload\n" * 6)
    embedded_pe = _build_minimal_pe64(b"\x48\xc7\xc0\x37\x13\x00\x00\xc3")
    embedded_xz = lzma.compress(b"embedded xz stage2 payload\n" * 6, format=lzma.FORMAT_XZ)
    embedded_elf = _build_minimal_elf64()

    # Build container:
    # - offset 0: outer valid PE (MUST NOT be carved!)
    # - stray MZ / bogus PE / bogus ZIP / bogus Gzip noise (MUST NOT be carved!)
    # - valid ZIP + valid Gzip + valid PE32+ + valid XZ + valid ELF64 at offsets > 0
    container = bytearray(outer_pe)
    container.extend(b"\x00" * 32)
    # Stray MZ false positives (too short, bad e_lfanew, bad PE signature)
    container.extend(b"MZ\x90\x00not_a_real_pe_header" + b"\x00" * 64)
    bogus_mz = bytearray(0x100)
    bogus_mz[0:2] = b"MZ"
    struct.pack_into("<I", bogus_mz, 0x3C, 0x80)
    bogus_mz[0x80:0x84] = b"NOPE"
    container.extend(bogus_mz)
    # Bogus ZIP & Gzip magic noise
    container.extend(b"PK\x03\x04\x14\x00not_a_valid_zip" + b"\x00" * 32)
    container.extend(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03corrupted_deflate_bytes" + b"\x00" * 16)

    zip_off = len(container)
    container.extend(embedded_zip)
    container.extend(b"\xaa" * 24)

    gzip_off = len(container)
    container.extend(embedded_gzip)
    container.extend(b"\xbb" * 24)

    pe_off = len(container)
    container.extend(embedded_pe)
    container.extend(b"\xcc" * 24)

    xz_off = len(container)
    container.extend(embedded_xz)
    container.extend(b"\xdd" * 24)

    elf_off = len(container)
    container.extend(embedded_elf)

    host_path = tmp_path / "dropper_container.exe"
    host_path.write_bytes(bytes(container))

    # 1. Dry carve (derive=False): verify exact offsets, sizes, sha256, and zero false positives
    dry = carve_embedded_payloads(host_path, derive=False)
    assert dry.sample_sha256 == compute_sha256_bytes(bytes(container))
    assert dry.derived_count == 0
    assert dry.total_found == 5
    assert [(p.kind, p.offset, p.size) for p in dry.payloads] == [
        ("zip", zip_off, len(embedded_zip)),
        ("gzip", gzip_off, len(embedded_gzip)),
        ("pe", pe_off, len(embedded_pe)),
        ("xz", xz_off, len(embedded_xz)),
        ("elf", elf_off, len(embedded_elf)),
    ]
    assert [p.sha256 for p in dry.payloads] == [
        compute_sha256_bytes(embedded_zip),
        compute_sha256_bytes(embedded_gzip),
        compute_sha256_bytes(embedded_pe),
        compute_sha256_bytes(embedded_xz),
        compute_sha256_bytes(embedded_elf),
    ]
    assert all(p.confidence == "high" for p in dry.payloads)
    assert all(p.derived_sample_sha256 is None for p in dry.payloads)

    # 2. Kind filter
    filtered = carve_embedded_payloads(host_path, kinds=["zip", "pe"])
    assert [p.kind for p in filtered.payloads] == ["zip", "pe"]

    # 3. Derive into workspace & verify parent-child lineage
    parent_sample = engine.workspace.open_file(host_path)
    carved = carve_embedded_payloads(
        engine.workspace.sample_path(parent_sample),
        sample=parent_sample,
        workspace=engine.workspace,
        derive=True,
    )
    assert carved.total_found == 5
    assert carved.derived_count == 5
    assert all(p.derived_sample_sha256 == p.sha256 for p in carved.payloads)

    lineage = engine.workspace.lineage(parent_sample.sha256)
    assert lineage.sha256 == parent_sample.sha256
    child_by_sha = {child.sha256: child for child in lineage.children}
    assert set(child_by_sha) == {p.sha256 for p in carved.payloads}
    for payload in carved.payloads:
        child_node = child_by_sha[payload.sha256]
        assert child_node.size == payload.size
        assert child_node.derivation_note == f"carved embedded {payload.kind} at offset 0x{payload.offset:x}"

    # Verify carved gzip & zip child bytes on disk actually decompress / open cleanly
    zip_child_path = engine.workspace.sample_path(engine.workspace.resolve(compute_sha256_bytes(embedded_zip)))
    with zipfile.ZipFile(zip_child_path) as zf:
        assert sorted(zf.namelist()) == ["stage2/config.json", "stage2/readme.txt"]
    gz_child_path = engine.workspace.sample_path(engine.workspace.resolve(compute_sha256_bytes(embedded_gzip)))
    assert gzip.decompress(gz_child_path.read_bytes()) == b"embedded gzip config payload\n" * 6


def test_carve_zstd_bounded_to_next_header_and_eof(tmp_path: Path) -> None:
    zstd_frame = b"\x28\xb5\x2f\xfd\x00\x58\x00\x00" + b"\x41" * 24
    trailing_gzip = gzip.compress(b"after zstd")
    blob = b"\x00" * 16 + zstd_frame + trailing_gzip
    p = tmp_path / "zstd_and_gz.bin"
    p.write_bytes(blob)

    res = carve_embedded_payloads(p)
    assert [(h.kind, h.offset, h.size, h.confidence) for h in res.payloads] == [
        ("zstd", 16, len(zstd_frame), "medium"),
        ("gzip", 16 + len(zstd_frame), len(trailing_gzip), "high"),
    ]
