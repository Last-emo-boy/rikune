"""Regression tests for Milestone 19 external-benchmark-driven hardening."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from typer.testing import CliRunner

from rikune.backends.rizin import RizinBackend
from rikune.cli import app
from rikune.config import RikuneConfig
from rikune.core.models import BinaryMetadata, SectionInfo
from rikune.static.crypto_scan import AES_SBOX, SM4_SBOX, scan_crypto_bytes
from rikune.static.disasm import disassemble_bytes
from rikune.static.pattern import carve_embedded_payloads
from rikune.static.strings import extract_strings
from rikune.verify.stubs import normalize_symbol_name


def test_crypto_scan_detects_single_xor_and_two_share_constxor_tables() -> None:
    # 1. Single-byte XORed AES S-box
    single_masked = bytes(b ^ 0xA5 for b in AES_SBOX)
    # 2. Two-share adjacent XORed SM4 S-box (constxor pattern)
    share_a = bytes((i * 73 + 19) & 0xFF for i in range(256))
    share_b = bytes(a ^ s for a, s in zip(share_a, SM4_SBOX, strict=True))
    # 3. Inline 32-bit immediate ChaCha20 constants separated by instruction opcodes
    inline_chacha = (
        b"\xb8" + struct.pack("<I", 0x61707865)
        + b"\xbb" + struct.pack("<I", 0x3320646E)
        + b"\xb9" + struct.pack("<I", 0x79622D32)
        + b"\xba" + struct.pack("<I", 0x6B206574)
    )
    # 4. Inline ARIA-128 C1 round constants + Camellia Sigma1 constant
    inline_aria = (
        b"\xb8" + struct.pack("<I", 0x517CC1B7)
        + b"\xbb" + struct.pack("<I", 0x27220A94)
        + b"\xb9" + struct.pack("<I", 0xFE13ABE8)
        + b"\xba" + struct.pack("<I", 0xFA9A6EE0)
    )
    camellia_sigma = struct.pack("<Q", 0xA09E667F3BCC908B)
    blob = (
        (b"\x00" * 16)
        + single_masked
        + (b"\x00" * 16)
        + share_a
        + share_b
        + (b"\x00" * 16)
        + inline_chacha
        + (b"\x00" * 16)
        + inline_aria
        + (b"\x00" * 16)
        + camellia_sigma
    )
    hits = scan_crypto_bytes(blob)
    sigs = {h.signature for h in hits}
    assert "aes_sbox_single_xor_0xa5" in sigs
    assert "sm4_sbox_xor_masked" in sigs
    assert "chacha20_sigma_inline_imm" in sigs
    assert "aria_ck1_inline_imm" in sigs
    assert "camellia_sigma1_le" in sigs


def test_carve_firmware_uimage_squashfs_and_fdt(tmp_path: Path) -> None:
    # Build a valid U-Boot uImage with real header CRC32
    payload = b"\xde\xad\xbe\xef" * 16
    hdr = bytearray(64)
    struct.pack_into(
        ">IIIIIIIBBBB",
        hdr,
        0,
        0x27051956,  # ih_magic
        0,           # ih_hcrc placeholder
        0x65000000,  # ih_time
        len(payload),
        0x80000000,  # ih_load
        0x80000000,  # ih_ep
        zlib.crc32(payload) & 0xFFFFFFFF,
        5,           # Linux
        5,           # MIPS
        2,           # Kernel
        0,           # None
    )
    hdr[32:44] = b"Linux-Kernel"
    struct.pack_into(">I", hdr, 4, zlib.crc32(hdr) & 0xFFFFFFFF)
    uimage = bytes(hdr) + payload

    # Build a valid SquashFS v4 superblock (128 bytes)
    sqsh = bytearray(128)
    sqsh[0:4] = b"hsqs"
    struct.pack_into("<IIIIHHHHHH", sqsh, 4, 12, 0, 131072, 0, 4, 17, 0, 0, 4, 0)
    struct.pack_into("<Q", sqsh, 40, len(sqsh))

    # Build a valid FDT header (64 bytes)
    fdt = bytearray(64)
    struct.pack_into(">IIIIIII", fdt, 0, 0xD00DFEED, 64, 40, 56, 40, 17, 16)

    fw_path = tmp_path / "router.bin"
    fw_path.write_bytes(b"\xff" * 64 + uimage + b"\x00" * 32 + bytes(sqsh) + b"\x00" * 16 + bytes(fdt))

    res = carve_embedded_payloads(fw_path, derive=False, min_size=32)
    kinds = {p.kind for p in res.payloads}
    assert {"uimage", "squashfs", "fdt"}.issubset(kinds)


def test_disasm_annotates_nobits_bss_without_file_aliasing() -> None:
    # mov eax, dword ptr [rip + 0x1000] -> target 0x2006 (inside .bss)
    code = b"\x8b\x05\x00\x10\x00\x00"
    meta = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(name=".text", virtual_address=0x1000, virtual_size=0x100, raw_offset=0, raw_size=0x100, entropy=5.0, permissions="r-x"),
            SectionInfo(name=".bss", virtual_address=0x2000, virtual_size=0x200, raw_offset=0, raw_size=0, entropy=0.0, permissions="rw-"),
        ],
    )
    insns = disassemble_bytes(code, arch="x86_64", base_address=0x1000, metadata=meta, raw_bytes=b"GCC: (Ubuntu 11.4.0)" * 20)
    assert len(insns) == 1
    assert insns[0].comment == "0x2006 -> [.bss]"


def test_strings_prioritizes_non_executable_sections(tmp_path: Path) -> None:
    bin_path = tmp_path / "sample.bin"
    bin_path.write_bytes(b"EXEC_NOISE_1\x00\x00\x00\x00DATA_SIGNAL_1\x00\x00\x00")
    meta = BinaryMetadata(
        file_format="pe",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(name=".text", virtual_address=0x1000, virtual_size=16, raw_offset=0, raw_size=16, entropy=5.0, permissions="r-x"),
            SectionInfo(name=".rdata", virtual_address=0x2000, virtual_size=16, raw_offset=16, raw_size=16, entropy=4.0, permissions="r--"),
        ],
    )
    hits = extract_strings(bin_path, metadata=meta, limit=10)
    assert [h.value for h in hits] == ["DATA_SIGNAL_1", "EXEC_NOISE_1"]


def test_rizin_resolve_target_prefers_exact_address_over_overlapping_span(
    tmp_path: Path,
    monkeypatch: object,
) -> None:
    cfg = RikuneConfig(home=tmp_path / "home")
    rz = RizinBackend(cfg)
    fake_fns = [
        {"offset": 0x1870, "name": "entry.init0", "size": 137},
        {"offset": 0x1880, "name": "fcn.00001880", "size": 96},
        {"offset": 0x18F0, "name": "fcn.000018f0", "size": 64},
    ]
    rz._fn_cache["deadbeef"] = fake_fns
    addr, name, _ = rz._resolve_target(tmp_path / "dummy", "deadbeef", "0x1880")
    assert addr == 0x1880
    assert name == "fcn.00001880"
    # Address inside fcn.00001880 picks narrowest enclosing function (96B < 137B)
    addr2, name2, _ = rz._resolve_target(tmp_path / "dummy", "deadbeef", "0x1890")
    assert addr2 == 0x1880
    assert name2 == "fcn.00001880"


def test_fortified_glibc_chk_symbol_aliases() -> None:
    assert normalize_symbol_name("__printf_chk") == "printf"
    assert normalize_symbol_name("__fprintf_chk@plt") == "fprintf"
    assert normalize_symbol_name("__snprintf_chk@@GLIBC_2.3.4") == "snprintf"


def test_cli_mem_positional_len_and_new_xrefs_cfg_help(tmp_path: Path, monkeypatch: object) -> None:
    runner = CliRunner()
    monkeypatch.setenv("RIKUNE_HOME", str(tmp_path / "home"))  # type: ignore[attr-defined]
    sample = tmp_path / "blob.bin"
    sample.write_bytes(b"\x01\x02\x03\x04\x05\x06\x07\x08")

    r_mem = runner.invoke(app, ["mem", str(sample), "0x0", "4", "-f", "hex", "--json"])
    assert r_mem.exit_code == 0, r_mem.output
    assert "01020304" in r_mem.output

    r_xrefs = runner.invoke(app, ["xrefs", "--help"])
    assert r_xrefs.exit_code == 0
    r_cfg = runner.invoke(app, ["cfg", "--help"])
    assert r_cfg.exit_code == 0
