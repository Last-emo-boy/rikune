"""Tests for cryptographic and compression constant scanning."""

from __future__ import annotations

import gzip
import random
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from rikune.core.models import BinaryMetadata, SectionInfo
from rikune.static.crypto_scan import (
    AES_INV_SBOX,
    AES_RCON,
    AES_SBOX,
    BASE64_STANDARD,
    BASE64_URLSAFE,
    CHACHA20_SIGMA,
    CHACHA20_TAU,
    SM4_SBOX,
    XZ_MAGIC,
    ZSTD_MAGIC,
    scan_crypto_bytes,
    scan_crypto_constants,
)
from rikune.static.formats import parse_binary_metadata


def _crc32_table(poly: int) -> list[int]:
    tbl: list[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if (c & 1) else (c >> 1)
        tbl.append(c)
    return tbl


def test_aes_sbox_inv_sbox_and_rcon() -> None:
    assert len(AES_SBOX) == 256
    assert len(AES_INV_SBOX) == 256
    for i in range(256):
        assert AES_INV_SBOX[AES_SBOX[i]] == i

    pad = b"\x00" * 32
    buf = pad + AES_SBOX + pad + AES_INV_SBOX + pad + AES_RCON + pad + AES_SBOX[:32] + b"\xff" * 224
    hits = scan_crypto_bytes(buf)

    by_sig: dict[str, list[tuple[int, str, int]]] = {}
    for h in hits:
        by_sig.setdefault(h.signature, []).append((h.file_offset, h.confidence, h.byte_length))

    assert (32, "high", 256) in by_sig["aes_sbox"]
    # Truncated 32-byte S-Box prefix should be medium confidence
    trunc_offset = 32 + 256 + 32 + 256 + 32 + len(AES_RCON) + 32
    assert (trunc_offset, "medium", 32) in by_sig["aes_sbox"]

    assert by_sig["aes_inv_sbox"] == [(32 + 256 + 32, "high", 256)]
    assert by_sig["aes_rcon"] == [(32 + 256 + 32 + 256 + 32, "high", 10)]
    assert all(h.algorithm == "aes" and h.category == "symmetric_cipher" for h in hits)


def test_chacha20_sigma_and_tau() -> None:
    buf = b"\xaa" * 16 + CHACHA20_SIGMA + b"\xbb" * 16 + CHACHA20_TAU
    hits = scan_crypto_bytes(buf)
    assert [(h.algorithm, h.signature, h.file_offset, h.confidence, h.byte_length) for h in hits] == [
        ("chacha20", "chacha20_sigma", 16, "high", 16),
        ("chacha20", "chacha20_tau", 48, "high", 16),
    ]


def test_sha256_sha1_md5_le_and_be() -> None:
    sha256_iv_4 = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)
    sha256_iv_8 = sha256_iv_4 + (0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
    sha256_k_4 = (0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
    sha1_iv_5 = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
    md5_t_4 = (0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)

    sep = b"\x00" * 16
    buf = (
        sep
        + struct.pack("<8I", *sha256_iv_8)
        + sep
        + struct.pack(">4I", *sha256_iv_4)
        + sep
        + struct.pack("<4I", *sha256_k_4)
        + sep
        + struct.pack(">4I", *sha256_k_4)
        + sep
        + struct.pack("<5I", *sha1_iv_5)
        + sep
        + struct.pack(">4I", *sha1_iv_5[:4])
        + sep
        + struct.pack("<4I", *md5_t_4)
        + sep
        + struct.pack(">4I", *md5_t_4)
    )
    hits = scan_crypto_bytes(buf)
    found = {(h.algorithm, h.signature, h.byte_length, h.confidence) for h in hits}

    assert ("sha256", "sha256_iv_le", 32, "high") in found
    assert ("sha256", "sha256_iv_be", 16, "high") in found
    assert ("sha256", "sha256_k_le", 16, "high") in found
    assert ("sha256", "sha256_k_be", 16, "high") in found
    assert ("sha1", "sha1_iv_le", 20, "high") in found
    assert ("sha1", "sha1_iv_be", 16, "high") in found
    assert ("md5", "md5_t_table_le", 16, "high") in found
    assert ("md5", "md5_t_table_be", 16, "high") in found
    assert all(h.category == "hash" for h in hits)


def test_crc32_ieee_and_castagnoli_le_and_be() -> None:
    ieee = _crc32_table(0xEDB88320)
    cast = _crc32_table(0x82F63B78)

    sep = b"\xff" * 16
    buf = (
        sep
        + struct.pack("<256I", *ieee)
        + sep
        + struct.pack(">4I", *ieee[:4])
        + sep
        + struct.pack("<256I", *cast)
        + sep
        + struct.pack(">4I", *cast[:4])
    )
    hits = scan_crypto_bytes(buf)
    found = {(h.algorithm, h.signature, h.byte_length, h.category) for h in hits}

    assert ("crc32", "crc32_ieee_table_le", 1024, "checksum") in found
    assert ("crc32", "crc32_ieee_table_be", 16, "checksum") in found
    assert ("crc32", "crc32c_table_le", 1024, "checksum") in found
    assert ("crc32", "crc32c_table_be", 16, "checksum") in found


def test_sm4_sbox_requires_full_verification() -> None:
    assert len(SM4_SBOX) == 256
    assert len(set(SM4_SBOX)) == 256
    assert SM4_SBOX[:16] == bytes.fromhex("d690e9fecce13db716b614c228fb2c05")

    # Prefix-only (corrupted after 16 bytes) should NOT trigger sm4_sbox
    partial_only = b"\x00" * 16 + SM4_SBOX[:16] + b"\x00" * 240
    assert scan_crypto_bytes(partial_only) == []

    # Full 256-byte S-Box triggers with high confidence
    full_buf = b"\x00" * 24 + SM4_SBOX + b"\x00" * 16
    hits = scan_crypto_bytes(full_buf)
    assert len(hits) == 1
    assert hits[0].algorithm == "sm4"
    assert hits[0].signature == "sm4_sbox"
    assert hits[0].file_offset == 24
    assert hits[0].confidence == "high"
    assert hits[0].byte_length == 256


def test_base64_alphabets() -> None:
    buf = b"\x00" * 8 + BASE64_STANDARD + b"\x00" * 8 + BASE64_URLSAFE
    hits = scan_crypto_bytes(buf)
    assert [(h.algorithm, h.signature, h.category, h.file_offset, h.byte_length) for h in hits] == [
        ("base64", "base64_standard", "encoding", 8, 64),
        ("base64", "base64_urlsafe", "encoding", 80, 64),
    ]


def test_compression_magics_and_gzip_validation() -> None:
    gz_payload = gzip.compress(b"rikune compression test payload " * 8)
    fake_gz = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\xff" * 32
    bzip2_hdr = b"BZh91AY&SY" + b"\x00" * 16

    sep = b"\x00" * 16
    buf = sep + ZSTD_MAGIC + sep + XZ_MAGIC + sep + bzip2_hdr + sep + gz_payload + sep + fake_gz
    hits = scan_crypto_bytes(buf)

    sigs = [(h.algorithm, h.signature, h.category) for h in hits]
    assert ("zstd", "zstd_magic", "compression") in sigs
    assert ("lzma", "xz_magic", "compression") in sigs
    assert ("bzip2", "bzip2_magic", "compression") in sigs
    assert sigs.count(("zlib", "gzip_header", "compression")) == 1


def test_tea_xtea_context_and_section_filtering() -> None:
    delta_le = struct.pack("<I", 0x9E3779B9)
    sum32_le = struct.pack("<I", 0xC6EF3720)
    delta_be = struct.pack(">I", 0x9E3779B9)
    neg_delta_be = struct.pack(">I", 0x61C88647)

    # Standalone 4-byte constant without metadata or TEA context should be ignored
    assert scan_crypto_bytes(b"\x00" * 32 + delta_le + b"\x00" * 32) == []

    # Paired constants without metadata trigger with high confidence
    paired = b"\x00" * 16 + delta_le + b"\x00" * 24 + sum32_le + b"\x00" * 32 + delta_be + neg_delta_be
    hits = scan_crypto_bytes(paired)
    sigs = {(h.signature, h.confidence) for h in hits}
    assert ("tea_delta_le", "high") in sigs
    assert ("tea_delta_be", "high") in sigs
    assert ("tea_neg_delta_be", "high") in sigs

    # With section metadata: header hit ignored, .rodata standalone hit is medium & deduplicated
    meta = BinaryMetadata(
        file_format="elf",
        sections=[
            SectionInfo(
                name=".rodata",
                virtual_address=0x402000,
                virtual_size=0x1000,
                raw_offset=0x100,
                raw_size=0x1000,
                entropy=3.0,
                permissions="r--",
            )
        ],
    )
    buf = bytearray(0x1200)
    buf[0x20:0x24] = delta_le  # in ELF header (outside sections) -> ignored
    buf[0x140:0x144] = delta_le  # in .rodata -> medium
    buf[0x800:0x804] = delta_le  # far away in same .rodata -> deduplicated per (sig, section)
    sec_hits = scan_crypto_bytes(bytes(buf), metadata=meta)
    assert len(sec_hits) == 1
    assert sec_hits[0].signature == "tea_delta_le"
    assert sec_hits[0].confidence == "medium"
    assert sec_hits[0].section == ".rodata"
    assert sec_hits[0].file_offset == 0x140
    assert sec_hits[0].virtual_address == 0x402040


def test_false_positive_resistance_and_max_hits() -> None:
    assert scan_crypto_bytes(b"") == []
    assert scan_crypto_bytes(b"\x00" * 131072) == []

    rng = random.Random(20260401)
    assert scan_crypto_bytes(rng.randbytes(131072)) == []

    # max_hits caps output deterministically in file_offset order
    many = (CHACHA20_SIGMA + b"\x00" * 8) * 10
    capped = scan_crypto_bytes(many, max_hits=3)
    assert len(capped) == 3
    assert [h.file_offset for h in capped] == [0, 24, 48]


def test_compiled_c_binary_virtual_address_and_section_resolution(tmp_path: Path) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available")

    sbox_c = ", ".join(f"0x{b:02x}" for b in AES_SBOX)
    src = tmp_path / "crypto_fixture.c"
    src.write_text(
        f"""\
#include <stdint.h>
#include <stdio.h>

static const uint8_t AES_SBOX[256] = {{ {sbox_c} }};
static const char CHACHA_CONST[16] = "expand 32-byte k";
static const uint32_t TEA_CONSTS[2] = {{ 0x9e3779b9u, 0xc6ef3720u }};

int main(int argc, char **argv) {{
    (void)argv;
    uint32_t acc = AES_SBOX[argc & 0xff] ^ (uint8_t)CHACHA_CONST[argc & 15] ^ TEA_CONSTS[argc & 1];
    printf("%u\\n", acc);
    return 0;
}}
""",
        encoding="utf-8",
    )

    out_bin = tmp_path / "crypto_fixture"
    subprocess.run([cc, "-O1", "-o", str(out_bin), str(src)], check=True)

    metadata = parse_binary_metadata(out_bin)
    assert metadata.file_format in ("macho", "elf", "pe")
    assert len(metadata.sections) > 0

    hits = scan_crypto_constants(out_bin, metadata=metadata)
    by_sig = {h.signature: h for h in hits}

    assert "aes_sbox" in by_sig
    assert "chacha20_sigma" in by_sig
    assert "tea_delta_le" in by_sig

    raw = out_bin.read_bytes()
    sec_by_name = {s.name: s for s in metadata.sections}

    for sig, expected_bytes in (
        ("aes_sbox", AES_SBOX),
        ("chacha20_sigma", CHACHA20_SIGMA),
        ("tea_delta_le", struct.pack("<I", 0x9E3779B9)),
    ):
        hit = by_sig[sig]
        assert hit.section is not None
        assert hit.virtual_address is not None
        assert hit.confidence == "high"
        assert raw[hit.file_offset : hit.file_offset + len(expected_bytes)] == expected_bytes

        sec = sec_by_name[hit.section]
        assert sec.raw_offset <= hit.file_offset < sec.raw_offset + sec.raw_size
        assert hit.virtual_address == sec.virtual_address + (hit.file_offset - sec.raw_offset)
