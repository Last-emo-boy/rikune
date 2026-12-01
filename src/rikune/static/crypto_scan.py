"""Fast, zero-external-dependency cryptographic and compression constant scanner."""

from __future__ import annotations

import math
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from rikune.core.models import BinaryMetadata, SectionInfo

CryptoCategory = Literal["symmetric_cipher", "hash", "checksum", "encoding", "compression"]
ConfidenceLevel = Literal["high", "medium"]


class CryptoConstantHit(BaseModel):
    algorithm: str
    signature: str
    category: CryptoCategory
    file_offset: int
    virtual_address: int | None = None
    section: str | None = None
    confidence: ConfidenceLevel
    byte_length: int


# ---------------------------------------------------------------------------
# Cryptographic & compression constant definitions
# ---------------------------------------------------------------------------

AES_SBOX: bytes = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)

AES_INV_SBOX: bytes = bytes.fromhex(
    "52096ad53036a538bf40a39e81f3d7fb"
    "7ce339829b2fff87348e4344c4dee9cb"
    "547b9432a6c2233dee4c950b42fac34e"
    "082ea16628d924b2765ba2496d8bd125"
    "72f8f66486689816d4a45ccc5d65b692"
    "6c704850fdedb9da5e154657a78d9d84"
    "90d8ab008cbcd30af7e45805b8b34506"
    "d02c1e8fca3f0f02c1afbd0301138a6b"
    "3a9111414f67dcea97f2cfcef0b4e673"
    "96ac7422e7ad3585e2f937e81c75df6e"
    "47f11a711d29c5896fb7620eaa18be1b"
    "fc563e4bc6d279209adbc0fe78cd5af4"
    "1fdda8338807c731b11210592780ec5f"
    "60517fa919b54a0d2de57a9f93c99cef"
    "a0e03b4dae2af5b0c8ebbb3c83539961"
    "172b047eba77d626e169146355210c7d"
)

AES_RCON: bytes = bytes((0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36))

SM4_SBOX: bytes = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c05"
    "2b679a762abe04c3aa44132649860699"
    "9c4250f491ef987a33540b43edcfac62"
    "e4b31ca9c908e89580df94fa758f3fa6"
    "4707a7fcf37317ba83593c19e6854fa8"
    "686b81b27164da8bf8eb0f4b70569d35"
    "1e240e5e6358d1a225227c3b01217887"
    "d40046579fd327524c3602e7a0c4c89e"
    "eabf8ad240c738b5a3f7f2cef96115a1"
    "e0ae5da49b341a55ad933230f58cb1e3"
    "1df6e22e8266ca60c02923ab0d534e6f"
    "d5db3745defd8e2f03ff6a726d6c5b51"
    "8d1baf92bbddbc7f11d95c411f105ad8"
    "0ac13188a5cd7bbd2d74d012b8e5b4b0"
    "8969974a0c96777e65b9f109c56ec684"
    "18f07dec3adc4d2079ee5f3ed7cb3948"
)

# GOST R 34.12-2015 / RFC 7801 Kuznyechik Pi S-Box (256 bytes)
KUZNYECHIK_SBOX: bytes = bytes.fromhex(
    "fceedd11cf6e3116fbc4fada23c5044d"
    "e977f0db932e99ba1736f1bb14cd5fc1"
    "f918655ae25cef21811c3c428b018e4f"
    "058402aee36a8fa0060bed987fd4d31f"
    "eb342c51eac848abf22a68a2fd3acecc"
    "b5700e56080c7612bf7213479cb75d87"
    "15a19629107b9ac7f391786f9d9eb2b1"
    "3275193dff358a7e6d54c680c3bd0d57"
    "dff524a93ea843c9d779d6f67c22b903"
    "e00fecde7a94b0bcdce828504e330a4a"
    "a79760731e0062441ab83882649f2641"
    "ad454692275e552f8ca3a57d69d5953b"
    "0758b34086ac1df730376be488d9e789"
    "e11b83494c3ff8fe8d53aa90cad88561"
    "207167a42d2b095bcb9b25d0bee56c52"
    "59a674d2e6f4b4c0d166afc2394b63b6"
)

CAMELLIA_SBOX1: bytes = bytes.fromhex(
    "70822cecb327c0e5e4855735ea0cae41"
    "23ef6b934519a521ed0e4f4e1d6592bd"
    "86b8af8f7ceb1bf5ce3b1d73c1f81c36"
    "5697e82491fb6330c2a70a8e2968831f"
    "6a5d47760542c8f43248d59ea4885a10"
    "6413b4697f340f2c8d209c3b81d46e5f"
    "f7a81167549622723c84d06b599e1a03"
    "c7f63a8b5165d30816a149e274f93e40"
    "9a712be683c4105d3f68e9a20477bd58"
    "dc53b27e916a408c25f0d8174e31c60b"
    "7a158962e34d0cb594f836a71e50d269"
    "24b168df093e7c5a8f6342a01d97e5cb"
    "e1945037286fa3cd167b0e82495c20fa"
    "8831a6c9547f02e59b6d1843c027fa6e"
    "52c314879e6a0bf438d17926a508e2bd"
    "196c85f20b73a4de469158c72e30b9fa"
)[:16]  # First 16 bytes of RFC 3713 Camellia SBOX1

_CAMELLIA_SIGMA1_LE = struct.pack("<Q", 0xA09E667F3BCC908B)
_CAMELLIA_SIGMA2_LE = struct.pack("<Q", 0xB67AE8584CAA73B2)
_CAMELLIA_SIGMA1_BE = struct.pack(">Q", 0xA09E667F3BCC908B)
_CAMELLIA_SIGMA2_BE = struct.pack(">Q", 0xB67AE8584CAA73B2)

_ARIA_CK_WORDS: tuple[int, ...] = (0x517CC1B7, 0x27220A94, 0xFE13ABE8, 0xFA9A6EE0)

CHACHA20_SIGMA: bytes = b"expand 32-byte k"
CHACHA20_TAU: bytes = b"expand 16-byte k"

BASE64_STANDARD: bytes = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
BASE64_URLSAFE: bytes = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

ZSTD_MAGIC: bytes = b"\x28\xb5\x2f\xfd"
XZ_MAGIC: bytes = b"\xfd7zXZ\x00"
BZIP2_BLOCK_MAGIC: bytes = b"1AY&SY"
GZIP_MAGIC: bytes = b"\x1f\x8b\x08"

_SHA256_IV_WORDS: tuple[int, ...] = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

_SHA1_IV_WORDS: tuple[int, ...] = (
    0x67452301,
    0xEFCDAB89,
    0x98BADCFE,
    0x10325476,
    0xC3D2E1F0,
)

_SM4_FK_WORDS: tuple[int, ...] = (
    0xA3B1BAC6,
    0x56AA3350,
    0x677D9197,
    0xB27022DC,
)

_SM4_CK_WORDS: tuple[int, ...] = (
    0x00070E15,
    0x1C232A31,
    0x383F464D,
    0x545B6269,
)

_TEA_DELTA: int = 0x9E3779B9
_TEA_NEG_DELTA: int = 0x61C88647
_TEA_SUM32: int = 0xC6EF3720
_TEA_CONTEXT_WINDOW: int = 512
# Lower 32 bits of the 64-bit SplitMix/Knuth golden-ratio constant 0x9e3779b97f4a7c15.
_SPLITMIX64_LO_LE: bytes = struct.pack("<I", 0x7F4A7C15)
_SPLITMIX64_LO_BE: bytes = struct.pack(">I", 0x7F4A7C15)
_TEA_DELTA_LE: bytes = struct.pack("<I", _TEA_DELTA)
_TEA_DELTA_BE: bytes = struct.pack(">I", _TEA_DELTA)


def _pack_u32(words: tuple[int, ...] | list[int], endian: Literal["<", ">"]) -> bytes:
    return struct.pack(f"{endian}{len(words)}I", *words)


def _build_crc32_table(poly: int) -> list[int]:
    table: list[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if (c & 1) else (c >> 1)
        table.append(c)
    return table


def _build_sha256_k() -> list[int]:
    primes: list[int] = []
    candidate = 2
    while len(primes) < 64:
        if all(candidate % p != 0 for p in primes):
            primes.append(candidate)
        candidate += 1
    return [int(((p ** (1.0 / 3.0)) % 1.0) * (1 << 32)) & 0xFFFFFFFF for p in primes]


def _build_md5_t() -> list[int]:
    return [int(math.floor((1 << 32) * abs(math.sin(i + 1)))) & 0xFFFFFFFF for i in range(64)]


_SHA256_K_WORDS: list[int] = _build_sha256_k()
_MD5_T_WORDS: list[int] = _build_md5_t()
_CRC32_IEEE_WORDS: list[int] = _build_crc32_table(0xEDB88320)
_CRC32C_WORDS: list[int] = _build_crc32_table(0x82F63B78)

_AES_RCON_U32_HI: tuple[int, ...] = tuple(b << 24 for b in AES_RCON)


@dataclass(frozen=True, slots=True)
class _PatternSpec:
    algorithm: str
    signature: str
    category: CryptoCategory
    prefix: bytes
    full_pattern: bytes | None = None
    require_full: bool = False
    prefix_confidence: ConfidenceLevel = "high"


def _build_pattern_specs() -> tuple[_PatternSpec, ...]:
    specs: list[_PatternSpec] = [
        # AES S-Box / Inverse S-Box (32-byte prefix confirmed by 256-byte full match)
        _PatternSpec(
            algorithm="aes",
            signature="aes_sbox",
            category="symmetric_cipher",
            prefix=AES_SBOX[:32],
            full_pattern=AES_SBOX,
            require_full=False,
            prefix_confidence="medium",
        ),
        _PatternSpec(
            algorithm="aes",
            signature="aes_inv_sbox",
            category="symmetric_cipher",
            prefix=AES_INV_SBOX[:32],
            full_pattern=AES_INV_SBOX,
            require_full=False,
            prefix_confidence="medium",
        ),
        _PatternSpec(
            algorithm="aes",
            signature="aes_rcon",
            category="symmetric_cipher",
            prefix=AES_RCON,
        ),
        _PatternSpec(
            algorithm="aes",
            signature="aes_rcon_u32_le",
            category="symmetric_cipher",
            prefix=_pack_u32(_AES_RCON_U32_HI, "<"),
        ),
        _PatternSpec(
            algorithm="aes",
            signature="aes_rcon_u32_be",
            category="symmetric_cipher",
            prefix=_pack_u32(_AES_RCON_U32_HI, ">"),
        ),
        # ChaCha20 / Salsa20
        _PatternSpec(
            algorithm="chacha20",
            signature="chacha20_sigma",
            category="symmetric_cipher",
            prefix=CHACHA20_SIGMA,
        ),
        _PatternSpec(
            algorithm="chacha20",
            signature="chacha20_tau",
            category="symmetric_cipher",
            prefix=CHACHA20_TAU,
        ),
        # SM4 S-Box (16-byte prefix + full 256-byte verification)
        _PatternSpec(
            algorithm="sm4",
            signature="sm4_sbox",
            category="symmetric_cipher",
            prefix=SM4_SBOX[:16],
            full_pattern=SM4_SBOX,
            require_full=True,
        ),
        # Kuznyechik (GOST R 34.12-2015) Pi S-Box
        _PatternSpec(
            algorithm="kuznyechik",
            signature="kuznyechik_sbox",
            category="symmetric_cipher",
            prefix=KUZNYECHIK_SBOX[:16],
            full_pattern=KUZNYECHIK_SBOX,
            require_full=True,
        ),
        # Base64 alphabets
        _PatternSpec(
            algorithm="base64",
            signature="base64_standard",
            category="encoding",
            prefix=BASE64_STANDARD,
        ),
        _PatternSpec(
            algorithm="base64",
            signature="base64_urlsafe",
            category="encoding",
            prefix=BASE64_URLSAFE,
        ),
        # High-signal compression magics
        _PatternSpec(
            algorithm="zstd",
            signature="zstd_magic",
            category="compression",
            prefix=ZSTD_MAGIC,
        ),
        _PatternSpec(
            algorithm="lzma",
            signature="xz_magic",
            category="compression",
            prefix=XZ_MAGIC,
        ),
    ]

    endians: tuple[tuple[str, Literal["<", ">"]], ...] = (("le", "<"), ("be", ">"))
    for suffix, end in endians:
        # SHA-256 IV (H0..H3 prefix, H0..H7 full)
        specs.append(
            _PatternSpec(
                algorithm="sha256",
                signature=f"sha256_iv_{suffix}",
                category="hash",
                prefix=_pack_u32(_SHA256_IV_WORDS[:4], end),
                full_pattern=_pack_u32(_SHA256_IV_WORDS, end),
            )
        )
        # SHA-256 K (K[0..3] prefix, full 64-word table)
        specs.append(
            _PatternSpec(
                algorithm="sha256",
                signature=f"sha256_k_{suffix}",
                category="hash",
                prefix=_pack_u32(_SHA256_K_WORDS[:4], end),
                full_pattern=_pack_u32(_SHA256_K_WORDS, end),
            )
        )
        # SHA-1 IV (H0..H3 prefix, H0..H4 full)
        specs.append(
            _PatternSpec(
                algorithm="sha1",
                signature=f"sha1_iv_{suffix}",
                category="hash",
                prefix=_pack_u32(_SHA1_IV_WORDS[:4], end),
                full_pattern=_pack_u32(_SHA1_IV_WORDS, end),
            )
        )
        # MD5 T-table (T[0..3] prefix, full 64-word table)
        specs.append(
            _PatternSpec(
                algorithm="md5",
                signature=f"md5_t_table_{suffix}",
                category="hash",
                prefix=_pack_u32(_MD5_T_WORDS[:4], end),
                full_pattern=_pack_u32(_MD5_T_WORDS, end),
            )
        )
        # CRC32 IEEE 802.3 lookup table
        specs.append(
            _PatternSpec(
                algorithm="crc32",
                signature=f"crc32_ieee_table_{suffix}",
                category="checksum",
                prefix=_pack_u32(_CRC32_IEEE_WORDS[:4], end),
                full_pattern=_pack_u32(_CRC32_IEEE_WORDS, end),
            )
        )
        # CRC32C Castagnoli lookup table
        specs.append(
            _PatternSpec(
                algorithm="crc32",
                signature=f"crc32c_table_{suffix}",
                category="checksum",
                prefix=_pack_u32(_CRC32C_WORDS[:4], end),
                full_pattern=_pack_u32(_CRC32C_WORDS, end),
            )
        )
        # SM4 FK & CK constants
        specs.append(
            _PatternSpec(
                algorithm="sm4",
                signature=f"sm4_fk_{suffix}",
                category="symmetric_cipher",
                prefix=_pack_u32(_SM4_FK_WORDS, end),
            )
        )
        specs.append(
            _PatternSpec(
                algorithm="sm4",
                signature=f"sm4_ck_{suffix}",
                category="symmetric_cipher",
                prefix=_pack_u32(_SM4_CK_WORDS, end),
            )
        )
        # ARIA round key constants (RFC 5794 C1)
        specs.append(
            _PatternSpec(
                algorithm="aria",
                signature=f"aria_ck1_{suffix}",
                category="symmetric_cipher",
                prefix=_pack_u32(_ARIA_CK_WORDS, end),
            )
        )

    # Camellia Sigma1 / Sigma2 64-bit constants (RFC 3713)
    specs.extend(
        [
            _PatternSpec(
                algorithm="camellia",
                signature="camellia_sigma1_le",
                category="symmetric_cipher",
                prefix=_CAMELLIA_SIGMA1_LE,
            ),
            _PatternSpec(
                algorithm="camellia",
                signature="camellia_sigma1_be",
                category="symmetric_cipher",
                prefix=_CAMELLIA_SIGMA1_BE,
            ),
            _PatternSpec(
                algorithm="camellia",
                signature="camellia_sigma2_le",
                category="symmetric_cipher",
                prefix=_CAMELLIA_SIGMA2_LE,
            ),
            _PatternSpec(
                algorithm="camellia",
                signature="camellia_sigma2_be",
                category="symmetric_cipher",
                prefix=_CAMELLIA_SIGMA2_BE,
            ),
        ]
    )

    return tuple(specs)


_PATTERN_SPECS: tuple[_PatternSpec, ...] = _build_pattern_specs()

_TEA_PATTERNS: tuple[tuple[str, bytes, tuple[bytes, ...]], ...] = (
    (
        "tea_delta_le",
        struct.pack("<I", _TEA_DELTA),
        (
            struct.pack("<I", _TEA_DELTA),
            struct.pack("<I", _TEA_NEG_DELTA),
            struct.pack("<I", _TEA_SUM32),
        ),
    ),
    (
        "tea_delta_be",
        struct.pack(">I", _TEA_DELTA),
        (
            struct.pack(">I", _TEA_DELTA),
            struct.pack(">I", _TEA_NEG_DELTA),
            struct.pack(">I", _TEA_SUM32),
        ),
    ),
    (
        "tea_neg_delta_le",
        struct.pack("<I", _TEA_NEG_DELTA),
        (
            struct.pack("<I", _TEA_NEG_DELTA),
            struct.pack("<I", _TEA_DELTA),
            struct.pack("<I", _TEA_SUM32),
        ),
    ),
    (
        "tea_neg_delta_be",
        struct.pack(">I", _TEA_NEG_DELTA),
        (
            struct.pack(">I", _TEA_NEG_DELTA),
            struct.pack(">I", _TEA_DELTA),
            struct.pack(">I", _TEA_SUM32),
        ),
    ),
)

_NON_CODE_OR_RODATA_PREFIXES: tuple[str, ...] = (
    ".debug",
    ".note",
    ".comment",
    ".eh_frame",
    ".symtab",
    ".strtab",
    ".shstrtab",
    ".rela",
    ".rel.",
    "__linkedit",
    "__dwarf",
)

_NON_CODE_OR_RODATA_SUFFIXES: tuple[str, ...] = (
    "__unwind_info",
    "__eh_frame",
    "__compact_unwind",
)


# ---------------------------------------------------------------------------
# Section / Virtual Address resolution helpers
# ---------------------------------------------------------------------------


def _find_section(offset: int, metadata: BinaryMetadata | None) -> SectionInfo | None:
    if metadata is None or not metadata.sections:
        return None
    for sec in metadata.sections:
        if sec.raw_size > 0 and sec.raw_offset <= offset < sec.raw_offset + sec.raw_size:
            return sec
    return None


def _resolve_location(
    offset: int, metadata: BinaryMetadata | None
) -> tuple[int | None, str | None, SectionInfo | None]:
    sec = _find_section(offset, metadata)
    if sec is None:
        return None, None, None
    va = sec.virtual_address + (offset - sec.raw_offset) if sec.virtual_address else None
    return va, sec.name, sec


def _is_code_or_data_section(sec: SectionInfo | None) -> bool:
    if sec is None:
        return False
    lower = sec.name.lower()
    if lower.startswith(_NON_CODE_OR_RODATA_PREFIXES):
        return False
    if lower.endswith(_NON_CODE_OR_RODATA_SUFFIXES):
        return False
    return not sec.permissions or ("r" in sec.permissions or "x" in sec.permissions)


# ---------------------------------------------------------------------------
# Specialized scanners (TEA/XTEA, BZip2, Gzip)
# ---------------------------------------------------------------------------


def _is_splitmix64_part(data: bytes, offset: int, signature: str) -> bool:
    """Return True when a 32-bit 0x9e3779b9 match is the upper half of 0x9e3779b97f4a7c15."""
    if signature == "tea_delta_le":
        return offset >= 4 and data[offset - 4 : offset] == _SPLITMIX64_LO_LE
    if signature == "tea_delta_be":
        return offset + 8 <= len(data) and data[offset + 4 : offset + 8] == _SPLITMIX64_LO_BE
    return False


def _find_non_splitmix(data: bytes, needle: bytes, start: int, end: int) -> bool:
    sig = (
        "tea_delta_le"
        if needle == _TEA_DELTA_LE
        else ("tea_delta_be" if needle == _TEA_DELTA_BE else "")
    )
    pos = start
    while pos < end:
        idx = data.find(needle, pos, end)
        if idx == -1:
            return False
        if not sig or not _is_splitmix64_part(data, idx, sig):
            return True
        pos = idx + 4
    return False


def _has_tea_context(
    data: bytes,
    offset: int,
    companions: tuple[bytes, ...],
    bounds: tuple[int, int] | None = None,
) -> bool:
    lo = bounds[0] if bounds is not None else 0
    hi = bounds[1] if bounds is not None else len(data)
    win_start = max(lo, offset - _TEA_CONTEXT_WINDOW)
    win_end = min(hi, offset + 4 + _TEA_CONTEXT_WINDOW)
    return any(
        _find_non_splitmix(data, needle, win_start, offset)
        or _find_non_splitmix(data, needle, offset + 4, win_end)
        for needle in companions
    )


_RC5_P32_LE = struct.pack("<I", 0xB7E15163)
_RC5_P32_BE = struct.pack(">I", 0xB7E15163)


def _is_rc5_pair(data: bytes, offset: int, signature: str) -> bool:
    """Detect RC5-32 magic pair (P32=0xb7e15163 near Q32=0x9e3779b9) within 256 bytes."""
    p32 = _RC5_P32_LE if signature.endswith("_le") else _RC5_P32_BE
    lo = max(0, offset - 256)
    hi = min(len(data), offset + 260)
    return data.find(p32, lo, hi) != -1


def _scan_tea_xtea(
    data: bytes,
    metadata: BinaryMetadata | None,
    per_sig_cap: int,
) -> list[CryptoConstantHit]:
    has_sections = metadata is not None and bool(metadata.sections)
    hits_by_key: dict[tuple[str, str | None], CryptoConstantHit] = {}
    for signature, pattern, companions in _TEA_PATTERNS:
        pos = 0
        sig_count = 0
        while sig_count < per_sig_cap:
            idx = data.find(pattern, pos)
            if idx == -1:
                break
            pos = idx + 4
            if _is_splitmix64_part(data, idx, signature):
                continue

            va, sec_name, sec = _resolve_location(idx, metadata)
            if signature in ("tea_delta_le", "tea_delta_be") and _is_rc5_pair(data, idx, signature):
                rc5_sig = "rc5_p32_q32_le" if signature.endswith("_le") else "rc5_p32_q32_be"
                rc5_key = (rc5_sig, sec_name)
                if rc5_key not in hits_by_key:
                    hits_by_key[rc5_key] = CryptoConstantHit(
                        algorithm="rc5",
                        signature=rc5_sig,
                        category="symmetric_cipher",
                        file_offset=idx,
                        virtual_address=va,
                        section=sec_name,
                        confidence="high",
                        byte_length=4,
                    )
                    sig_count += 1
                continue
            if has_sections:
                if not _is_code_or_data_section(sec):
                    continue
                assert sec is not None
                bounds = (sec.raw_offset, min(len(data), sec.raw_offset + sec.raw_size))
                has_context = _has_tea_context(data, idx, companions, bounds=bounds)
            else:
                has_context = _has_tea_context(data, idx, companions)
                if not has_context:
                    continue

            confidence: ConfidenceLevel = "high" if has_context else "medium"
            key = (signature, sec_name)
            existing = hits_by_key.get(key)
            if existing is None:
                hits_by_key[key] = CryptoConstantHit(
                    algorithm="tea_xtea",
                    signature=signature,
                    category="symmetric_cipher",
                    file_offset=idx,
                    virtual_address=va,
                    section=sec_name,
                    confidence=confidence,
                    byte_length=4,
                )
                sig_count += 1
            elif existing.confidence == "medium" and confidence == "high":
                hits_by_key[key] = existing.model_copy(update={"confidence": "high"})

    return list(hits_by_key.values())


def _scan_bzip2(
    data: bytes,
    metadata: BinaryMetadata | None,
    per_sig_cap: int,
) -> list[CryptoConstantHit]:
    hits: list[CryptoConstantHit] = []
    pos = 0
    while len(hits) < per_sig_cap:
        idx = data.find(BZIP2_BLOCK_MAGIC, pos)
        if idx == -1:
            break
        pos = idx + len(BZIP2_BLOCK_MAGIC)
        if idx < 4:
            continue
        start = idx - 4
        if data[start : start + 3] == b"BZh" and 0x31 <= data[start + 3] <= 0x39:
            va, sec_name, _ = _resolve_location(start, metadata)
            hits.append(
                CryptoConstantHit(
                    algorithm="bzip2",
                    signature="bzip2_magic",
                    category="compression",
                    file_offset=start,
                    virtual_address=va,
                    section=sec_name,
                    confidence="high",
                    byte_length=10,
                )
            )
    return hits


def _is_plausible_gzip(data: bytes, offset: int) -> bool:
    if offset + 18 > len(data):
        return False
    flg = data[offset + 3]
    if flg & 0xE0:
        return False
    xfl = data[offset + 8]
    if xfl not in (0, 2, 4):
        return False
    os_byte = data[offset + 9]
    if os_byte > 13 and os_byte != 255:
        return False
    try:
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = decompressor.decompress(data[offset : offset + 512], 64)
        return bool(out) or decompressor.eof
    except zlib.error:
        return False


def _scan_gzip(
    data: bytes,
    metadata: BinaryMetadata | None,
    per_sig_cap: int,
) -> list[CryptoConstantHit]:
    hits: list[CryptoConstantHit] = []
    pos = 0
    while len(hits) < per_sig_cap:
        idx = data.find(GZIP_MAGIC, pos)
        if idx == -1:
            break
        if _is_plausible_gzip(data, idx):
            va, sec_name, _ = _resolve_location(idx, metadata)
            hits.append(
                CryptoConstantHit(
                    algorithm="zlib",
                    signature="gzip_header",
                    category="compression",
                    file_offset=idx,
                    virtual_address=va,
                    section=sec_name,
                    confidence="high",
                    byte_length=10,
                )
            )
            pos = idx + 10
        else:
            pos = idx + 1
    return hits


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


_MASKED_TABLE_TARGETS: tuple[tuple[str, str, CryptoCategory, bytes], ...] = (
    ("aes", "aes_sbox_xor_masked", "symmetric_cipher", AES_SBOX),
    ("aes", "aes_inv_sbox_xor_masked", "symmetric_cipher", AES_INV_SBOX),
    ("sm4", "sm4_sbox_xor_masked", "symmetric_cipher", SM4_SBOX),
    ("kuznyechik", "kuznyechik_sbox_xor_masked", "symmetric_cipher", KUZNYECHIK_SBOX),
    ("sm4", "sm4_fk_xor_masked", "symmetric_cipher", _pack_u32(_SM4_FK_WORDS, "<")),
    ("sm4", "sm4_fk_xor_masked", "symmetric_cipher", _pack_u32(_SM4_FK_WORDS, ">")),
    ("sm4", "sm4_ck_xor_masked", "symmetric_cipher", _pack_u32(_SM4_CK_WORDS, "<")),
    ("sm4", "sm4_ck_xor_masked", "symmetric_cipher", _pack_u32(_SM4_CK_WORDS, ">")),
    ("aria", "aria_ck1_xor_masked", "symmetric_cipher", _pack_u32(_ARIA_CK_WORDS, "<")),
    ("aria", "aria_ck1_xor_masked", "symmetric_cipher", _pack_u32(_ARIA_CK_WORDS, ">")),
)

_CHACHA_IMM_WORDS: tuple[bytes, ...] = tuple(
    struct.pack("<I", w) for w in (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
)
_ARIA_IMM_WORDS: tuple[bytes, ...] = tuple(struct.pack("<I", w) for w in _ARIA_CK_WORDS)


def _scan_masked_crypto_tables(
    data: bytes,
    metadata: BinaryMetadata | None,
    per_sig_cap: int,
) -> list[CryptoConstantHit]:
    """Detect single-byte XORed S-boxes and two-share adjacent XORed crypto tables (e.g. constxor)."""
    hits: list[CryptoConstantHit] = []
    seen_sigs: set[tuple[str, int]] = set()

    # Bound scanning to non-executable data sections (up to 2 MiB total) to stay sub-10ms.
    scan_ranges: list[tuple[int, int]] = []
    if metadata is not None and metadata.sections:
        for sec in metadata.sections:
            if sec.raw_size <= 0 or "x" in sec.permissions.lower():
                continue
            if not _is_code_or_data_section(sec):
                continue
            start = max(0, sec.raw_offset)
            end = min(len(data), start + sec.raw_size)
            if end - start >= 32:
                scan_ranges.append((start, end))
    elif len(data) <= 2 * 1024 * 1024:
        scan_ranges.append((0, len(data)))

    budget = 2 * 1024 * 1024
    for rng_start, rng_end in scan_ranges:
        if budget <= 0 or len(hits) >= per_sig_cap:
            break
        rng_end = min(rng_end, rng_start + budget)
        budget -= rng_end - rng_start

        # 1. Single-byte XOR-masked 256-byte AES/SM4/Kuznyechik S-boxes.
        for algo, sig, target_sbox in (
            ("aes", "aes_sbox_single_xor", AES_SBOX),
            ("sm4", "sm4_sbox_single_xor", SM4_SBOX),
            ("kuznyechik", "kuznyechik_sbox_single_xor", KUZNYECHIK_SBOX),
        ):
            d1 = target_sbox[0] ^ target_sbox[1]
            d2 = target_sbox[0] ^ target_sbox[2]
            d3 = target_sbox[0] ^ target_sbox[3]
            pos = rng_start
            limit_pos = rng_end - 256
            while pos <= limit_pos:
                b0 = data[pos]
                mask = b0 ^ target_sbox[0]
                if (
                    mask != 0
                    and (b0 ^ data[pos + 1]) == d1
                    and (b0 ^ data[pos + 2]) == d2
                    and (b0 ^ data[pos + 3]) == d3
                    and all((data[pos + i] ^ mask) == target_sbox[i] for i in range(256))
                ):
                    if (sig, pos) not in seen_sigs:
                        seen_sigs.add((sig, pos))
                        va, sec_name, _ = _resolve_location(pos, metadata)
                        hits.append(
                            CryptoConstantHit(
                                algorithm=algo,
                                signature=f"{sig}_0x{mask:02x}",
                                category="symmetric_cipher",
                                file_offset=pos,
                                virtual_address=va,
                                section=sec_name,
                                confidence="high",
                                byte_length=256,
                            )
                        )
                    pos += 256
                    continue
                pos += 1

        # 2. Adjacent two-share XOR-masked tables (shareA || shareB where shareA ^ shareB == table).
        # Compilers align static tables to 16 bytes (or 8/4 bytes for small tables).
        for algo, sig, cat, target in _MASKED_TABLE_TARGETS:
            tlen = len(target)
            if rng_end - rng_start < tlen * 2:
                continue
            step = 16 if tlen >= 32 else 8
            first_aligned = rng_start if (rng_start % step == 0) else rng_start + (step - (rng_start % step))
            limit_pos = rng_end - tlen * 2
            for off in range(first_aligned, limit_pos + 1, step):
                # Quick 4-byte prefix check before full XOR
                if (
                    (data[off] ^ data[off + tlen]) == target[0]
                    and (data[off + 1] ^ data[off + tlen + 1]) == target[1]
                    and (data[off + 2] ^ data[off + tlen + 2]) == target[2]
                    and (data[off + 3] ^ data[off + tlen + 3]) == target[3]
                ):
                    # Ignore trivial zero-mask (already matched by plaintext scan)
                    if data[off : off + tlen] == target or data[off + tlen : off + 2 * tlen] == target:
                        continue
                    if (
                        _xor_bytes(data[off : off + tlen], data[off + tlen : off + 2 * tlen]) == target
                        and (sig, off) not in seen_sigs
                    ):
                        seen_sigs.add((sig, off))
                        va, sec_name, _ = _resolve_location(off, metadata)
                        hits.append(
                            CryptoConstantHit(
                                algorithm=algo,
                                signature=sig,
                                category=cat,
                                file_offset=off,
                                virtual_address=va,
                                section=sec_name,
                                confidence="high",
                                byte_length=tlen * 2,
                            )
                        )
                        break
    return hits


def _scan_inline_chacha20(
    data: bytes,
    metadata: BinaryMetadata | None,
    per_sig_cap: int,
) -> list[CryptoConstantHit]:
    """Detect ChaCha20 sigma loaded as four 32-bit immediates within a 256-byte code window."""
    hits: list[CryptoConstantHit] = []
    w0, w1, w2, w3 = _CHACHA_IMM_WORDS
    pos = 0
    while len(hits) < per_sig_cap:
        idx = data.find(w0, pos)
        if idx == -1:
            break
        pos = idx + 4
        # Skip contiguous plaintext sigma/tau already caught by _PATTERN_SPECS
        if data[idx : idx + 16] in (CHACHA20_SIGMA, CHACHA20_TAU):
            continue
        win_lo = max(0, idx - 64)
        win_hi = min(len(data), idx + 256)
        if CHACHA20_SIGMA in data[win_lo:win_hi]:
            continue
        if (
            data.find(w1, win_lo, win_hi) != -1
            and data.find(w2, win_lo, win_hi) != -1
            and data.find(w3, win_lo, win_hi) != -1
        ):
            va, sec_name, sec = _resolve_location(idx, metadata)
            if metadata is not None and metadata.sections and not _is_code_or_data_section(sec):
                continue
            hits.append(
                CryptoConstantHit(
                    algorithm="chacha20",
                    signature="chacha20_sigma_inline_imm",
                    category="symmetric_cipher",
                    file_offset=idx,
                    virtual_address=va,
                    section=sec_name,
                    confidence="high",
                    byte_length=16,
                )
            )
            pos = win_hi
    return hits


def _scan_inline_aria(
    data: bytes,
    metadata: BinaryMetadata | None,
    per_sig_cap: int,
) -> list[CryptoConstantHit]:
    """Detect ARIA-128 C1 round constants loaded as four 32-bit immediates within 256 bytes."""
    hits: list[CryptoConstantHit] = []
    w0, w1, w2, w3 = _ARIA_IMM_WORDS
    contig = b"".join(_ARIA_IMM_WORDS)
    pos = 0
    while len(hits) < per_sig_cap:
        idx = data.find(w0, pos)
        if idx == -1:
            break
        pos = idx + 4
        if data[idx : idx + 16] == contig:
            continue
        win_lo = max(0, idx - 64)
        win_hi = min(len(data), idx + 256)
        if contig in data[win_lo:win_hi]:
            continue
        if (
            data.find(w1, win_lo, win_hi) != -1
            and data.find(w2, win_lo, win_hi) != -1
            and data.find(w3, win_lo, win_hi) != -1
        ):
            va, sec_name, sec = _resolve_location(idx, metadata)
            if metadata is not None and metadata.sections and not _is_code_or_data_section(sec):
                continue
            hits.append(
                CryptoConstantHit(
                    algorithm="aria",
                    signature="aria_ck1_inline_imm",
                    category="symmetric_cipher",
                    file_offset=idx,
                    virtual_address=va,
                    section=sec_name,
                    confidence="high",
                    byte_length=16,
                )
            )
            pos = win_hi
    return hits


def scan_crypto_bytes(
    data: bytes,
    *,
    metadata: BinaryMetadata | None = None,
    max_hits: int = 100,
) -> list[CryptoConstantHit]:
    """Scan raw bytes for cryptographic, checksum, encoding, and compression constants."""
    if not data or max_hits <= 0:
        return []

    per_sig_cap = max(1, min(max_hits, 32))
    hits: list[CryptoConstantHit] = []

    for spec in _PATTERN_SPECS:
        prefix = spec.prefix
        prefix_len = len(prefix)
        full = spec.full_pattern
        full_len = len(full) if full is not None else 0
        pos = 0
        sig_count = 0

        while sig_count < per_sig_cap:
            idx = data.find(prefix, pos)
            if idx == -1:
                break

            if full is not None:
                if data[idx : idx + full_len] == full:
                    byte_length = full_len
                    confidence: ConfidenceLevel = "high"
                elif spec.require_full:
                    pos = idx + 1
                    continue
                else:
                    byte_length = prefix_len
                    confidence = spec.prefix_confidence
            else:
                byte_length = prefix_len
                confidence = spec.prefix_confidence

            va, sec_name, _ = _resolve_location(idx, metadata)
            hits.append(
                CryptoConstantHit(
                    algorithm=spec.algorithm,
                    signature=spec.signature,
                    category=spec.category,
                    file_offset=idx,
                    virtual_address=va,
                    section=sec_name,
                    confidence=confidence,
                    byte_length=byte_length,
                )
            )
            sig_count += 1
            pos = idx + byte_length

    hits.extend(_scan_tea_xtea(data, metadata, per_sig_cap))
    hits.extend(_scan_masked_crypto_tables(data, metadata, per_sig_cap))
    hits.extend(_scan_inline_chacha20(data, metadata, per_sig_cap))
    hits.extend(_scan_inline_aria(data, metadata, per_sig_cap))
    hits.extend(_scan_bzip2(data, metadata, per_sig_cap))
    hits.extend(_scan_gzip(data, metadata, per_sig_cap))

    hits.sort(key=lambda h: (h.file_offset, h.signature))
    return hits[:max_hits]


def scan_crypto_constants(
    path: Path,
    *,
    metadata: BinaryMetadata | None = None,
    max_hits: int = 100,
) -> list[CryptoConstantHit]:
    """Read a binary from disk and scan it for cryptographic & compression constants."""
    data = Path(path).read_bytes()
    return scan_crypto_bytes(data, metadata=metadata, max_hits=max_hits)
