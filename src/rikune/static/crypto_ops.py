"""Pure-Python, zero-external-dependency standard cipher transforms for verified RE workflows.

Supports deterministic encrypt/decrypt of common algorithms encountered in malware,
crackmes, and crypto RE benchmarks:
  - aes-ecb, aes-cbc, aes-ctr (128 / 192 / 256-bit keys; FIPS 197)
  - sm4-ecb, sm4-cbc (GB/T 32907-2016)
  - chacha20 (RFC 8439 IETF 96-bit nonce + 32-bit counter)
  - rc4
  - xtea-ecb, xtea-cbc (64-bit block, 128-bit key; big- or little-endian words)
  - tea-ecb (64-bit block, 128-bit key; big- or little-endian words)
  - rc5-ecb, rc5-cbc (RC5-32/12/16 default, configurable rounds)
  - xor (repeating-key XOR)
"""

from __future__ import annotations

import struct
import threading
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, Field

from rikune.static.crypto_scan import AES_INV_SBOX, AES_RCON, AES_SBOX, SM4_SBOX

CustomCipherFn = Callable[[Literal["encrypt", "decrypt"], bytes, bytes, bytes | None], bytes]

_CUSTOM_CIPHERS: dict[str, CustomCipherFn] = {}
_CUSTOM_CIPHERS_LOCK = threading.RLock()


def _normalize_cipher_name(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def register_custom_cipher(name: str, fn: CustomCipherFn) -> None:
    """Register a custom cipher plugin callback under a normalized lowercase algorithm name."""
    norm = _normalize_cipher_name(name)
    if not norm:
        raise ValueError("Custom cipher name must be non-empty")
    if not callable(fn):
        raise TypeError(f"Custom cipher handler for '{name}' must be callable")
    with _CUSTOM_CIPHERS_LOCK:
        _CUSTOM_CIPHERS[norm] = fn


def unregister_custom_cipher(name: str) -> bool:
    """Remove a previously registered custom cipher by name; returns True if it existed."""
    norm = _normalize_cipher_name(name)
    if not norm:
        return False
    with _CUSTOM_CIPHERS_LOCK:
        return _CUSTOM_CIPHERS.pop(norm, None) is not None


def list_custom_ciphers() -> list[str]:
    """Return sorted names of all currently registered custom cipher plugins."""
    with _CUSTOM_CIPHERS_LOCK:
        return sorted(_CUSTOM_CIPHERS)

CryptoAlgorithm = Literal[
    "aes-ecb",
    "aes-cbc",
    "aes-ctr",
    "sm4-ecb",
    "sm4-cbc",
    "chacha20",
    "rc4",
    "xtea-ecb",
    "xtea-cbc",
    "tea-ecb",
    "rc5-ecb",
    "rc5-cbc",
    "xor",
]


class CryptoTransformResult(BaseModel):
    algorithm: str
    operation: Literal["encrypt", "decrypt"]
    input_size: int
    output_size: int
    output_hex: str
    output_ascii: str | None = None
    notes: list[str] = Field(default_factory=list)

    @property
    def output_length(self) -> int:
        return self.output_size


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def _rotl32(v: int, n: int) -> int:
    n &= 31
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _rotr32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


def _printable_preview(data: bytes) -> str | None:
    if not data:
        return None
    stripped = data.rstrip(b"\x00")
    if not stripped:
        return None
    ok = sum(1 for b in stripped if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if ok / len(stripped) >= 0.85:
        return stripped.decode("utf-8", errors="replace")
    return None


# ---------------------------------------------------------------------------
# AES-128 / 192 / 256 (FIPS 197)
# ---------------------------------------------------------------------------


def _xtime(a: int) -> int:
    return (((a << 1) ^ 0x1B) & 0xFF) if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _aes_expand_key(key: bytes) -> list[bytes]:
    nk = len(key) // 4
    if len(key) not in (16, 24, 32):
        raise ValueError(f"AES key must be 16, 24, or 32 bytes, got {len(key)}")
    nr = {4: 10, 6: 12, 8: 14}[nk]
    w: list[list[int]] = [list(key[i * 4 : (i + 1) * 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [AES_SBOX[temp[1]], AES_SBOX[temp[2]], AES_SBOX[temp[3]], AES_SBOX[temp[0]]]
            temp[0] ^= AES_RCON[(i // nk) - 1]
        elif nk > 6 and i % nk == 4:
            temp = [AES_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return [bytes(b for word in w[r * 4 : (r + 1) * 4] for b in word) for r in range(nr + 1)]


def _aes_encrypt_block(block: bytes, rks: list[bytes]) -> bytes:
    s = bytearray(b ^ k for b, k in zip(block, rks[0], strict=True))
    nr = len(rks) - 1
    for r in range(1, nr + 1):
        # SubBytes
        for i in range(16):
            s[i] = AES_SBOX[s[i]]
        # ShiftRows (column-major state)
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
        # MixColumns (all rounds except last)
        if r < nr:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        rk = rks[r]
        for i in range(16):
            s[i] ^= rk[i]
    return bytes(s)


def _aes_decrypt_block(block: bytes, rks: list[bytes]) -> bytes:
    nr = len(rks) - 1
    s = bytearray(b ^ k for b, k in zip(block, rks[nr], strict=True))
    for r in range(nr - 1, -1, -1):
        # InvShiftRows
        s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]
        # InvSubBytes
        for i in range(16):
            s[i] = AES_INV_SBOX[s[i]]
        # AddRoundKey
        rk = rks[r]
        for i in range(16):
            s[i] ^= rk[i]
        # InvMixColumns (all rounds except round 0)
        if r > 0:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                s[c] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                s[c + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                s[c + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                s[c + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return bytes(s)


# ---------------------------------------------------------------------------
# SM4 (GB/T 32907-2016)
# ---------------------------------------------------------------------------

_SM4_FK: tuple[int, ...] = (0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)
_SM4_CK: tuple[int, ...] = tuple(
    (
        (((4 * i + 0) * 7) & 0xFF) << 24
        | (((4 * i + 1) * 7) & 0xFF) << 16
        | (((4 * i + 2) * 7) & 0xFF) << 8
        | (((4 * i + 3) * 7) & 0xFF)
    )
    for i in range(32)
)


def _sm4_tau(a: int) -> int:
    return (
        (SM4_SBOX[(a >> 24) & 0xFF] << 24)
        | (SM4_SBOX[(a >> 16) & 0xFF] << 16)
        | (SM4_SBOX[(a >> 8) & 0xFF] << 8)
        | SM4_SBOX[a & 0xFF]
    )


def _sm4_expand_key(key: bytes) -> list[int]:
    if len(key) != 16:
        raise ValueError(f"SM4 key must be 16 bytes, got {len(key)}")
    mk = struct.unpack(">4I", key)
    k = [mk[i] ^ _SM4_FK[i] for i in range(4)]
    rks: list[int] = []
    for i in range(32):
        b = _sm4_tau(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ _SM4_CK[i])
        rk = (k[i] ^ b ^ _rotl32(b, 13) ^ _rotl32(b, 23)) & 0xFFFFFFFF
        k.append(rk)
        rks.append(rk)
    return rks


def _sm4_crypt_block(block: bytes, rks: list[int]) -> bytes:
    x = list(struct.unpack(">4I", block))
    for i in range(32):
        b = _sm4_tau(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rks[i])
        t = (b ^ _rotl32(b, 2) ^ _rotl32(b, 10) ^ _rotl32(b, 18) ^ _rotl32(b, 24)) & 0xFFFFFFFF
        x.append(x[i] ^ t)
    return struct.pack(">4I", x[35], x[34], x[33], x[32])


# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439)
# ---------------------------------------------------------------------------


def _chacha_qr(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha20_crypt(data: bytes, key: bytes, nonce: bytes, counter: int = 0) -> bytes:
    if len(key) != 32:
        raise ValueError(f"ChaCha20 key must be 32 bytes, got {len(key)}")
    if len(nonce) == 12:
        c_words = (counter & 0xFFFFFFFF,) + struct.unpack("<3I", nonce)
    elif len(nonce) == 8:
        c_words = (counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF) + struct.unpack("<2I", nonce)
    else:
        raise ValueError(f"ChaCha20 nonce/iv must be 12 (IETF) or 8 (DJB) bytes, got {len(nonce)}")
    const_words = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key)
    out = bytearray()
    blk_cnt = c_words[0]
    for off in range(0, len(data), 64):
        init = list(const_words + key_words + (blk_cnt & 0xFFFFFFFF, *c_words[1:]))
        st = list(init)
        for _ in range(10):
            _chacha_qr(st, 0, 4, 8, 12)
            _chacha_qr(st, 1, 5, 9, 13)
            _chacha_qr(st, 2, 6, 10, 14)
            _chacha_qr(st, 3, 7, 11, 15)
            _chacha_qr(st, 0, 5, 10, 15)
            _chacha_qr(st, 1, 6, 11, 12)
            _chacha_qr(st, 2, 7, 8, 13)
            _chacha_qr(st, 3, 4, 9, 14)
        ks = struct.pack("<16I", *((st[i] + init[i]) & 0xFFFFFFFF for i in range(16)))
        chunk = data[off : off + 64]
        out.extend(b ^ k for b, k in zip(chunk, ks, strict=False))
        blk_cnt = (blk_cnt + 1) & 0xFFFFFFFF
    return bytes(out)


# ---------------------------------------------------------------------------
# RC4
# ---------------------------------------------------------------------------


def _rc4_crypt(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("RC4 key must not be empty")
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


# ---------------------------------------------------------------------------
# TEA / XTEA (64-bit block, 128-bit key)
# ---------------------------------------------------------------------------


def _xtea_block(block: bytes, key: bytes, *, decrypt: bool, rounds: int = 32, endian: str = ">") -> bytes:
    if len(key) != 16:
        raise ValueError(f"XTEA key must be 16 bytes, got {len(key)}")
    v0, v1 = struct.unpack(f"{endian}2I", block)
    k = struct.unpack(f"{endian}4I", key)
    delta = 0x9E3779B9
    if not decrypt:
        s = 0
        for _ in range(rounds):
            v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & 0xFFFFFFFF
            s = (s + delta) & 0xFFFFFFFF
            v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & 0xFFFFFFFF
    else:
        s = (delta * rounds) & 0xFFFFFFFF
        for _ in range(rounds):
            v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & 0xFFFFFFFF
            s = (s - delta) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & 0xFFFFFFFF
    return struct.pack(f"{endian}2I", v0, v1)


def _tea_block(block: bytes, key: bytes, *, decrypt: bool, rounds: int = 32, endian: str = ">") -> bytes:
    if len(key) != 16:
        raise ValueError(f"TEA key must be 16 bytes, got {len(key)}")
    v0, v1 = struct.unpack(f"{endian}2I", block)
    k0, k1, k2, k3 = struct.unpack(f"{endian}4I", key)
    delta = 0x9E3779B9
    if not decrypt:
        s = 0
        for _ in range(rounds):
            s = (s + delta) & 0xFFFFFFFF
            v0 = (v0 + (((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1))) & 0xFFFFFFFF
            v1 = (v1 + (((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3))) & 0xFFFFFFFF
    else:
        s = (delta * rounds) & 0xFFFFFFFF
        for _ in range(rounds):
            v1 = (v1 - (((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3))) & 0xFFFFFFFF
            v0 = (v0 - (((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1))) & 0xFFFFFFFF
            s = (s - delta) & 0xFFFFFFFF
    return struct.pack(f"{endian}2I", v0, v1)


# ---------------------------------------------------------------------------
# RC5-32 (default 12 rounds)
# ---------------------------------------------------------------------------


def _rc5_expand_key(key: bytes, rounds: int = 12) -> list[int]:
    if not key:
        raise ValueError("RC5 key must not be empty")
    c = max(1, (len(key) + 3) // 4)
    padded = key.ljust(c * 4, b"\x00")
    l_arr = list(struct.unpack(f"<{c}I", padded))
    t = 2 * (rounds + 1)
    s = [0] * t
    s[0] = 0xB7E15163
    for i in range(1, t):
        s[i] = (s[i - 1] + 0x9E3779B9) & 0xFFFFFFFF
    i = j = a = b = 0
    for _ in range(3 * max(t, c)):
        a = s[i] = _rotl32((s[i] + a + b) & 0xFFFFFFFF, 3)
        b = l_arr[j] = _rotl32((l_arr[j] + a + b) & 0xFFFFFFFF, (a + b) & 31)
        i = (i + 1) % t
        j = (j + 1) % c
    return s


def _rc5_block(block: bytes, s: list[int], *, decrypt: bool, rounds: int = 12, endian: str = "<") -> bytes:
    a, b = struct.unpack(f"{endian}2I", block)
    if not decrypt:
        a = (a + s[0]) & 0xFFFFFFFF
        b = (b + s[1]) & 0xFFFFFFFF
        for r in range(1, rounds + 1):
            a = (_rotl32(a ^ b, b & 31) + s[2 * r]) & 0xFFFFFFFF
            b = (_rotl32(b ^ a, a & 31) + s[2 * r + 1]) & 0xFFFFFFFF
    else:
        for r in range(rounds, 0, -1):
            b = _rotr32((b - s[2 * r + 1]) & 0xFFFFFFFF, a & 31) ^ a
            a = _rotr32((a - s[2 * r]) & 0xFFFFFFFF, b & 31) ^ b
        b = (b - s[1]) & 0xFFFFFFFF
        a = (a - s[0]) & 0xFFFFFFFF
    return struct.pack(f"{endian}2I", a, b)


# ---------------------------------------------------------------------------
# Block mode drivers + public facade
# ---------------------------------------------------------------------------


def _run_ecb(data: bytes, block_size: int, fn: Any) -> bytes:
    if len(data) == 0 or len(data) % block_size != 0:
        raise ValueError(f"Input length ({len(data)}) must be a non-zero multiple of {block_size} bytes")
    return b"".join(fn(data[i : i + block_size]) for i in range(0, len(data), block_size))


def _run_cbc(data: bytes, iv: bytes, block_size: int, fn: Any, *, decrypt: bool) -> bytes:
    if len(iv) != block_size:
        raise ValueError(f"CBC IV must be {block_size} bytes, got {len(iv)}")
    if len(data) == 0 or len(data) % block_size != 0:
        raise ValueError(f"Input length ({len(data)}) must be a non-zero multiple of {block_size} bytes")
    out = bytearray()
    prev = iv
    for i in range(0, len(data), block_size):
        blk = data[i : i + block_size]
        if decrypt:
            plain = _xor_bytes(fn(blk), prev)
            out.extend(plain)
            prev = blk
        else:
            ct = fn(_xor_bytes(blk, prev))
            out.extend(ct)
            prev = ct
    return bytes(out)


def crypto_transform(
    *,
    algorithm: str,
    operation: Literal["encrypt", "decrypt"],
    data: bytes,
    key: bytes,
    iv: bytes | None = None,
    rounds: int | None = None,
    counter: int = 0,
    word_endian: Literal["big", "little"] | None = None,
) -> CryptoTransformResult:
    """Perform a deterministic standard cipher encrypt/decrypt operation."""
    alg = algorithm.strip().lower().replace("_", "-")
    is_dec = operation == "decrypt"

    if alg == "xor":
        if not key:
            raise ValueError("XOR key must not be empty")
        out = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    elif alg == "rc4":
        out = _rc4_crypt(data, key)
    elif alg == "chacha20":
        out = _chacha20_crypt(data, key, iv or (b"\x00" * 12), counter=counter)
    elif alg in ("aes-ecb", "aes-128-ecb", "aes-192-ecb", "aes-256-ecb"):
        rks = _aes_expand_key(key)
        fn = (lambda b: _aes_decrypt_block(b, rks)) if is_dec else (lambda b: _aes_encrypt_block(b, rks))
        out = _run_ecb(data, 16, fn)
    elif alg in ("aes-cbc", "aes-128-cbc", "aes-192-cbc", "aes-256-cbc"):
        if iv is None:
            raise ValueError("aes-cbc requires an explicit 16-byte IV")
        rks = _aes_expand_key(key)
        fn = (lambda b: _aes_decrypt_block(b, rks)) if is_dec else (lambda b: _aes_encrypt_block(b, rks))
        out = _run_cbc(data, iv, 16, fn, decrypt=is_dec)
    elif alg in ("aes-ctr", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr"):
        if iv is None or len(iv) != 16:
            raise ValueError("aes-ctr requires a 16-byte initial counter block as IV")
        rks = _aes_expand_key(key)
        ctr_val = int.from_bytes(iv, "big")
        out_buf = bytearray()
        for off in range(0, len(data), 16):
            ks = _aes_encrypt_block(ctr_val.to_bytes(16, "big"), rks)
            chunk = data[off : off + 16]
            out_buf.extend(b ^ k for b, k in zip(chunk, ks, strict=False))
            ctr_val = (ctr_val + 1) & ((1 << 128) - 1)
        out = bytes(out_buf)
    elif alg in ("sm4-ecb", "sm4"):
        rks_sm4 = _sm4_expand_key(key)
        use_rks = list(reversed(rks_sm4)) if is_dec else rks_sm4
        out = _run_ecb(data, 16, lambda b: _sm4_crypt_block(b, use_rks))
    elif alg == "sm4-cbc":
        if iv is None:
            raise ValueError("sm4-cbc requires an explicit 16-byte IV")
        rks_sm4 = _sm4_expand_key(key)
        use_rks = list(reversed(rks_sm4)) if is_dec else rks_sm4
        out = _run_cbc(data, iv, 16, lambda b: _sm4_crypt_block(b, use_rks), decrypt=is_dec)
    elif alg in ("xtea-ecb", "xtea"):
        end = "<" if word_endian == "little" else ">"
        r_cnt = rounds or 32
        out = _run_ecb(data, 8, lambda b: _xtea_block(b, key, decrypt=is_dec, rounds=r_cnt, endian=end))
    elif alg == "xtea-cbc":
        if iv is None:
            raise ValueError("xtea-cbc requires an explicit 8-byte IV")
        end = "<" if word_endian == "little" else ">"
        r_cnt = rounds or 32
        out = _run_cbc(
            data, iv, 8, lambda b: _xtea_block(b, key, decrypt=is_dec, rounds=r_cnt, endian=end), decrypt=is_dec
        )
    elif alg in ("tea-ecb", "tea"):
        end = "<" if word_endian == "little" else ">"
        r_cnt = rounds or 32
        out = _run_ecb(data, 8, lambda b: _tea_block(b, key, decrypt=is_dec, rounds=r_cnt, endian=end))
    elif alg in ("rc5-ecb", "rc5"):
        end = ">" if word_endian == "big" else "<"
        r_cnt = rounds or 12
        s_tbl = _rc5_expand_key(key, rounds=r_cnt)
        out = _run_ecb(data, 8, lambda b: _rc5_block(b, s_tbl, decrypt=is_dec, rounds=r_cnt, endian=end))
    elif alg == "rc5-cbc":
        if iv is None:
            raise ValueError("rc5-cbc requires an explicit 8-byte IV")
        end = ">" if word_endian == "big" else "<"
        r_cnt = rounds or 12
        s_tbl = _rc5_expand_key(key, rounds=r_cnt)
        out = _run_cbc(
            data, iv, 8, lambda b: _rc5_block(b, s_tbl, decrypt=is_dec, rounds=r_cnt, endian=end), decrypt=is_dec
        )
    else:
        with _CUSTOM_CIPHERS_LOCK:
            custom_fn = _CUSTOM_CIPHERS.get(alg)
        if custom_fn is not None:
            raw_out = custom_fn(operation, data, key, iv)
            if not isinstance(raw_out, (bytes, bytearray)):
                raise TypeError(
                    f"Custom cipher '{alg}' must return bytes, got {type(raw_out).__name__}"
                )
            out_bytes = bytes(raw_out)
            return CryptoTransformResult(
                algorithm=alg,
                operation=operation,
                input_size=len(data),
                output_size=len(out_bytes),
                output_hex=out_bytes.hex(),
                output_ascii=_printable_preview(out_bytes),
                notes=["Executed via custom cipher plugin"],
            )
        raise ValueError(
            f"Unsupported algorithm '{algorithm}'. Supported: aes-ecb, aes-cbc, aes-ctr, "
            "sm4-ecb, sm4-cbc, chacha20, rc4, xtea-ecb, xtea-cbc, tea-ecb, rc5-ecb, rc5-cbc, xor"
        )

    return CryptoTransformResult(
        algorithm=alg,
        operation=operation,
        input_size=len(data),
        output_size=len(out),
        output_hex=out.hex(),
        output_ascii=_printable_preview(out),
    )
