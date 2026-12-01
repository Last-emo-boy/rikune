"""Tests for Milestone 22: verified crypto_transform primitive, stdlib/regex function filters, and large-function digests."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from rikune.cli import app
from rikune.core.models import DecompileResult, FunctionInfo
from rikune.engine import _is_stdlib_function, _prepend_disasm_digest
from rikune.static.crypto_ops import crypto_transform


def test_crypto_ops_official_test_vectors() -> None:
    # 1. FIPS 197 AES-128 ECB official test vector
    aes_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    aes_pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    aes_ct_expected = "69c4e0d86a7b0430d8cdb78070b4c55a"
    enc = crypto_transform(algorithm="aes-ecb", operation="encrypt", data=aes_pt, key=aes_key)
    assert enc.output_hex == aes_ct_expected
    dec = crypto_transform(algorithm="aes-ecb", operation="decrypt", data=bytes.fromhex(aes_ct_expected), key=aes_key)
    assert dec.output_hex == aes_pt.hex()

    # 2. AES-128-CBC round-trip (matches CREBench AES-128-CBC real vector!)
    cbc_key = bytes.fromhex("b2ba5c6043a020bc99712b1968a8d677")
    cbc_iv = bytes.fromhex("aa1673460a4595d9ece4e8c347307803")
    cbc_ct = bytes.fromhex("73f4cb471908f1071977600498b7b5a27a97f35fdb3e94c3b604bc43240dcdb0")
    cbc_dec = crypto_transform(algorithm="aes-cbc", operation="decrypt", data=cbc_ct, key=cbc_key, iv=cbc_iv)
    assert cbc_dec.output_hex == "4c715932e60fb56e716a5d9af88f5c5764eaea10fb79399b5dd1b69f960d3253"

    # 3. GB/T 32907-2016 SM4-ECB official test vector
    sm4_key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    sm4_pt = bytes.fromhex("0123456789abcdeffedcba9876543210")
    sm4_enc = crypto_transform(algorithm="sm4-ecb", operation="encrypt", data=sm4_pt, key=sm4_key)
    assert sm4_enc.output_hex == "681edf34d206965e86b3e94f536e4246"
    sm4_dec = crypto_transform(algorithm="sm4-ecb", operation="decrypt", data=bytes.fromhex(sm4_enc.output_hex), key=sm4_key)
    assert sm4_dec.output_hex == sm4_pt.hex()

    # 4. RFC 8439 ChaCha20 test vector (Section 2.4.2)
    cc_key = bytes(range(32))
    cc_nonce = bytes.fromhex("000000000000004a00000000")
    cc_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    cc_enc = crypto_transform(algorithm="chacha20", operation="encrypt", data=cc_pt, key=cc_key, iv=cc_nonce, counter=1)
    assert cc_enc.output_hex.startswith("6e2e359a2568f98041ba0728dd0d6981")
    cc_dec = crypto_transform(algorithm="chacha20", operation="decrypt", data=bytes.fromhex(cc_enc.output_hex), key=cc_key, iv=cc_nonce, counter=1)
    assert cc_dec.output_ascii == cc_pt.decode("ascii")

    # 5. RC4, XTEA, TEA, RC5-CBC, XOR round-trips
    rc4_enc = crypto_transform(algorithm="rc4", operation="encrypt", data=b"Plaintext", key=b"Key")
    assert rc4_enc.output_hex == "bbf316e8d940af0ad3"
    assert crypto_transform(algorithm="rc4", operation="decrypt", data=bytes.fromhex(rc4_enc.output_hex), key=b"Key").output_ascii == "Plaintext"

    xkey = bytes.fromhex("00112233445566778899aabbccddeeff")
    xpt = bytes.fromhex("0123456789abcdef")
    xenc = crypto_transform(algorithm="xtea-ecb", operation="encrypt", data=xpt, key=xkey, word_endian="big")
    assert crypto_transform(algorithm="xtea-ecb", operation="decrypt", data=bytes.fromhex(xenc.output_hex), key=xkey, word_endian="big").output_hex == xpt.hex()

    tenc = crypto_transform(algorithm="tea-ecb", operation="encrypt", data=xpt, key=xkey, word_endian="little")
    assert crypto_transform(algorithm="tea-ecb", operation="decrypt", data=bytes.fromhex(tenc.output_hex), key=xkey, word_endian="little").output_hex == xpt.hex()

    r5_iv = bytes.fromhex("0102030405060708")
    r5_pt = b"RIKUNE22" * 2
    r5_enc = crypto_transform(algorithm="rc5-cbc", operation="encrypt", data=r5_pt, key=xkey, iv=r5_iv)
    assert crypto_transform(algorithm="rc5-cbc", operation="decrypt", data=bytes.fromhex(r5_enc.output_hex), key=xkey, iv=r5_iv).output_ascii == "RIKUNE22RIKUNE22"

    xored = crypto_transform(algorithm="xor", operation="decrypt", data=b"\x38\x33\x31", key=b"\x5a")
    assert xored.output_ascii == "bik"


def test_stdlib_filter_and_large_disasm_digest() -> None:
    assert _is_stdlib_function(FunctionInfo(address=1, name="runtime.chansend", size=64))
    assert _is_stdlib_function(FunctionInfo(address=2, name="std::vector<int>::push_back", size=64))
    assert not _is_stdlib_function(
        FunctionInfo(address=3, name="github.com/caddyserver/caddy/v2/modules/caddyhttp.checkDebugMode", size=832)
    )

    big_lines = [
        "│       ╎   0x0001ea48      push  rbp",
        "0x10e0: movabs rax, 0xd995450a467316aa",
        "0x10ea: call 0x2220 ; key_derive",
        "0x10ef: lea rdi, [rip + 0x2200] ; 0x3300 -> 'Ciphertext:'",
    ] + [f"│       ╎   0x0001{0xeb00 + i:04x}      xor eax, ebx" for i in range(400)]
    res = DecompileResult(
        backend="rizin",
        address=0x10E0,
        name="main",
        output_kind="disassembly_fallback",
        pseudocode="\n".join(big_lines),
    )
    digested = _prepend_disasm_digest(res)
    assert "=== Function Digest" in digested.pseudocode
    assert "0xd995450a467316aa" in digested.pseudocode
    assert "0x2220" in digested.pseudocode
    # Line PC addresses must NOT pollute Key Immediates
    digest_block = digested.pseudocode.split("=== End Digest ===")[0]
    assert "0x0001ea48" not in digest_block


def test_cli_crypto_command(tmp_path: Path, monkeypatch: object) -> None:
    runner = CliRunner()
    monkeypatch.setenv("RIKUNE_HOME", str(tmp_path / "home"))  # type: ignore[attr-defined]
    res = runner.invoke(
        app,
        [
            "crypto",
            "decrypt",
            "--alg",
            "aes-cbc",
            "--key",
            "b2ba5c6043a020bc99712b1968a8d677",
            "--iv",
            "aa1673460a4595d9ece4e8c347307803",
            "--data",
            "73f4cb471908f1071977600498b7b5a27a97f35fdb3e94c3b604bc43240dcdb0",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["output_hex"] == "4c715932e60fb56e716a5d9af88f5c5764eaea10fb79399b5dd1b69f960d3253"
