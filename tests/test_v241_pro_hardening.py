"""Tests for v2.4.1 professional-grade hardening fixes."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from rikune.config import RikuneConfig
from rikune.core.models import (
    BasicBlock,
    BinaryMetadata,
    CfgResult,
    DecompileResult,
    ImportEntry,
    SectionInfo,
)
from rikune.engine import RikuneEngine
from rikune.static.crypto_scan import KUZNYECHIK_SBOX, scan_crypto_constants
from rikune.static.heuristics import _scan_inline_syscalls
from rikune.static.js_deobf import deobfuscate_js_text


def _make_elf_meta(
    text_offset: int,
    text_vaddr: int,
    text_size: int,
    *,
    imports: list[str] | None = None,
    compiler_hints: list[str] | None = None,
    extra: dict | None = None,
) -> BinaryMetadata:
    imp_names = imports if imports is not None else ["printf", "malloc", "free", "exit", "puts"]
    return BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        endianness="little",
        compiler_hints=compiler_hints or [],
        imports=[ImportEntry(library="libc.so.6", name=n) for n in imp_names],
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=text_vaddr,
                virtual_size=text_size,
                raw_offset=text_offset,
                raw_size=text_size,
                entropy=5.5,
                permissions="r-x",
            )
        ],
        extra=extra or {},
    )


def test_inline_syscall_detects_true_syscall_and_filters_displacement_false_positives():
    # Machine code containing:
    # 1) lea rax, [rip + 0x00050fc1] -> 48 8d 05 c1 0f 05 00  (FALSE POSITIVE bytes 0f 05!)
    # 2) je +0x00050f               -> 0f 84 0f 05 00 00     (FALSE POSITIVE bytes 0f 05!)
    # 3) mov eax, 59; syscall       -> b8 3b 00 00 00 0f 05  (TRUE inline execve syscall!)
    # 4) ret                        -> c3
    code = (
        b"\x90" * 16
        + b"\x48\x8d\x05\xc1\x0f\x05\x00"
        + b"\x0f\x84\x0f\x05\x00\x00"
        + b"\xb8\x3b\x00\x00\x00"
        + b"\x0f\x05"
        + b"\xc3"
    )
    prefix = b"\x00" * 0x100
    raw = prefix + code
    meta = _make_elf_meta(text_offset=0x100, text_vaddr=0x401000, text_size=len(code))

    hits = _scan_inline_syscalls(raw, meta)
    assert len(hits) == 1
    expected_vaddr = 0x401000 + 16 + 7 + 6 + 5
    assert hits[0]["address"] == expected_vaddr
    assert hits[0]["syscall_nr"] == 59
    assert hits[0]["syscall_name"] == "execve"


def test_inline_syscall_skips_go_and_static_elf():
    code = b"\xb8\x3b\x00\x00\x00\x0f\x05\xc3"
    go_meta = _make_elf_meta(
        text_offset=0,
        text_vaddr=0x401000,
        text_size=len(code),
        compiler_hints=["go"],
    )
    assert _scan_inline_syscalls(code, go_meta) == []

    static_meta = _make_elf_meta(
        text_offset=0,
        text_vaddr=0x401000,
        text_size=len(code),
        imports=[],
    )
    assert _scan_inline_syscalls(code, static_meta) == []


def test_kuznyechik_sbox_detected_plaintext_xor_and_constxor(tmp_path: Path):
    # Plaintext
    p1 = tmp_path / "plain.bin"
    p1.write_bytes(b"\x00" * 16 + KUZNYECHIK_SBOX + b"\x00" * 16)
    plain_hits = scan_crypto_constants(p1)
    assert any(h.algorithm == "kuznyechik" and h.signature == "kuznyechik_sbox" for h in plain_hits)

    # Single-byte XOR
    xored = bytes(b ^ 0xA5 for b in KUZNYECHIK_SBOX)
    p2 = tmp_path / "xor.bin"
    p2.write_bytes(b"\x11" * 16 + xored + b"\x22" * 16)
    xor_hits = scan_crypto_constants(p2)
    assert any(
        h.algorithm == "kuznyechik" and h.signature == "kuznyechik_sbox_single_xor_0xa5"
        for h in xor_hits
    )

    # Two-share adjacent constxor (shareA || shareB where A ^ B == KUZNYECHIK_SBOX)
    share_a = bytes((i * 37 + 13) & 0xFF for i in range(256))
    share_b = bytes(share_a[i] ^ KUZNYECHIK_SBOX[i] for i in range(256))
    p3 = tmp_path / "shares.bin"
    p3.write_bytes(b"\x00" * 32 + share_a + share_b + b"\x00" * 32)
    share_hits = scan_crypto_constants(p3)
    assert any(
        h.algorithm == "kuznyechik" and h.signature == "kuznyechik_sbox_xor_masked"
        for h in share_hits
    )


def test_decompile_lift_falls_back_to_fast_cfg_when_primary_cfg_empty(tmp_path: Path):
    dummy_bin = tmp_path / "dummy.elf"
    dummy_bin.write_bytes(b"\x7fELF" + b"\x00" * 64)

    class _FakePrimaryBackend:
        name = "rizin"

        def list_functions(self, path: Path, sha256: str):
            return []

        def decompile(self, path: Path, sha256: str, target: str, *, include_disasm: bool = False) -> DecompileResult:
            return DecompileResult(
                name=target,
                address=0x10E0,
                backend="rizin",
                pseudocode="; huge raw disassembly",
                output_kind="disassembly_fallback",
            )

        def cfg(self, path: Path, sha256: str, target: str) -> CfgResult:
            return CfgResult(backend="rizin", name=target, address=0x10E0, blocks=[])

    class _FakeFastBackend:
        name = "fast"

        def cfg(self, path: Path, sha256: str, target: str) -> CfgResult:
            return CfgResult(
                backend="fast",
                name=target,
                address=0x10E0,
                blocks=[
                    BasicBlock(
                        address=0x10E0,
                        size=8,
                        instructions=[
                            "0x10e0: mov eax, 0x2a",
                            "0x10e5: ret",
                        ],
                    )
                ],
            )

    primary = _FakePrimaryBackend()
    fast = _FakeFastBackend()
    engine = RikuneEngine(RikuneConfig(home=tmp_path / ".rikune"))

    def _fake_get(name: str):
        return fast if name == "fast" else primary

    with patch.object(engine.backends, "get", side_effect=_fake_get):
        res = engine.decompile(str(dummy_bin), "main", lift=True)

    assert "backend=fast" in res.pseudocode
    assert "return" in res.pseudocode


def test_js_deobf_folds_from_char_code_and_extracts_exports_and_outline():
    src = """
    function decoyHelper(x) { return x + 1; }
    function verifyVault(token) {
        const expected = String.fromCharCode(114, 105, 107, 117, 110, 101);
        return token === expected;
    }
    const computeHash = (a) => a ^ 0x42;
    module.exports = { verifyVault, computeHash };
    """
    res = deobfuscate_js_text(src)
    assert "from_char_code_folding" in res.transforms_applied
    assert '"rikune"' in res.deobfuscated_code
    assert "verifyVault" in res.signals.exported_symbols
    assert "computeHash" in res.signals.exported_symbols
    assert "decoyHelper" in res.signals.function_outline
    assert "verifyVault" in res.signals.function_outline
    assert "computeHash" in res.signals.function_outline
