"""Tests for Wave 4 coverage-guided Unicorn function micro-fuzzer (v24-microfuzz)."""

from __future__ import annotations

from pathlib import Path

import lief

from rikune.static.formats import parse_binary_metadata
from rikune.verify.microfuzz import FuzzFinding, MicroFuzzResult, microfuzz_function


def _resolve_symbol(binary_path: Path, name: str) -> int:
    meta = parse_binary_metadata(binary_path)
    if meta.file_format == "macho":
        fat = lief.MachO.parse(str(binary_path))
        assert fat is not None and len(fat) > 0
        binary = fat[0]
        for sym in binary.symbols:
            if sym.value and sym.name in (name, f"_{name}"):
                return int(sym.value)
    else:
        parsed = lief.parse(str(binary_path))
        assert parsed is not None
        for sym in parsed.symbols:
            if sym.value and sym.name in (name, f"_{name}"):
                return int(sym.value)
    raise AssertionError(f"Symbol {name!r} not found in {binary_path}")


# x86_64 SysV: int check_rk24(const uint8_t *buf /* rdi */, size_t len /* rsi */)
# Sequential branch staircase: len >= 4 && b[0]=='R' && b[1]=='K' && b[2]=='2' && b[3]=='4' -> 1.
# Win block starts at offset +0x1d.
_X64_RK24_STAIRCASE = bytes(
    [
        0x48, 0x83, 0xFE, 0x04,             # 0x00: cmp rsi, 4
        0x72, 0x1E,                         # 0x04: jb  fail (0x24)
        0x80, 0x3F, ord("R"),               # 0x06: cmp byte ptr [rdi], 'R'
        0x75, 0x19,                         # 0x09: jne fail (0x24)
        0x80, 0x7F, 0x01, ord("K"),         # 0x0b: cmp byte ptr [rdi+1], 'K'
        0x75, 0x13,                         # 0x0f: jne fail (0x24)
        0x80, 0x7F, 0x02, ord("2"),         # 0x11: cmp byte ptr [rdi+2], '2'
        0x75, 0x0D,                         # 0x15: jne fail (0x24)
        0x80, 0x7F, 0x03, ord("4"),         # 0x17: cmp byte ptr [rdi+3], '4'
        0x75, 0x07,                         # 0x1b: jne fail (0x24)
        0xB8, 0x01, 0x00, 0x00, 0x00,       # 0x1d: mov eax, 1
        0xC3,                               # 0x22: ret
        0x90,                               # 0x23: nop
        0x31, 0xC0,                         # 0x24: xor eax, eax
        0xC3,                               # 0x26: ret
    ]
)

# x86_64 SysV: dereferences 0x0 only when len >= 4 && buf[0] == 0x7f && buf[1] == 0x45.
# Faulting instruction `mov al, byte ptr [rax]` is at offset +0x13.
_X64_NULL_DEREF_POC = bytes(
    [
        0x48, 0x83, 0xFE, 0x04,             # 0x00: cmp rsi, 4
        0x72, 0x12,                         # 0x04: jb  safe_ret (0x18)
        0x80, 0x3F, 0x7F,                   # 0x06: cmp byte ptr [rdi], 0x7f
        0x75, 0x0D,                         # 0x09: jne safe_ret (0x18)
        0x80, 0x7F, 0x01, 0x45,             # 0x0b: cmp byte ptr [rdi+1], 0x45
        0x75, 0x07,                         # 0x0f: jne safe_ret (0x18)
        0x31, 0xC0,                         # 0x11: xor eax, eax
        0x8A, 0x00,                         # 0x13: mov al, byte ptr [rax]  (NULL deref!)
        0xC3,                               # 0x15: ret
        0x90, 0x90,                         # 0x16: nop; nop
        0x31, 0xC0,                         # 0x18: xor eax, eax
        0xC3,                               # 0x1a: ret
    ]
)


def test_microfuzz_solves_rk24_branch_staircase_via_coverage() -> None:
    """Test 1: Coverage-guided feedback solves a 4-byte 'RK24' branch staircase in <2s."""
    res = microfuzz_function(
        code_bytes=_X64_RK24_STAIRCASE,
        arch="x86_64",
        start_address=0x100000,
        target_return_value=1,
        printable_only=True,
        max_iterations=800,
        rng_seed=1337,
    )

    assert isinstance(res, MicroFuzzResult)
    assert res.ok is True
    assert res.error is None
    assert res.elapsed_ms < 2000.0
    assert res.return_match is not None
    assert isinstance(res.return_match, FuzzFinding)
    assert res.return_match.kind == "return_match"
    assert res.return_match.return_value == 1
    assert res.return_match.input_ascii is not None
    assert res.return_match.input_ascii.startswith("RK24")
    discovered = bytes.fromhex(res.return_match.input_hex)
    assert discovered[:4] == b"RK24"
    assert all(0x20 <= b <= 0x7E for b in discovered)
    # Coverage guidance should observe multiple staircase blocks and grow the corpus.
    assert res.unique_pcs >= 5
    assert res.corpus_size >= 4
    assert res.iterations_run <= 800
    assert res.crashes == []


def test_microfuzz_target_address_early_stop() -> None:
    """Target address hook captures target_hit and halts fuzzing early."""
    base = 0x200000
    win_pc = base + 0x1D
    res = microfuzz_function(
        code_bytes=_X64_RK24_STAIRCASE,
        arch="x86_64",
        start_address=base,
        target_address=win_pc,
        printable_only=True,
        max_iterations=800,
        rng_seed=42,
    )

    assert res.ok is True
    assert res.target_hit is not None
    assert res.target_hit.kind == "target_hit"
    assert bytes.fromhex(res.target_hit.input_hex)[:4] == b"RK24"
    assert res.iterations_run < 800


def test_microfuzz_discovers_null_deref_crash_poc() -> None:
    """Test 2: Discovers null-deref crash PoC gated by len >= 4 && buf[0]==0x7f && buf[1]==0x45."""
    base = 0x100000
    expected_crash_pc = base + 0x13

    res = microfuzz_function(
        code_bytes=_X64_NULL_DEREF_POC,
        arch="x86_64",
        start_address=base,
        dictionary=[b"\x7fE"],
        max_iterations=300,
        rng_seed=1337,
    )

    assert res.ok is True
    assert res.elapsed_ms < 2000.0
    assert len(res.crashes) == 1  # Deduplicated by crash_pc
    crash = res.crashes[0]
    assert crash.kind == "crash"
    assert crash.crash_pc == expected_crash_pc
    assert crash.crash_error is not None
    assert "0x0" in crash.crash_error or "READ_UNMAPPED" in crash.crash_error
    trigger = bytes.fromhex(crash.input_hex)
    assert len(trigger) >= 4
    assert trigger[0] == 0x7F
    assert trigger[1] == 0x45


def test_microfuzz_real_compiled_crackme_validate_candidate(compiled_crackme: Path) -> None:
    """Test 3: Clean coverage-guided execution against real compiled_crackme validate_candidate."""
    meta = parse_binary_metadata(compiled_crackme)
    validate_addr = _resolve_symbol(compiled_crackme, "validate_candidate")

    res = microfuzz_function(
        compiled_crackme,
        metadata=meta,
        start_address=validate_addr,
        max_iterations=120,
        max_instructions=8000,
        min_len=8,
        max_len=32,
        printable_only=True,
        seed_inputs=[b"AAAA-BBBB-CCCC-DDDD-EEEE", b"SHORT"],
        rng_seed=1337,
    )

    assert res.ok is True
    assert res.error is None
    assert res.arch == meta.arch
    assert res.start_address == validate_addr
    assert res.iterations_run == 120
    assert res.unique_pcs > 1
    assert res.corpus_size >= 1
    assert res.crashes == []
    assert res.elapsed_ms < 5000.0


def test_microfuzz_deterministic_and_input_validation() -> None:
    """Identical rng_seed yields identical results; missing code/sample fails gracefully."""
    r1 = microfuzz_function(
        code_bytes=_X64_RK24_STAIRCASE,
        arch="x86_64",
        target_return_value=1,
        printable_only=True,
        max_iterations=800,
        rng_seed=99,
    )
    r2 = microfuzz_function(
        code_bytes=_X64_RK24_STAIRCASE,
        arch="x86_64",
        target_return_value=1,
        printable_only=True,
        max_iterations=800,
        rng_seed=99,
    )
    assert r1.ok is True and r2.ok is True
    assert r1.iterations_run == r2.iterations_run
    assert r1.return_match is not None and r2.return_match is not None
    assert r1.return_match.input_hex == r2.return_match.input_hex

    bad = microfuzz_function()
    assert bad.ok is False
    assert bad.error is not None
