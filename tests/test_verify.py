"""End-to-end verification tests: Unicorn micro-emulation, CrackMe solve, Rizin decompile & slice."""

from __future__ import annotations

from pathlib import Path

import pytest

from rikune.engine import RikuneEngine
from rikune.verify.symbolic import is_symbolic_available, solve_constraints
from rikune.verify.unicorn_emu import emulate_bytes


def _solve_crackme_token() -> str:
    """Invert gate_permuted_bytes from complex_crackme.c to derive the 24-byte token."""
    byte_mask = [0x91, 0x27, 0x6D, 0xC3, 0x4A, 0xFE, 0x18, 0xB5]
    byte_salt = [0x13, 0x57, 0x9B, 0xDF, 0x24, 0x68, 0xAC]
    expected = [
        0x59, 0x95, 0xB2, 0x1A, 0x24, 0xDE, 0x74, 0x2A,
        0x5F, 0xEB, 0x4E, 0xC6, 0xD5, 0x73, 0x49, 0x53,
        0x7F, 0xCA, 0x94, 0x12, 0x07, 0x32, 0x75, 0x9F,
    ]
    chars: list[int] = []
    for i, exp in enumerate(expected):
        rot = (i % 5) + 1
        step1 = (exp ^ ((0xA5 - i * 3) & 0xFF)) & 0xFF
        step2 = (step1 - byte_salt[i % len(byte_salt)]) & 0xFF
        # Inverse of rotate_left_8(x, rot) is rotate_right_8(x, rot).
        step3 = ((step2 >> rot) | ((step2 << (8 - rot)) & 0xFF)) & 0xFF
        orig = step3 ^ byte_mask[i % len(byte_mask)] ^ ((i * 29 + 0x37) & 0xFF)
        chars.append(orig)
    return bytes(chars).decode("ascii")


def test_unicorn_raw_bytes_emulation_x64_and_arm64() -> None:
    # x86_64: lea rax, [rdi + rsi]; ret
    x64_add = bytes.fromhex("488d0437c3")
    res_x64 = emulate_bytes(x64_add, arch="x86_64", args=[17, 25])
    assert res_x64.ok is True
    assert res_x64.return_value == 42

    # arm64: add x0, x0, x1; ret
    arm64_add = bytes.fromhex("0000018bc0035fd6")
    res_arm64 = emulate_bytes(arm64_add, arch="arm64", args=[100, 23])
    assert res_arm64.ok is True
    assert res_arm64.return_value == 123


def test_rizin_and_unicorn_e2e_on_compiled_crackme(
    engine: RikuneEngine,
    compiled_crackme: Path,
) -> None:
    if not engine.backends.status().get("rizin"):
        pytest.skip("rizin not installed on host")

    sample = engine.open_sample(compiled_crackme)

    # 1. Function listing & ranking
    fns = engine.list_functions(sample.sha256)
    names = [f.name for f in fns]
    assert any("gate_permuted_bytes" in n for n in names)
    assert any("gate_state_machine" in n for n in names)

    # 2. Call-graph slice around validate_candidate
    sliced = engine.slice_graph(sample.sha256, seed_targets=["validate_candidate"], max_functions=8)
    assert sliced.total_functions_in_binary >= 6
    assert len(sliced.selected_functions) >= 1
    assert len(sliced.decompiled_snippets) >= 1

    # 3. Unicorn micro-emulation directly against the compiled binary's gate functions!
    wrong = "AAAA-BBBB-CCCC-DDDD-EEEE"
    right = _solve_crackme_token()
    assert len(right) == 24

    emu_bad = engine.emulate(sample.sha256, "gate_permuted_bytes", args=[wrong])
    assert emu_bad.ok is True
    assert emu_bad.return_value == 0

    emu_good = engine.emulate(
        sample.sha256,
        "gate_permuted_bytes",
        args=[right],
        record_decoded_as_annotation=True,
    )
    assert emu_good.ok is True
    assert emu_good.return_value == 1

    emu_sm = engine.emulate(sample.sha256, "gate_state_machine", args=[right])
    assert emu_sm.ok is True
    assert emu_sm.return_value == 1

    # 4. Verify live annotation overlay reflects the Unicorn verification in decompile output!
    dec = engine.decompile(sample.sha256, "gate_permuted_bytes")
    assert "[VERIFIED] DECODED (unicorn): ret=0x1" in dec.pseudocode


def test_symbolic_graceful_fallback_or_z3_solve() -> None:
    avail = is_symbolic_available()
    res = solve_constraints(
        variables=["x"],
        bitwidth=8,
        smt2_assertions=["(= (bvxor x #x5a) #x1f)"],
    )
    if avail["z3"]:
        assert res.ok is True
        assert res.satisfiable is True
        assert res.solutions["x"] == str(0x5A ^ 0x1F)
    else:
        assert res.ok is False
        assert res.error is not None and "uv sync --extra symbolic" in res.error
