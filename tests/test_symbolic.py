"""Tests for symbolic execution, Z3 constraint solving, and Unicorn cross-verification."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import lief
import pytest

from rikune.static.formats import parse_binary_metadata
from rikune.verify.symbolic import (
    _assemble_solved_bytes,
    _order_byte_variables,
    cross_verify_solution,
    is_symbolic_available,
    solve_constraints,
    solve_path,
    verify_candidate_with_unicorn,
)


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
        step3 = ((step2 >> rot) | ((step2 << (8 - rot)) & 0xFF)) & 0xFF
        orig = step3 ^ byte_mask[i % len(byte_mask)] ^ ((i * 29 + 0x37) & 0xFF)
        chars.append(orig)
    return bytes(chars).decode("ascii")


def _resolve_symbol(binary_path: Path, name: str) -> int:
    meta = parse_binary_metadata(binary_path)
    if meta.file_format == "macho":
        fat = lief.MachO.parse(str(binary_path))
        assert fat is not None and len(fat) > 0
        for sym in fat[0].symbols:
            if sym.value and sym.name in (name, f"_{name}"):
                return int(sym.value)
    else:
        parsed = lief.parse(str(binary_path))
        assert parsed is not None
        for sym in parsed.symbols:
            if sym.value and sym.name in (name, f"_{name}"):
                return int(sym.value)
    raise KeyError(f"Symbol {name!r} not found in {binary_path}")


# ---------------------------------------------------------------------------
# 1. Mock module builders for angr/claripy and z3
# ---------------------------------------------------------------------------


class _FakeSymByte:
    """Minimal symbolic bitvector object recording constraints added to a solver."""

    def __init__(self, name: str, bits: int) -> None:
        self.name = name
        self.bits = bits

    def __eq__(self, other: object) -> tuple[str, str, object]:  # type: ignore[override]
        return ("eq", self.name, other)

    def __ge__(self, other: object) -> tuple[str, str, object]:
        return ("ge", self.name, other)

    def __le__(self, other: object) -> tuple[str, str, object]:
        return ("le", self.name, other)


def _install_mock_angr(
    monkeypatch: pytest.MonkeyPatch,
    *,
    found_bytes: bytes | None,
    steps_before_found: int = 2,
) -> dict[str, Any]:
    """Inject lightweight mocked `angr` and `claripy` modules into sys.modules."""
    trace: dict[str, Any] = {
        "call_state_args": None,
        "memory_stores": [],
        "constraints": [],
        "explore_calls": [],
    }

    fake_claripy = types.ModuleType("claripy")
    fake_claripy.BVS = lambda name, bits: _FakeSymByte(name, bits)  # type: ignore[attr-defined]
    fake_claripy.BVV = lambda val, bits: ("BVV", val, bits)  # type: ignore[attr-defined]
    fake_claripy.Concat = lambda *items: ("Concat", list(items))  # type: ignore[attr-defined]

    class _FakeSolver:
        def add(self, *constraints: Any) -> None:
            trace["constraints"].extend(constraints)

        def eval(self, _expr: Any, cast_to: type[bytes] = bytes) -> bytes:
            assert found_bytes is not None
            return cast_to(found_bytes)

    class _FakeMemory:
        def store(self, addr: int, val: Any) -> None:
            trace["memory_stores"].append((addr, val))

    class _FakeState:
        def __init__(self) -> None:
            self.memory = _FakeMemory()
            self.solver = _FakeSolver()

    class _FakeSimgr:
        def __init__(self, state: _FakeState) -> None:
            self._state = state
            self.active: list[_FakeState] = [state]
            self.found: list[_FakeState] = []
            self._step = 0

        def explore(
            self,
            *,
            find: list[int],
            avoid: list[int],
            n: int = 1,
        ) -> None:
            trace["explore_calls"].append({"find": find, "avoid": avoid, "n": n})
            self._step += 1
            if found_bytes is not None and self._step >= steps_before_found:
                self.found = [self._state]
                self.active = []
            elif found_bytes is None and self._step >= steps_before_found:
                self.active = []

    class _FakeFactory:
        def call_state(self, start_addr: int, *args: Any) -> _FakeState:
            trace["call_state_args"] = (start_addr, args)
            return _FakeState()

        def simulation_manager(self, state: _FakeState) -> _FakeSimgr:
            return _FakeSimgr(state)

    class _FakeProject:
        def __init__(self, path: str, *, auto_load_libs: bool = False) -> None:
            trace["project_path"] = path
            trace["auto_load_libs"] = auto_load_libs
            self.factory = _FakeFactory()

    fake_angr = types.ModuleType("angr")
    fake_angr.Project = _FakeProject  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "angr", fake_angr)
    monkeypatch.setitem(sys.modules, "claripy", fake_claripy)
    return trace


def _install_mock_z3(
    monkeypatch: pytest.MonkeyPatch,
    *,
    sat: bool,
    model_values: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Inject a lightweight mocked `z3` module into sys.modules."""
    trace: dict[str, Any] = {"script": None}
    values = model_values or {}

    class _FakeBitVecVal:
        def __init__(self, value: int) -> None:
            self._value = value

        def as_long(self) -> int:
            return self._value

    class _FakeModel:
        def eval(self, bv: str, *, model_completion: bool = True) -> _FakeBitVecVal:
            assert model_completion is True
            return _FakeBitVecVal(values[bv])

    class _FakeSolver:
        def from_string(self, script: str) -> None:
            trace["script"] = script

        def check(self) -> str:
            return "sat" if sat else "unsat"

        def model(self) -> _FakeModel:
            return _FakeModel()

    fake_z3 = types.ModuleType("z3")
    fake_z3.sat = "sat"  # type: ignore[attr-defined]
    fake_z3.unsat = "unsat"  # type: ignore[attr-defined]
    fake_z3.Solver = _FakeSolver  # type: ignore[attr-defined]
    fake_z3.BitVec = lambda name, _width: name  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "z3", fake_z3)
    return trace


# ---------------------------------------------------------------------------
# 2. Pure-Python helpers & real Unicorn cross-verification on complex_crackme
# ---------------------------------------------------------------------------


def test_order_and_assemble_solved_bytes() -> None:
    assert _order_byte_variables(["b10", "b2", "b0", "b1"]) == ["b0", "b1", "b2", "b10"]
    assert _order_byte_variables(["in_2", "in_0", "in_1"]) == ["in_0", "in_1", "in_2"]
    # Mixed prefixes preserve caller order
    assert _order_byte_variables(["first", "second", "third"]) == ["first", "second", "third"]
    assert _order_byte_variables(["a1", "b0"]) == ["a1", "b0"]

    raw = _assemble_solved_bytes(
        ["b2", "b0", "b1"],
        {"b0": ord("O"), "b1": ord("K"), "b2": ord("!")},
        bitwidth=8,
    )
    assert raw == b"OK!"

    wide_le = _assemble_solved_bytes(
        ["w0", "w1"],
        {"w0": 0x4241, "w1": 0x4443},
        bitwidth=16,
        endianness="little",
    )
    assert wide_le == b"ABCD"

    wide_be = _assemble_solved_bytes(
        ["w0", "w1"],
        {"w0": 0x4142, "w1": 0x4344},
        bitwidth=16,
        endianness="big",
    )
    assert wide_be == b"ABCD"


def test_cross_verify_solution_on_compiled_crackme(compiled_crackme: Path) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    validate_addr = _resolve_symbol(compiled_crackme, "validate_candidate")
    gate_perm_addr = _resolve_symbol(compiled_crackme, "gate_permuted_bytes")

    right_token = _solve_crackme_token()
    wrong_token = "ABCD-1234-EFGH-5678-IJKL"
    assert len(right_token) == 24

    # validate_candidate (uses strlen stub + static gate function-pointer table)
    ok_wrong, emu_wrong = cross_verify_solution(
        compiled_crackme,
        meta,
        target_address=validate_addr,
        candidate=wrong_token,
        expected_return=1,
    )
    assert ok_wrong is False
    assert emu_wrong.ok is True
    assert emu_wrong.return_value == 0

    ok_right_str, emu_right_str = cross_verify_solution(
        compiled_crackme,
        meta,
        target_address=validate_addr,
        candidate=right_token,
        expected_return=1,
    )
    assert ok_right_str is True
    assert emu_right_str.ok is True
    assert emu_right_str.return_value == 1

    # Also works with raw bytes candidate (without trailing NUL) via alias
    ok_right_bytes, emu_right_bytes = verify_candidate_with_unicorn(
        compiled_crackme,
        meta,
        target_address=validate_addr,
        candidate=right_token.encode("ascii"),
        expected_return=1,
    )
    assert ok_right_bytes is True
    assert emu_right_bytes.return_value == 1

    # gate_permuted_bytes
    ok_gate_bad, emu_gate_bad = cross_verify_solution(
        compiled_crackme,
        meta,
        target_address=gate_perm_addr,
        candidate=wrong_token,
        expected_return=1,
    )
    assert ok_gate_bad is False
    assert emu_gate_bad.ok is True
    assert emu_gate_bad.return_value == 0

    ok_gate_good, emu_gate_good = cross_verify_solution(
        compiled_crackme,
        meta,
        target_address=gate_perm_addr,
        candidate=right_token,
        expected_return=1,
    )
    assert ok_gate_good is True
    assert emu_gate_good.ok is True
    assert emu_gate_good.return_value == 1

    # expected_return=None verifies clean completion regardless of return value
    ok_any_ret, emu_any_ret = cross_verify_solution(
        compiled_crackme,
        meta,
        target_address=gate_perm_addr,
        candidate=wrong_token,
        expected_return=None,
    )
    assert ok_any_ret is True
    assert emu_any_ret.return_value == 0

    # Literal string starting with "hex:" must not be treated as a hex directive
    ok_hex_prefix, emu_hex_prefix = cross_verify_solution(
        compiled_crackme,
        meta,
        target_address=validate_addr,
        candidate="hex:not-actually-hex-str",
        expected_return=1,
    )
    assert ok_hex_prefix is False
    assert emu_hex_prefix.ok is True
    assert emu_hex_prefix.return_value == 0

    with pytest.raises(ValueError, match="arg_index"):
        cross_verify_solution(
            compiled_crackme,
            meta,
            target_address=validate_addr,
            candidate=right_token,
            arg_index=-1,
        )


# ---------------------------------------------------------------------------
# 3. Graceful degradation when angr / z3 are unavailable
# ---------------------------------------------------------------------------


def test_graceful_degradation_when_symbolic_backends_absent(
    monkeypatch: pytest.MonkeyPatch,
    compiled_crackme: Path,
) -> None:
    monkeypatch.setitem(sys.modules, "angr", None)
    monkeypatch.setitem(sys.modules, "z3", None)

    avail = is_symbolic_available()
    assert avail == {"angr": False, "z3": False}

    path_res = solve_path(
        compiled_crackme,
        start_address=0x1000,
        find_addresses=[0x1050],
    )
    assert path_res.ok is False
    assert path_res.engine == "angr"
    assert path_res.satisfiable is False
    assert path_res.error is not None and "uv sync --extra symbolic" in path_res.error

    z3_res = solve_constraints(
        variables=["b0"],
        bitwidth=8,
        smt2_assertions=["(= b0 #x41)"],
    )
    assert z3_res.ok is False
    assert z3_res.engine == "z3"
    assert z3_res.satisfiable is False
    assert z3_res.error is not None and "uv sync --extra symbolic" in z3_res.error


# ---------------------------------------------------------------------------
# 4. solve_path + REAL Unicorn cross-verification (mocked angr/claripy)
# ---------------------------------------------------------------------------


def test_solve_path_cross_verifies_valid_solution_in_unicorn(
    monkeypatch: pytest.MonkeyPatch,
    compiled_crackme: Path,
) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    validate_addr = _resolve_symbol(compiled_crackme, "validate_candidate")
    right_token = _solve_crackme_token()

    trace = _install_mock_angr(monkeypatch, found_bytes=right_token.encode("ascii"))
    assert is_symbolic_available()["angr"] is True

    res = solve_path(
        compiled_crackme,
        start_address=validate_addr,
        find_addresses=[validate_addr + 0x40],
        avoid_addresses=[validate_addr + 0x80],
        symbolic_arg_len=24,
        verify_with_unicorn=True,
        metadata=meta,
        expected_return=1,
    )
    assert res.ok is True
    assert res.satisfiable is True
    assert res.explored_states == 2
    assert res.solutions["input"] == right_token
    assert res.solutions_hex["input"] == right_token.encode("ascii").hex()
    assert res.solutions["unicorn_verified"] == "true"
    assert res.solutions["unicorn_return_value"] == "0x1"
    assert trace["call_state_args"] == (validate_addr, (0x5000_0000,))


def test_solve_path_flags_false_positive_via_unicorn(
    monkeypatch: pytest.MonkeyPatch,
    compiled_crackme: Path,
) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    validate_addr = _resolve_symbol(compiled_crackme, "validate_candidate")
    wrong_token = "ZZZZ-9999-ZZZZ-9999-ZZZZ"

    _install_mock_angr(monkeypatch, found_bytes=wrong_token.encode("ascii"))

    res = solve_path(
        compiled_crackme,
        start_address=validate_addr,
        find_addresses=[validate_addr + 0x40],
        symbolic_arg_len=24,
        verify_with_unicorn=True,
        metadata=meta,
        expected_return=1,
    )
    assert res.ok is True
    assert res.satisfiable is True
    assert res.solutions["input"] == wrong_token
    assert res.solutions["unicorn_verified"] == "false"
    assert res.solutions["unicorn_return_value"] == "0x0"


def test_solve_path_arg_index_fixed_prefix_and_unsat(
    monkeypatch: pytest.MonkeyPatch,
    compiled_crackme: Path,
) -> None:
    trace = _install_mock_angr(monkeypatch, found_bytes=b"RK2-TEST")

    res = solve_path(
        compiled_crackme,
        start_address=0x401000,
        find_addresses=[0x401100],
        symbolic_arg_len=8,
        printable_only=True,
        arg_index=2,
        fixed_prefix="RK2-",
    )
    assert res.ok is True
    assert res.satisfiable is True
    assert res.solutions["input"] == "RK2-TEST"
    # arg_index=2 pads arg0 and arg1 with 0 before buf_addr
    assert trace["call_state_args"] == (0x401000, (0, 0, 0x5000_0000))
    # First 4 bytes constrained to exact prefix bytes; remaining 4 bytes get printable bounds
    prefix_constraints = [c for c in trace["constraints"] if c[0] == "eq"]
    assert prefix_constraints == [
        ("eq", "in_0", ord("R")),
        ("eq", "in_1", ord("K")),
        ("eq", "in_2", ord("2")),
        ("eq", "in_3", ord("-")),
    ]
    range_vars = {c[1] for c in trace["constraints"] if c[0] in ("ge", "le")}
    assert range_vars == {"in_4", "in_5", "in_6", "in_7"}

    # Unsatisfiable path returns satisfiable=False without erroring ok
    _install_mock_angr(monkeypatch, found_bytes=None, steps_before_found=3)
    unsat = solve_path(
        compiled_crackme,
        start_address=0x401000,
        find_addresses=[0x401100],
        max_steps=10,
    )
    assert unsat.ok is True
    assert unsat.satisfiable is False
    assert unsat.explored_states == 3
    assert unsat.error is not None

    # Invalid negative arg_index returns ok=False cleanly
    bad_idx = solve_path(
        compiled_crackme,
        start_address=0x401000,
        find_addresses=[0x401100],
        arg_index=-1,
    )
    assert bad_idx.ok is False
    assert bad_idx.error is not None


# ---------------------------------------------------------------------------
# 5. solve_constraints + REAL Unicorn cross-verification (mocked z3)
# ---------------------------------------------------------------------------


def test_solve_constraints_cross_verifies_crackme_token_in_unicorn(
    monkeypatch: pytest.MonkeyPatch,
    compiled_crackme: Path,
) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    validate_addr = _resolve_symbol(compiled_crackme, "validate_candidate")
    gate_perm_addr = _resolve_symbol(compiled_crackme, "gate_permuted_bytes")
    right_token = _solve_crackme_token()
    right_bytes = right_token.encode("ascii")

    # Provide byte variables out of order (b10 before b2, etc.) to verify numeric reassembly
    shuffled_vars = [f"b{i}" for i in range(23, -1, -1)]
    model_vals = {f"b{i}": right_bytes[i] for i in range(24)}
    trace = _install_mock_z3(monkeypatch, sat=True, model_values=model_vals)
    assert is_symbolic_available()["z3"] is True

    res = solve_constraints(
        variables=shuffled_vars,
        bitwidth=8,
        smt2_assertions=[f"(= b{i} #x{right_bytes[i]:02x})" for i in range(24)],
        verify_sample_path=compiled_crackme,
        verify_metadata=meta,
        verify_target_address=validate_addr,
        verify_expected_return=1,
    )
    assert res.ok is True
    assert res.satisfiable is True
    assert res.start_address == validate_addr
    assert res.solutions["assembled"] == right_token
    assert res.solutions_hex["assembled"] == right_bytes.hex()
    assert res.solutions["unicorn_verified"] == "true"
    assert res.solutions["unicorn_return_value"] == "0x1"
    assert "(declare-const b0 (_ BitVec 8))" in trace["script"]

    # Wrong Z3 solution fails Unicorn cross-verification against gate_permuted_bytes
    wrong_bytes = b"AAAA-BBBB-CCCC-DDDD-EEEE"
    _install_mock_z3(
        monkeypatch,
        sat=True,
        model_values={f"b{i}": wrong_bytes[i] for i in range(24)},
    )
    res_bad = solve_constraints(
        variables=[f"b{i}" for i in range(24)],
        bitwidth=8,
        smt2_assertions=["(= b0 #x41)"],
        verify_sample_path=compiled_crackme,
        verify_metadata=meta,
        verify_target_address=gate_perm_addr,
        verify_expected_return=1,
    )
    assert res_bad.ok is True
    assert res_bad.satisfiable is True
    assert res_bad.solutions["assembled"] == wrong_bytes.decode("ascii")
    assert res_bad.solutions["unicorn_verified"] == "false"
    assert res_bad.solutions["unicorn_return_value"] == "0x0"


def test_solve_constraints_unsat_skips_verification(
    monkeypatch: pytest.MonkeyPatch,
    compiled_crackme: Path,
) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    validate_addr = _resolve_symbol(compiled_crackme, "validate_candidate")
    _install_mock_z3(monkeypatch, sat=False)

    res = solve_constraints(
        variables=["b0"],
        bitwidth=8,
        smt2_assertions=["(and (= b0 #x41) (= b0 #x42))"],
        verify_sample_path=compiled_crackme,
        verify_metadata=meta,
        verify_target_address=validate_addr,
        verify_expected_return=1,
    )
    assert res.ok is True
    assert res.satisfiable is False
    assert res.start_address == validate_addr
    assert res.solutions == {}
