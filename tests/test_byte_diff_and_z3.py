"""Tests for byte-aware backend diff(), Z3 zero-padded solutions_hex, and SplitMix64 FP filter."""

from __future__ import annotations

import hashlib
import struct
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from rikune.backends.bridge import ExternalBridgeBackend
from rikune.backends.ghidra import GhidraBackend
from rikune.backends.rizin import RizinBackend, compute_function_diff
from rikune.config import RikuneConfig
from rikune.core.models import BinaryMetadata, FunctionInfo, SectionInfo
from rikune.static.crypto_scan import scan_crypto_bytes
from rikune.verify.symbolic import solve_constraints


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_pair(
    tmp_path: Path, raw_a: bytes, raw_b: bytes
) -> tuple[Path, str, Path, str]:
    path_a = tmp_path / "sample_a.bin"
    path_b = tmp_path / "sample_b.bin"
    path_a.write_bytes(raw_a)
    path_b.write_bytes(raw_b)
    return path_a, _sha(raw_a), path_b, _sha(raw_b)


def _install_mock_z3(
    monkeypatch: pytest.MonkeyPatch,
    *,
    model_values: dict[str, int],
) -> None:
    class _FakeBitVecVal:
        def __init__(self, value: int) -> None:
            self._value = value

        def as_long(self) -> int:
            return self._value

    class _FakeModel:
        def eval(self, bv: str, *, model_completion: bool = True) -> _FakeBitVecVal:
            assert model_completion is True
            return _FakeBitVecVal(model_values[bv])

    class _FakeSolver:
        def from_string(self, _script: str) -> None:
            return None

        def check(self) -> str:
            return "sat"

        def model(self) -> _FakeModel:
            return _FakeModel()

    fake_z3 = types.ModuleType("z3")
    fake_z3.sat = "sat"  # type: ignore[attr-defined]
    fake_z3.unsat = "unsat"  # type: ignore[attr-defined]
    fake_z3.Solver = _FakeSolver  # type: ignore[attr-defined]
    fake_z3.BitVec = lambda name, _width: name  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "z3", fake_z3)


# ---------------------------------------------------------------------------
# 1. Byte-aware diff() across RizinBackend, GhidraBackend, ExternalBridgeBackend
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("backend_kind", ["rizin", "ghidra", "bridge"])
def test_backends_detect_single_byte_in_place_patch_and_identical_match(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend_kind: str,
) -> None:
    # 32-byte raw code buffer with a 16-byte function at offset 0x10;
    # patch 1 byte in-place (je 0x74 -> jne 0x75) while keeping identical size and edges.
    fn_bytes_a = bytes([0x55, 0x48, 0x89, 0xE5, 0x85, 0xFF, 0x74, 0x05]) + b"\x90" * 7 + b"\xC3"
    fn_bytes_b = bytes([0x55, 0x48, 0x89, 0xE5, 0x85, 0xFF, 0x75, 0x05]) + b"\x90" * 7 + b"\xC3"
    raw_a = b"\x00" * 0x10 + fn_bytes_a
    raw_b = b"\x00" * 0x10 + fn_bytes_b

    path_a, sha_a, path_b, sha_b = _write_pair(tmp_path, raw_a, raw_b)
    path_copy = tmp_path / "sample_a_copy.bin"
    path_copy.write_bytes(raw_a)
    sha_copy = _sha(raw_a)

    fn = FunctionInfo(
        address=0x10,
        name="check_auth",
        size=len(fn_bytes_a),
        callers_count=1,
        callees_count=0,
        is_import=False,
    )

    cfg = RikuneConfig(home=tmp_path / "home")
    backend: Any
    if backend_kind == "rizin":
        backend = RizinBackend(cfg)
    elif backend_kind == "ghidra":
        backend = GhidraBackend(cfg)
    else:
        backend = ExternalBridgeBackend("http://127.0.0.1:1")

    monkeypatch.setattr(backend, "list_functions", lambda _p, _sha: [fn])

    # 1-byte in-place patch -> MUST be modified with similarity < 1.0
    patched_diff = backend.diff(path_a, sha_a, path_b, sha_b)
    assert patched_diff.backend == backend_kind
    assert patched_diff.summary["modified"] == 1
    assert patched_diff.summary["matched"] == 0
    assert len(patched_diff.entries) == 1
    entry = patched_diff.entries[0]
    assert entry.status == "modified"
    assert entry.similarity < 1.0
    assert entry.similarity <= 0.999

    # Identical bytes -> matched with similarity == 1.0
    same_diff = backend.diff(path_a, sha_a, path_copy, sha_copy)
    assert same_diff.summary["matched"] == 1
    assert same_diff.summary["modified"] == 0
    assert len(same_diff.entries) == 1
    assert same_diff.entries[0].status == "matched"
    assert same_diff.entries[0].similarity == 1.0


def test_large_function_single_byte_patch_never_rounds_to_one(tmp_path: Path) -> None:
    # A 4096-byte function with a single byte flipped: 4095/4096 = 0.999755...
    # Must clamp to <= 0.999 and remain "modified".
    buf_a = bytearray(b"\x90" * 4096)
    buf_b = bytearray(buf_a)
    buf_b[2048] = 0xCC

    path_a, sha_a, path_b, sha_b = _write_pair(tmp_path, bytes(buf_a), bytes(buf_b))
    fn = FunctionInfo(address=0, name="big_fn", size=4096, is_import=False)

    res = compute_function_diff(path_a, sha_a, [fn], path_b, sha_b, [fn], "rizin")
    assert res.summary["modified"] == 1
    assert res.summary["matched"] == 0
    assert res.entries[0].status == "modified"
    assert res.entries[0].similarity == 0.999


def test_compute_function_diff_falls_back_gracefully_for_missing_files(tmp_path: Path) -> None:
    missing_a = tmp_path / "does_not_exist_a.bin"
    missing_b = tmp_path / "does_not_exist_b.bin"
    fa = FunctionInfo(address=0x401000, name="foo", size=64, callers_count=1, callees_count=2)
    fb_same = FunctionInfo(address=0x401000, name="foo", size=64, callers_count=1, callees_count=2)
    fb_mod = FunctionInfo(address=0x401000, name="bar", size=96, callers_count=1, callees_count=3)
    fa_mod = FunctionInfo(address=0x401000, name="bar", size=64, callers_count=1, callees_count=2)

    res = compute_function_diff(
        missing_a,
        "a" * 64,
        [fa, fa_mod],
        missing_b,
        "b" * 64,
        [fb_same, fb_mod],
        "rizin",
    )
    assert res.summary == {"matched": 1, "modified": 1, "only_a": 0, "only_b": 0}
    by_name = {e.name_a: e for e in res.entries}
    assert by_name["foo"].status == "matched"
    assert by_name["foo"].similarity == 1.0
    assert by_name["bar"].status == "modified"
    assert by_name["bar"].similarity < 1.0


# ---------------------------------------------------------------------------
# 2. Zero-padded SymbolicSolveResult.solutions_hex in solve_constraints()
# ---------------------------------------------------------------------------


def test_solve_constraints_zero_pads_solutions_hex(monkeypatch: pytest.MonkeyPatch) -> None:
    # 32-bit value 0x01b6d4e9 (leading zero nibble) -> "0x01b6d4e9"
    _install_mock_z3(monkeypatch, model_values={"key": 0x01B6D4E9, "zero": 0})
    res32 = solve_constraints(
        variables=["key", "zero"],
        bitwidth=32,
        smt2_assertions=["(= key #x01b6d4e9)", "(= zero #x00000000)"],
    )
    assert res32.ok is True
    assert res32.satisfiable is True
    assert res32.solutions_hex["key"] == "0x01b6d4e9"
    assert res32.solutions_hex["zero"] == "0x00000000"

    # 8-bit value 0x05 / 0x0f -> "0x05" / "0x0f"
    _install_mock_z3(monkeypatch, model_values={"b0": 0x05, "b1": 0x0F})
    res8 = solve_constraints(
        variables=["b0", "b1"],
        bitwidth=8,
        smt2_assertions=["(= b0 #x05)", "(= b1 #x0f)"],
    )
    assert res8.ok is True
    assert res8.satisfiable is True
    assert res8.solutions_hex["b0"] == "0x05"
    assert res8.solutions_hex["b1"] == "0x0f"

    # 64-bit value 0x1 -> 16 hex digits
    _install_mock_z3(monkeypatch, model_values={"q": 1})
    res64 = solve_constraints(
        variables=["q"],
        bitwidth=64,
        smt2_assertions=["(= q #x0000000000000001)"],
    )
    assert res64.ok is True
    assert res64.solutions_hex["q"] == "0x0000000000000001"


# ---------------------------------------------------------------------------
# 3. 64-bit SplitMix/Knuth constant false-positive filtering in crypto_scan
# ---------------------------------------------------------------------------


def test_splitmix64_constant_does_not_trigger_tea_delta_false_positives() -> None:
    splitmix_le = struct.pack("<Q", 0x9E3779B97F4A7C15)  # 15 7c 4a 7f b9 79 37 9e
    splitmix_be = struct.pack(">Q", 0x9E3779B97F4A7C15)  # 9e 37 79 b9 7f 4a 7c 15

    # Multiple SplitMix64 constants in raw buffer (no metadata) -> zero TEA hits
    raw_buf = b"\x00" * 16 + splitmix_le + b"\x00" * 16 + splitmix_le + b"\x00" * 16 + splitmix_be + b"\x00" * 16 + splitmix_be
    hits = scan_crypto_bytes(raw_buf)
    assert [h for h in hits if h.algorithm == "tea_xtea"] == []

    # SplitMix64 inside a .rodata section with BinaryMetadata -> STILL zero TEA hits
    meta = BinaryMetadata(
        file_format="elf",
        sections=[
            SectionInfo(
                name=".rodata",
                virtual_address=0x402000,
                virtual_size=0x200,
                raw_offset=0x100,
                raw_size=0x200,
                entropy=2.0,
                permissions="r--",
            )
        ],
    )
    sec_buf = bytearray(0x400)
    sec_buf[0x120:0x128] = splitmix_le
    sec_buf[0x160:0x168] = splitmix_be
    sec_hits = scan_crypto_bytes(bytes(sec_buf), metadata=meta)
    assert [h for h in sec_hits if h.algorithm == "tea_xtea"] == []


def test_real_32bit_tea_delta_still_detected_in_tea_context_and_alongside_splitmix() -> None:
    splitmix_le = struct.pack("<Q", 0x9E3779B97F4A7C15)
    splitmix_be = struct.pack(">Q", 0x9E3779B97F4A7C15)
    tea_delta_le = struct.pack("<I", 0x9E3779B9)
    tea_sum_le = struct.pack("<I", 0xC6EF3720)
    tea_delta_be = struct.pack(">I", 0x9E3779B9)
    tea_neg_be = struct.pack(">I", 0x61C88647)

    # Coexisting SplitMix64 + real TEA constants: only the real TEA offsets are reported
    buf = (
        b"\x00" * 16
        + splitmix_le
        + b"\x00" * 16
        + tea_delta_le
        + b"\x00" * 8
        + tea_sum_le
        + b"\x00" * 32
        + splitmix_be
        + b"\x00" * 16
        + tea_delta_be
        + b"\x00" * 8
        + tea_neg_be
    )
    hits = scan_crypto_bytes(buf)
    tea_by_sig = {h.signature: h for h in hits if h.algorithm == "tea_xtea"}

    assert "tea_delta_le" in tea_by_sig
    assert tea_by_sig["tea_delta_le"].confidence == "high"
    assert tea_by_sig["tea_delta_le"].file_offset == 16 + 8 + 16  # after splitmix_le, not inside it

    assert "tea_delta_be" in tea_by_sig
    assert tea_by_sig["tea_delta_be"].confidence == "high"
    expected_be_offset = 16 + 8 + 16 + 4 + 8 + 4 + 32 + 8 + 16
    assert tea_by_sig["tea_delta_be"].file_offset == expected_be_offset
