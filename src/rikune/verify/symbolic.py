"""Optional angr / Z3 symbolic execution & constraint solver with Unicorn cross-verification."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from typing import Any, Literal

from rikune.core.models import BinaryMetadata, EmulationResult, SymbolicSolveResult
from rikune.verify.unicorn_emu import emulate_function

_INDEXED_VAR_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*?)(\d+)$")


def _is_module_available(name: str) -> bool:
    if name in sys.modules:
        return sys.modules[name] is not None
    return importlib.util.find_spec(name) is not None


def is_symbolic_available() -> dict[str, bool]:
    return {
        "angr": _is_module_available("angr"),
        "z3": _is_module_available("z3"),
    }


def _return_matches(actual: int | None, expected: int | None, bits: int = 64) -> bool:
    if expected is None:
        return True
    if actual is None:
        return False
    if actual == expected:
        return True
    if expected < 0:
        mask32 = 0xFFFF_FFFF
        mask_arch = (1 << bits) - 1 if bits > 0 else 0xFFFF_FFFF_FFFF_FFFF
        return actual == (expected & mask32) or actual == (expected & mask_arch)
    return False


def _order_byte_variables(variables: list[str]) -> list[str]:
    """Sort indexed variables (e.g. b0..b23) numerically if all share one prefix; else keep order."""
    if not variables:
        return []
    matches = [_INDEXED_VAR_RE.match(name) for name in variables]
    if all(m is not None for m in matches):
        prefixes = {m.group(1) for m in matches if m is not None}
        if len(prefixes) == 1:
            paired = [
                (int(m.group(2)), idx, name)
                for idx, (name, m) in enumerate(zip(variables, matches, strict=True))
                if m is not None
            ]
            paired.sort(key=lambda item: (item[0], item[1]))
            return [item[2] for item in paired]
    return list(variables)


def _assemble_solved_bytes(
    variables: list[str],
    solved_values: dict[str, int],
    bitwidth: int,
    *,
    endianness: Literal["little", "big"] = "little",
) -> bytes:
    """Assemble ordered bitvector model values into a contiguous candidate byte buffer."""
    ordered = _order_byte_variables(variables)
    if bitwidth <= 8:
        return bytes(solved_values[name] & 0xFF for name in ordered)
    byte_width = (bitwidth + 7) // 8
    mask = (1 << bitwidth) - 1
    chunks = [
        (solved_values[name] & mask).to_bytes(byte_width, byteorder=endianness, signed=False)
        for name in ordered
    ]
    return b"".join(chunks)


def cross_verify_solution(
    sample_path: Path,
    metadata: BinaryMetadata,
    *,
    target_address: int,
    candidate: bytes | str,
    expected_return: int | None = 1,
    arg_index: int = 0,
    extra_args: list[Any] | None = None,
    max_instructions: int = 50_000,
    calling_convention: str | None = None,
    arch_override: str | None = None,
) -> tuple[bool, EmulationResult]:
    """Deterministically verify a candidate input in Unicorn with libc/WinAPI stubs enabled."""
    if arg_index < 0:
        raise ValueError("arg_index must be >= 0")

    if isinstance(candidate, str):
        raw_arg = candidate.encode("utf-8") + b"\x00"
    else:
        raw_bytes = bytes(candidate)
        raw_arg = raw_bytes if raw_bytes.endswith(b"\x00") else raw_bytes + b"\x00"

    if extra_args is None:
        call_args: list[Any] = [0] * arg_index + [raw_arg]
    else:
        call_args = list(extra_args)
        while len(call_args) < arg_index:
            call_args.append(0)
        call_args.insert(arg_index, raw_arg)

    try:
        emu_res = emulate_function(
            sample_path,
            metadata,
            start_address=target_address,
            args=call_args,
            max_instructions=max_instructions,
            calling_convention=calling_convention,
            arch_override=arch_override,
            enable_stubs=True,
        )
    except Exception as exc:
        emu_res = EmulationResult(
            ok=False,
            arch=arch_override or metadata.arch,
            start_address=target_address,
            end_address=target_address,
            instructions_executed=0,
            stop_reason="error",
            error=str(exc),
        )
        return False, emu_res

    completed_cleanly = emu_res.ok and emu_res.stop_reason == "completed"
    verified = completed_cleanly and _return_matches(
        emu_res.return_value, expected_return, metadata.bits
    )
    return verified, emu_res


verify_candidate_with_unicorn = cross_verify_solution


def solve_path(
    sample_path: Path,
    *,
    start_address: int,
    find_addresses: list[int],
    avoid_addresses: list[int] | None = None,
    symbolic_arg_len: int = 32,
    printable_only: bool = True,
    max_steps: int = 2000,
    arg_index: int = 0,
    fixed_prefix: str | None = None,
    verify_with_unicorn: bool = False,
    metadata: BinaryMetadata | None = None,
    expected_return: int | None = None,
) -> SymbolicSolveResult:
    """Use angr to find an input that steers execution from start_address to find_addresses."""
    if not is_symbolic_available()["angr"]:
        return SymbolicSolveResult(
            ok=False,
            engine="angr",
            satisfiable=False,
            start_address=start_address,
            find_addresses=find_addresses,
            avoid_addresses=avoid_addresses or [],
            error="angr is not installed. Install optional symbolic extra with: uv sync --extra symbolic",
        )

    if arg_index < 0:
        return SymbolicSolveResult(
            ok=False,
            engine="angr",
            satisfiable=False,
            start_address=start_address,
            find_addresses=find_addresses,
            avoid_addresses=avoid_addresses or [],
            error="arg_index must be >= 0",
        )

    import angr
    import claripy

    try:
        proj = angr.Project(str(sample_path), auto_load_libs=False)
        prefix_bytes = fixed_prefix.encode("utf-8") if fixed_prefix else b""
        arg_len = max(1, symbolic_arg_len, len(prefix_bytes))
        sym_bytes = [claripy.BVS(f"in_{i}", 8) for i in range(arg_len)]
        sym_buf = claripy.Concat(*sym_bytes)

        buf_addr = 0x5000_0000
        call_args: list[Any] = [0] * arg_index + [buf_addr]
        state = proj.factory.call_state(start_address, *call_args)
        state.memory.store(buf_addr, sym_buf)
        state.memory.store(buf_addr + arg_len, claripy.BVV(0, 8))

        for i, byte_val in enumerate(prefix_bytes):
            state.solver.add(sym_bytes[i] == byte_val)

        if printable_only:
            for b in sym_bytes[len(prefix_bytes) :]:
                state.solver.add(b >= 0x20, b <= 0x7E)

        simgr = proj.factory.simulation_manager(state)
        steps = 0
        while simgr.active and not simgr.found and steps < max_steps:
            simgr.explore(find=find_addresses, avoid=avoid_addresses or [], n=1)
            steps += 1
    except Exception as exc:
        return SymbolicSolveResult(
            ok=False,
            engine="angr",
            satisfiable=False,
            start_address=start_address,
            find_addresses=find_addresses,
            avoid_addresses=avoid_addresses or [],
            error=str(exc),
        )

    if simgr.found:
        found_state = simgr.found[0]
        raw = bytes(found_state.solver.eval(sym_buf, cast_to=bytes))
        solutions: dict[str, str] = {"input": raw.decode("utf-8", errors="replace")}
        solutions_hex: dict[str, str] = {"input": raw.hex()}

        if verify_with_unicorn and metadata is not None:
            verified, emu_res = cross_verify_solution(
                sample_path,
                metadata,
                target_address=start_address,
                candidate=raw,
                expected_return=expected_return,
                arg_index=arg_index,
            )
            solutions["unicorn_verified"] = "true" if verified else "false"
            solutions["unicorn_return_value"] = (
                hex(emu_res.return_value) if emu_res.return_value is not None else "none"
            )
            if emu_res.error:
                solutions["unicorn_error"] = emu_res.error

        return SymbolicSolveResult(
            ok=True,
            engine="angr",
            satisfiable=True,
            start_address=start_address,
            find_addresses=find_addresses,
            avoid_addresses=avoid_addresses or [],
            solutions=solutions,
            solutions_hex=solutions_hex,
            explored_states=steps,
        )

    return SymbolicSolveResult(
        ok=True,
        engine="angr",
        satisfiable=False,
        start_address=start_address,
        find_addresses=find_addresses,
        avoid_addresses=avoid_addresses or [],
        explored_states=steps,
        error="No satisfying path found within step budget.",
    )


def solve_constraints(
    *,
    variables: list[str],
    bitwidth: int = 8,
    smt2_assertions: list[str],
    verify_sample_path: Path | None = None,
    verify_metadata: BinaryMetadata | None = None,
    verify_target_address: int | None = None,
    verify_expected_return: int | None = None,
    verify_arg_index: int = 0,
) -> SymbolicSolveResult:
    """Solve bitvector constraints via Z3 SMT-LIB2 assertions with optional Unicorn verification."""
    target_addr = verify_target_address or 0
    if not is_symbolic_available()["z3"]:
        return SymbolicSolveResult(
            ok=False,
            engine="z3",
            satisfiable=False,
            start_address=target_addr,
            error="z3-solver is not installed. Install optional symbolic extra with: uv sync --extra symbolic",
        )

    import z3

    decls = "\n".join(f"(declare-const {name} (_ BitVec {bitwidth}))" for name in variables)
    asserts = "\n".join(f"(assert {expr})" for expr in smt2_assertions)
    script = f"{decls}\n{asserts}\n"

    try:
        solver = z3.Solver()
        solver.from_string(script)
        if solver.check() != z3.sat:
            return SymbolicSolveResult(
                ok=True,
                engine="z3",
                satisfiable=False,
                start_address=target_addr,
            )

        model = solver.model()
        raw_vals: dict[str, int] = {}
        sols: dict[str, str] = {}
        sols_hex: dict[str, str] = {}
        hex_width = max(1, (bitwidth + 3) // 4)
        for name in variables:
            bv = z3.BitVec(name, bitwidth)
            val = int(model.eval(bv, model_completion=True).as_long())
            raw_vals[name] = val
            sols[name] = str(val)
            sols_hex[name] = f"0x{val:0{hex_width}x}"
    except Exception as exc:
        return SymbolicSolveResult(
            ok=False,
            engine="z3",
            satisfiable=False,
            start_address=target_addr,
            error=str(exc),
        )

    if (
        verify_sample_path is not None
        and verify_metadata is not None
        and verify_target_address is not None
    ):
        assembled = _assemble_solved_bytes(
            variables,
            raw_vals,
            bitwidth,
            endianness=verify_metadata.endianness,
        )
        sols["assembled"] = assembled.decode("utf-8", errors="replace")
        sols_hex["assembled"] = assembled.hex()
        verified, emu_res = cross_verify_solution(
            verify_sample_path,
            verify_metadata,
            target_address=verify_target_address,
            candidate=assembled,
            expected_return=verify_expected_return,
            arg_index=verify_arg_index,
        )
        sols["unicorn_verified"] = "true" if verified else "false"
        sols["unicorn_return_value"] = (
            hex(emu_res.return_value) if emu_res.return_value is not None else "none"
        )
        if emu_res.error:
            sols["unicorn_error"] = emu_res.error

    return SymbolicSolveResult(
        ok=True,
        engine="z3",
        satisfiable=True,
        start_address=target_addr,
        solutions=sols,
        solutions_hex=sols_hex,
    )
