"""Tests for Unicorn libc/WinAPI import stubs across ARM64, x86_64 (SysV & Win64), and x86."""

from __future__ import annotations

import shutil
import struct
import subprocess
from collections.abc import Callable
from pathlib import Path

import lief
import pytest
from unicorn import (
    UC_ARCH_ARM64,
    UC_ARCH_X86,
    UC_MODE_32,
    UC_MODE_64,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X16,
)
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_ESP,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from rikune.static.formats import parse_binary_metadata
from rikune.verify.stubs import StubEngine, normalize_symbol_name
from rikune.verify.unicorn_emu import emulate_function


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
    raise KeyError(f"Symbol {name!r} not found in {binary_path}")


def _map_helper(uc: Uc, mapped: list[tuple[int, int]]) -> Callable[[int, int], None]:
    def _map(start: int, size: int) -> None:
        p_start = start & ~0xFFF
        p_end = ((start + max(1, size) + 0xFFF) // 0x1000) * 0x1000
        uc.mem_map(p_start, p_end - p_start, UC_PROT_ALL)
        mapped.append((p_start, p_end))

    return _map


# ---------------------------------------------------------------------------
# 1. Symbol normalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("_strlen", "strlen"),
        ("__imp_strlen", "strlen"),
        ("_imp_strlen", "strlen"),
        ("sym.imp.strlen", "strlen"),
        ("strlen@plt", "strlen"),
        ("strlen@@GLIBC_2.2.5", "strlen"),
        ("___memcpy_chk", "memcpy"),
        ("__memcpy_chk", "memcpy"),
        ("___memset_chk", "memset"),
        ("___memmove_chk", "memmove"),
        ("___stack_chk_fail", "__stack_chk_fail"),
        ("__stack_chk_fail", "__stack_chk_fail"),
        ("___stack_chk_guard", "__stack_chk_guard"),
        ("___stdoutp", "stdout"),
        ("_fwrite$UNIX2003", "fwrite"),
        ("_lstrlenA@4", "lstrlenA"),
        ("__imp_VirtualAlloc", "VirtualAlloc"),
        ("___bzero", "bzero"),
    ],
)
def test_normalize_symbol_name(raw: str, expected: str) -> None:
    assert normalize_symbol_name(raw) == expected


# ---------------------------------------------------------------------------
# 2. Real compiled complex_crackme: gate_shape, validate_candidate, emit_encoded
# ---------------------------------------------------------------------------


def test_crackme_gate_shape_executes_with_strlen_stub(compiled_crackme: Path) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    gate_shape_addr = _resolve_symbol(compiled_crackme, "gate_shape")

    # Wrong length (triggers strlen -> != 24 -> returns 0)
    res_short = emulate_function(
        compiled_crackme,
        meta,
        start_address=gate_shape_addr,
        args=["TOO-SHORT"],
    )
    assert res_short.ok is True, res_short.error
    assert res_short.return_value == 0
    assert res_short.memory_reads["__stub_calls__"]["calls"][0]["symbol"] == "strlen"

    # Right length, wrong separator format -> returns 0
    res_bad_fmt = emulate_function(
        compiled_crackme,
        meta,
        start_address=gate_shape_addr,
        args=["ABCD_1234_EFGH_5678_IJKL"],
    )
    assert res_bad_fmt.ok is True, res_bad_fmt.error
    assert res_bad_fmt.return_value == 0

    # Valid shape -> returns 1
    res_good = emulate_function(
        compiled_crackme,
        meta,
        start_address=gate_shape_addr,
        args=["ABCD-1234-EFGH-5678-IJKL"],
    )
    assert res_good.ok is True, res_good.error
    assert res_good.return_value == 1

    # Confirm disabling stubs causes gate_shape to fail on the unpatched strlen import.
    res_no_stubs = emulate_function(
        compiled_crackme,
        meta,
        start_address=gate_shape_addr,
        args=["ABCD-1234-EFGH-5678-IJKL"],
        enable_stubs=False,
    )
    assert res_no_stubs.ok is False


def test_crackme_validate_candidate_e2e_with_stubs_and_fn_table(compiled_crackme: Path) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    validate_addr = _resolve_symbol(compiled_crackme, "validate_candidate")
    solved_token = _solve_crackme_token()
    assert len(solved_token) == 24

    res_wrong = emulate_function(
        compiled_crackme,
        meta,
        start_address=validate_addr,
        args=["ABCD-1234-EFGH-5678-IJKL"],
    )
    assert res_wrong.ok is True, res_wrong.error
    assert res_wrong.return_value == 0

    res_right = emulate_function(
        compiled_crackme,
        meta,
        start_address=validate_addr,
        args=[solved_token],
    )
    assert res_right.ok is True, res_right.error
    assert res_right.return_value == 1


def test_crackme_emit_encoded_captures_stdout_via_fwrite_fputc_stubs(
    compiled_crackme: Path,
) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    emit_addr = _resolve_symbol(compiled_crackme, "emit_encoded")
    accepted_addr = _resolve_symbol(compiled_crackme, "accepted_message")

    res = emulate_function(
        compiled_crackme,
        meta,
        start_address=emit_addr,
        args=[accepted_addr, 37, 0x5D],
    )
    assert res.ok is True, res.error
    assert "__stub_stdout__" in res.memory_reads
    captured = res.memory_reads["__stub_stdout__"]["ascii"]
    assert captured.endswith("\n")
    assert len(captured) == 38
    called_syms = [c["symbol"] for c in res.memory_reads["__stub_calls__"]["calls"]]
    assert "fwrite" in called_syms
    assert "fputc" in called_syms


# ---------------------------------------------------------------------------
# 3. Compiled C helper exercising malloc, calloc, memcpy, memmove, memset,
#    memcmp, strcmp, strncmp, strnlen, puts, free
# ---------------------------------------------------------------------------


_HELPER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline))
int exercise_libc(const char *input) {
    size_t len = strnlen(input, 64);
    char *buf = (char *)malloc(len + 16);
    if (!buf) return -1;

    char *zeroed = (char *)calloc(1, len + 16);
    if (!zeroed) return -2;

    memcpy(buf, input, len + 1);
    if (strcmp(buf, input) != 0) return -3;
    if (strncmp(buf, input, 4) != 0) return -4;

    // Overlapping memmove inside buf
    memmove(buf + 2, buf, len + 1);
    if (memcmp(buf + 2, input, len) != 0) return -5;

    memset(zeroed, 'Z', 4);
    if (zeroed[0] != 'Z' || zeroed[3] != 'Z' || zeroed[4] != '\0') return -6;

    puts(buf + 2);
    free(buf);
    free(zeroed);
    return (int)len;
}

int main(void) {
    return exercise_libc("hello-stubs");
}
"""


def test_compiled_c_helper_malloc_memcpy_strcmp_puts(tmp_path: Path) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available")

    src = tmp_path / "helper.c"
    out_bin = tmp_path / "helper"
    src.write_text(_HELPER_C, encoding="utf-8")
    # -O0 ensures the compiler emits actual calls to every libc helper rather than constant-folding.
    subprocess.run([cc, "-O0", "-o", str(out_bin), str(src)], check=True)

    meta = parse_binary_metadata(out_bin)
    fn_addr = _resolve_symbol(out_bin, "exercise_libc")

    res = emulate_function(
        out_bin,
        meta,
        start_address=fn_addr,
        args=["hello-stubs"],
        max_instructions=20000,
    )
    assert res.ok is True, res.error
    assert res.return_value == len("hello-stubs")
    assert res.memory_reads["__stub_stdout__"]["ascii"] == "hello-stubs\n"
    called = {c["symbol"] for c in res.memory_reads["__stub_calls__"]["calls"]}
    for expected_fn in ("strnlen", "malloc", "calloc", "memcpy", "strcmp", "strncmp", "memmove", "memcmp", "memset", "puts", "free"):
        assert expected_fn in called, f"Expected stub {expected_fn} in {called}"


# ---------------------------------------------------------------------------
# 4. Direct multi-ABI StubEngine unit tests: x86_64 Win64, x86 cdecl, ARM64
# ---------------------------------------------------------------------------


def test_win64_abi_lstrlenw_and_virtualalloc() -> None:
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped: list[tuple[int, int]] = []
    map_fn = _map_helper(uc, mapped)

    code_base = 0x10000
    data_base = 0x20000
    stack_base = 0x70000
    heap_base = 0x80000
    sentinel = 0x90000

    map_fn(code_base, 0x1000)
    map_fn(data_base, 0x1000)
    map_fn(stack_base, 0x4000)
    map_fn(heap_base, 0x20000)
    sentinel = 0xB0000
    map_fn(sentinel, 0x1000)

    engine = StubEngine(
        uc,
        arch="x86_64",
        calling_convention="win64",
        is_64=True,
        heap_cursor=heap_base,
        heap_end=heap_base + 0x20000,
        map_range=map_fn,
    )

    lstrlenw_slot = engine.allocate_stub_slot("__imp_lstrlenW")
    valloc_slot = engine.allocate_stub_slot("VirtualAlloc")
    assert lstrlenw_slot is not None and valloc_slot is not None

    # Write UTF-16LE string "Rikune" at data_base
    uc.mem_write(data_base, "Rikune".encode("utf-16le") + b"\x00\x00")

    # Machine code: call rax (lstrlenW); ret
    uc.mem_write(code_base, bytes.fromhex("ffd0c3"))
    sp = stack_base + 0x3000
    uc.mem_write(sp, struct.pack("<Q", sentinel))
    uc.reg_write(UC_X86_REG_RSP, sp)
    uc.reg_write(UC_X86_REG_RAX, lstrlenw_slot)
    uc.reg_write(UC_X86_REG_RCX, data_base)
    uc.emu_start(code_base, sentinel, count=50)
    assert uc.reg_read(UC_X86_REG_RAX) == 6

    # Call VirtualAlloc(NULL, 0x1234, 0x3000, 0x04) via Win64 regs (RCX, RDX, R8, R9)
    sp = stack_base + 0x3000
    uc.mem_write(sp, struct.pack("<Q", sentinel))
    uc.reg_write(UC_X86_REG_RSP, sp)
    uc.reg_write(UC_X86_REG_RAX, valloc_slot)
    uc.reg_write(UC_X86_REG_RCX, 0)
    uc.reg_write(UC_X86_REG_RDX, 0x1234)
    uc.reg_write(UC_X86_REG_R8, 0x3000)
    uc.reg_write(UC_X86_REG_R9, 0x04)
    uc.emu_start(code_base, sentinel, count=50)
    alloc_ptr = int(uc.reg_read(UC_X86_REG_RAX))
    assert heap_base <= alloc_ptr < heap_base + 0x20000
    assert alloc_ptr % 0x1000 == 0
    assert bytes(uc.mem_read(alloc_ptr, 16)) == b"\x00" * 16


def test_x86_cdecl_abi_strcmp_lstrlena_and_puts() -> None:
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    mapped: list[tuple[int, int]] = []
    map_fn = _map_helper(uc, mapped)

    code_base = 0x10000
    data_base = 0x20000
    stack_base = 0x70000
    heap_base = 0x80000
    sentinel = 0x90000

    map_fn(code_base, 0x1000)
    map_fn(data_base, 0x1000)
    map_fn(stack_base, 0x4000)
    map_fn(heap_base, 0x10000)
    map_fn(sentinel, 0x1000)

    engine = StubEngine(
        uc,
        arch="x86",
        calling_convention="cdecl",
        is_64=False,
        heap_cursor=heap_base,
        heap_end=heap_base + 0x10000,
        map_range=map_fn,
    )

    strcmp_slot = engine.allocate_stub_slot("strcmp")
    lstrlena_slot = engine.allocate_stub_slot("_lstrlenA@4")
    puts_slot = engine.allocate_stub_slot("puts")
    assert strcmp_slot is not None and lstrlena_slot is not None and puts_slot is not None

    s1 = data_base
    s2 = data_base + 0x40
    uc.mem_write(s1, b"alpha\x00")
    uc.mem_write(s2, b"beta\x00")

    # Code: call eax; ret
    uc.mem_write(code_base, bytes.fromhex("ffd0c3"))

    # 1. strcmp("alpha", "beta") -> negative (< 0 in 32-bit two's complement)
    sp = stack_base + 0x3000
    uc.mem_write(sp, struct.pack("<III", sentinel, s1, s2))
    # Caller does `call eax`, which pushes ret_addr right below [sp], so args must be at [esp+4], [esp+8]
    # after call -> before `call eax`, [sp] is arg0, [sp+4] is arg1; return to sentinel after `ret`!
    # Simpler: put `call eax; add esp, 8; ret`!
    uc.mem_write(code_base, bytes.fromhex("ffd083c408c3"))
    uc.mem_write(sp, struct.pack("<III", s1, s2, sentinel))
    uc.reg_write(UC_X86_REG_ESP, sp)
    uc.reg_write(UC_X86_REG_EAX, strcmp_slot)
    uc.emu_start(code_base, sentinel, count=50)
    ret_val = int(uc.reg_read(UC_X86_REG_EAX))
    # signed 32-bit negative: ord('a') - ord('b') == -1 == 0xFFFFFFFF
    assert ret_val == 0xFFFFFFFF

    # 2. lstrlenA("alpha") -> 5
    uc.mem_write(code_base, bytes.fromhex("ffd083c404c3"))
    uc.mem_write(sp, struct.pack("<II", s1, sentinel))
    uc.reg_write(UC_X86_REG_ESP, sp)
    uc.reg_write(UC_X86_REG_EAX, lstrlena_slot)
    uc.emu_start(code_base, sentinel, count=50)
    assert uc.reg_read(UC_X86_REG_EAX) == 5

    # 3. puts("beta") -> captures "beta\n"
    uc.mem_write(sp, struct.pack("<II", s2, sentinel))
    uc.reg_write(UC_X86_REG_ESP, sp)
    uc.reg_write(UC_X86_REG_EAX, puts_slot)
    uc.emu_start(code_base, sentinel, count=50)
    assert bytes(engine.stdout) == b"beta\n"


def test_arm64_stack_chk_fail_stops_cleanly() -> None:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped: list[tuple[int, int]] = []
    map_fn = _map_helper(uc, mapped)

    code_base = 0x10000
    stack_base = 0x70000
    heap_base = 0x80000
    sentinel = 0x90000

    map_fn(code_base, 0x1000)
    map_fn(stack_base, 0x4000)
    map_fn(heap_base, 0x10000)
    map_fn(sentinel, 0x1000)

    engine = StubEngine(
        uc,
        arch="arm64",
        calling_convention="sysv",
        is_64=True,
        heap_cursor=heap_base,
        heap_end=heap_base + 0x10000,
        map_range=map_fn,
    )
    chk_slot = engine.allocate_stub_slot("___stack_chk_fail")
    assert chk_slot is not None

    # blr x16; mov x0, #99; ret
    uc.mem_write(code_base, struct.pack("<III", 0xD63F0200, 0xD2800C60, 0xD65F03C0))
    uc.reg_write(UC_ARM64_REG_SP, stack_base + 0x3000)
    uc.reg_write(UC_ARM64_REG_LR, sentinel)
    uc.reg_write(UC_ARM64_REG_X16, chk_slot)
    uc.reg_write(UC_ARM64_REG_X0, 0)
    uc.reg_write(UC_ARM64_REG_X1, 0)
    uc.reg_write(UC_ARM64_REG_X2, 0)
    uc.reg_write(UC_ARM64_REG_X3, 0)

    uc.emu_start(code_base, sentinel, count=50)
    assert engine.stopped_by_stub == "__stack_chk_fail"
    # Stopped before `mov x0, #99`
    assert uc.reg_read(UC_ARM64_REG_X0) == 0


def test_x86_64_sysv_abi_memcpy_memcmp_and_fwrite() -> None:
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped: list[tuple[int, int]] = []
    map_fn = _map_helper(uc, mapped)

    code_base = 0x10000
    data_base = 0x20000
    stack_base = 0x70000
    heap_base = 0x80000
    sentinel = 0x90000

    map_fn(code_base, 0x1000)
    map_fn(data_base, 0x1000)
    map_fn(stack_base, 0x4000)
    map_fn(heap_base, 0x10000)
    map_fn(sentinel, 0x1000)

    engine = StubEngine(
        uc,
        arch="x86_64",
        calling_convention="sysv",
        is_64=True,
        heap_cursor=heap_base,
        heap_end=heap_base + 0x10000,
        map_range=map_fn,
    )

    memcpy_slot = engine.allocate_stub_slot("___memcpy_chk")
    memcmp_slot = engine.allocate_stub_slot("memcmp")
    fwrite_slot = engine.allocate_stub_slot("fwrite")
    assert memcpy_slot is not None and memcmp_slot is not None and fwrite_slot is not None

    src = data_base
    dst = data_base + 0x100
    uc.mem_write(src, b"RIKUNE-SYSV")

    # Machine code: call rax; ret
    uc.mem_write(code_base, bytes.fromhex("ffd0c3"))

    def _call(target: int, rdi: int, rsi: int, rdx: int, rcx: int = 0) -> int:
        sp = stack_base + 0x3000
        uc.mem_write(sp, struct.pack("<Q", sentinel))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RAX, target)
        uc.reg_write(UC_X86_REG_RDI, rdi)
        uc.reg_write(UC_X86_REG_RSI, rsi)
        uc.reg_write(UC_X86_REG_RDX, rdx)
        uc.reg_write(UC_X86_REG_RCX, rcx)
        uc.emu_start(code_base, sentinel, count=50)
        return int(uc.reg_read(UC_X86_REG_RAX))

    assert _call(memcpy_slot, dst, src, 11) == dst
    assert bytes(uc.mem_read(dst, 11)) == b"RIKUNE-SYSV"
    assert _call(memcmp_slot, dst, src, 11) == 0
    assert _call(fwrite_slot, dst, 1, 11, 0) == 11
    assert bytes(engine.stdout) == b"RIKUNE-SYSV"


def test_crackme_x86_64_cross_compiled_end_to_end(tmp_path: Path) -> None:
    """Verify x86_64 Mach-O emulation of gate_shape, validate_candidate, and emit_encoded."""
    cc = shutil.which("cc") or shutil.which("clang")
    if not cc:
        pytest.skip("C compiler not available")
    src = Path(__file__).resolve().parent / "fixtures" / "crackmes" / "complex_crackme.c"
    out_bin = tmp_path / "complex_crackme_x64"
    proc = subprocess.run(
        [cc, "-O1", "-arch", "x86_64", "-o", str(out_bin), str(src)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        pytest.skip("x86_64 cross-compilation not supported on this host")

    meta = parse_binary_metadata(out_bin)
    assert meta.arch == "x86_64"

    solved = _solve_crackme_token()
    validate_addr = _resolve_symbol(out_bin, "validate_candidate")
    emit_addr = _resolve_symbol(out_bin, "emit_encoded")
    accepted_addr = _resolve_symbol(out_bin, "accepted_message")

    res_bad = emulate_function(out_bin, meta, start_address=validate_addr, args=["SHORT"])
    assert res_bad.ok is True, res_bad.error
    assert res_bad.return_value == 0

    res_good = emulate_function(out_bin, meta, start_address=validate_addr, args=[solved])
    assert res_good.ok is True, res_good.error
    assert res_good.return_value == 1

    res_emit = emulate_function(out_bin, meta, start_address=emit_addr, args=[accepted_addr, 37, 0x5D])
    assert res_emit.ok is True, res_emit.error
    assert res_emit.memory_reads["__stub_stdout__"]["ascii"].endswith("\n")
