"""Tests for stateful Unicorn breakpoint, indirect-branch, and VM-dispatch tracing."""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

import lief
import pytest

from rikune.static.formats import parse_binary_metadata
from rikune.verify.trace import trace_bytes, trace_function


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


def _resolve_symbols(binary_path: Path, arch: str) -> dict[str, int]:
    """Resolve symbol virtual addresses from an ELF or Mach-O binary via LIEF."""
    symbols: dict[str, int] = {}
    parsed: object
    fat = lief.MachO.parse(str(binary_path))
    if fat and len(fat) > 0:
        chosen = fat[0]
        for cand in fat:
            cpu = str(cand.header.cpu_type).lower()
            if arch == "arm64" and "arm64" in cpu:
                chosen = cand
                break
            if arch == "x86_64" and "x86_64" in cpu:
                chosen = cand
                break
        parsed = chosen
    else:
        parsed = lief.parse(str(binary_path))

    for sym in getattr(parsed, "symbols", []):
        name = str(getattr(sym, "name", "") or "")
        val = int(getattr(sym, "value", 0) or 0)
        if name and val:
            symbols[name] = val
            if name.startswith("_"):
                symbols.setdefault(name[1:], val)
    return symbols


# ---------------------------------------------------------------------------
# 1. Compiled complex_crackme: indirect function pointer table in validate_candidate
# ---------------------------------------------------------------------------


def test_trace_crackme_validate_candidate_indirect_gates(compiled_crackme: Path) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    syms = _resolve_symbols(compiled_crackme, meta.arch)

    validate_addr = syms["validate_candidate"]
    gate_shape_addr = syms["gate_shape"]
    gate_permuted_addr = syms["gate_permuted_bytes"]
    gate_sm_addr = syms["gate_state_machine"]

    token = _solve_crackme_token()
    res = trace_function(
        compiled_crackme,
        meta,
        start_address=validate_addr,
        args=[token],
        trace_indirect_branches=True,
    )

    assert res.ok is True, f"trace failed: {res.error}"
    assert res.return_value == 1
    assert res.instructions_executed > 0

    indirect_events = [e for e in res.events if e.kind == "indirect_branch"]
    expected_order = [gate_shape_addr, gate_permuted_addr, gate_sm_addr]
    assert [e.target for e in indirect_events] == expected_order
    assert res.unique_indirect_targets == expected_order
    assert all(e.mnemonic for e in indirect_events)
    assert [e.step for e in indirect_events] == sorted(e.step for e in indirect_events)


# ---------------------------------------------------------------------------
# 2. Breakpoints, watch_regs, watch_mem, and max_events truncation (raw x86_64)
# ---------------------------------------------------------------------------


def test_trace_bytes_breakpoints_watch_regs_watch_mem_and_truncation() -> None:
    base = 0x100000
    mem_addr = 0x200000

    # x86_64 loop:
    #   xor eax, eax              (31 c0)       -> acc = 0
    #   xor ecx, ecx              (31 c9)       -> i = 0
    # loop:
    #   inc ecx                   (ff c1)       -> i = 1..5
    #   add eax, ecx              (01 c8)       -> acc = 1, 3, 6, 10, 15
    #   mov dword ptr [rdi], eax  (89 07)       -> store acc at mem_addr
    # bp_addr:
    #   cmp ecx, 5                (83 f9 05)
    #   jl loop                   (7c f5)       -> -11 bytes back to loop
    #   ret                       (c3)
    code = bytearray()
    code.extend(b"\x31\xc0")  # xor eax, eax
    code.extend(b"\x31\xc9")  # xor ecx, ecx
    loop_off = len(code)
    code.extend(b"\xff\xc1")  # inc ecx
    code.extend(b"\x01\xc8")  # add eax, ecx
    code.extend(b"\x89\x07")  # mov [rdi], eax
    bp_off = len(code)
    code.extend(b"\x83\xf9\x05")  # cmp ecx, 5
    rel = loop_off - (len(code) + 2)
    code.extend(b"\x7c" + struct.pack("<b", rel))  # jl loop
    code.extend(b"\xc3")  # ret

    bp_addr = base + bp_off

    res = trace_bytes(
        bytes(code),
        arch="x86_64",
        base_address=base,
        args=[mem_addr],
        breakpoints=[bp_addr],
        watch_regs=["rax", "rcx"],
        watch_mem={"acc": (mem_addr, 4)},
        memory_writes={mem_addr: b"\x00\x00\x00\x00"},
        trace_indirect_branches=False,
    )

    assert res.ok is True, f"trace failed: {res.error}"
    assert res.return_value == 15
    assert res.events_truncated is False
    assert len(res.events) == 5

    expected_sums = [1, 3, 6, 10, 15]
    for idx, ev in enumerate(res.events):
        assert ev.kind == "breakpoint"
        assert ev.address == bp_addr
        assert ev.registers == {"rax": expected_sums[idx], "rcx": idx + 1}
        assert ev.memory == {"acc": struct.pack("<I", expected_sums[idx]).hex()}

    # Verify max_events truncation caps events and sets events_truncated=True.
    trunc = trace_bytes(
        bytes(code),
        arch="x86_64",
        base_address=base,
        args=[mem_addr],
        breakpoints=[bp_addr],
        watch_regs=["rax", "rcx"],
        watch_mem={"acc": (mem_addr, 4)},
        memory_writes={mem_addr: b"\x00\x00\x00\x00"},
        trace_indirect_branches=False,
        max_events=3,
    )
    assert trunc.ok is True
    assert trunc.return_value == 15
    assert len(trunc.events) == 3
    assert trunc.events_truncated is True
    assert [e.registers["rcx"] for e in trunc.events] == [1, 2, 3]


def test_trace_bytes_default_watch_regs_per_arch() -> None:
    # x86_64: mov rax, 0x11; ret
    x64 = bytes.fromhex("48c7c011000000c3")
    res_x64 = trace_bytes(x64, arch="x86_64", breakpoints=[0x100007], trace_indirect_branches=False)
    assert res_x64.ok is True
    assert len(res_x64.events) == 1
    assert set(res_x64.events[0].registers) == {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    }
    assert res_x64.events[0].registers["rax"] == 0x11

    # x86: mov eax, 0x22; ret
    x86 = bytes.fromhex("b822000000c3")
    res_x86 = trace_bytes(x86, arch="x86", breakpoints=[0x100005], trace_indirect_branches=False)
    assert res_x86.ok is True
    assert len(res_x86.events) == 1
    assert set(res_x86.events[0].registers) == {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
    assert res_x86.events[0].registers["eax"] == 0x22

    # arm64: mov x8, #0x33; mov x0, x8; ret
    arm64 = struct.pack("<III", 0xD2800668, 0xAA0803E0, 0xD65F03C0)
    res_arm64 = trace_bytes(arm64, arch="arm64", breakpoints=[0x100008], trace_indirect_branches=False)
    assert res_arm64.ok is True
    assert len(res_arm64.events) == 1
    assert set(res_arm64.events[0].registers) == {"x0", "x1", "x2", "x3", "x8", "sp", "lr"}
    assert res_arm64.events[0].registers["x8"] == 0x33
    assert res_arm64.events[0].registers["x0"] == 0x33


# ---------------------------------------------------------------------------
# 3. Raw x86_64 threaded VM dispatcher (`jmp rax`) with pre_calls
# ---------------------------------------------------------------------------


def test_trace_bytes_x64_vm_dispatcher_jmp_rax_with_pre_calls() -> None:
    """Recover exact VM handler dispatch sequence from a raw x86_64 `jmp rax` VM loop."""
    base = 0x100000
    table_addr = 0x200000

    # Layout inside code buffer:
    #   +0x000: run_vm(rdi=bytecode, rsi=table_addr) -> eax=result
    #   +0x040: h_add10  (add eax, 10; jmp dispatch)
    #   +0x060: h_xor5a  (xor eax, 0x5a; jmp dispatch)
    #   +0x080: h_mul3   (imul eax, eax, 3; jmp dispatch)
    #   +0x0a0: h_halt   (ret)
    #   +0x0c0: init_table(rdi=table_addr) -> writes [h_add10, h_xor5a, h_mul3, h_halt] to [rdi]
    code = bytearray(b"\x90" * 0x140)

    h_add10 = base + 0x40
    h_xor5a = base + 0x60
    h_mul3 = base + 0x80
    h_halt = base + 0xA0
    init_addr = base + 0xC0

    # run_vm at +0x00:
    #   xor eax, eax                (31 c0)
    # dispatch (+0x02):
    #   movzx rdx, byte ptr [rdi]   (48 0f b6 17)
    #   inc rdi                     (48 ff c7)
    #   mov rcx, [rsi + rdx*8]      (48 8b 0c d6)
    #   jmp rcx                     (ff e1)
    run_vm = bytes.fromhex("31c0480fb61748ffc7488b0cd6ffe1")
    code[0x00 : len(run_vm)] = run_vm
    dispatch_addr = base + 0x02

    def _put_handler(off: int, body: bytes) -> None:
        end_jmp = base + off + len(body) + 5
        rel32 = dispatch_addr - end_jmp
        chunk = body + b"\xe9" + struct.pack("<i", rel32)
        code[off : off + len(chunk)] = chunk

    _put_handler(0x40, bytes.fromhex("83c00a"))  # add eax, 10
    _put_handler(0x60, bytes.fromhex("83f05a"))  # xor eax, 0x5a
    _put_handler(0x80, bytes.fromhex("6bc003"))  # imul eax, eax, 3
    code[0xA0] = 0xC3  # h_halt: ret

    # init_table(rdi=table_addr): write all 4 64-bit handler pointers into [rdi + 0..24]
    init_code = bytearray()
    for idx, handler in enumerate((h_add10, h_xor5a, h_mul3, h_halt)):
        init_code.extend(b"\x48\xb8" + struct.pack("<Q", handler))  # movabs rax, handler
        init_code.extend(b"\x48\x89\x47" + struct.pack("<b", idx * 8))  # mov [rdi + idx*8], rax
    init_code.append(0xC3)  # ret
    code[0xC0 : 0xC0 + len(init_code)] = init_code

    # Bytecode program: add10 -> mul3 -> xor5a -> add10 -> halt
    # Result: (((0 + 10) * 3) ^ 0x5a) + 10 = (30 ^ 90) + 10 = 68 + 10 = 78
    bytecode = bytes([0, 2, 1, 0, 3])

    res = trace_bytes(
        bytes(code),
        arch="x86_64",
        base_address=base,
        args=[bytecode, table_addr],
        pre_calls=[{"address": init_addr, "args": [table_addr]}],
        memory_writes={table_addr: b"\x00" * 64},
        trace_indirect_branches=True,
    )

    assert res.ok is True, f"VM trace failed: {res.error}"
    assert res.return_value == (((0 + 10) * 3) ^ 0x5A) + 10
    expected_seq = [h_add10, h_mul3, h_xor5a, h_add10, h_halt]
    indirect_targets = [e.target for e in res.events if e.kind == "indirect_branch"]
    assert indirect_targets == expected_seq
    assert res.unique_indirect_targets == [h_add10, h_mul3, h_xor5a, h_halt]
    assert all(e.mnemonic == "jmp" for e in res.events if e.kind == "indirect_branch")


# ---------------------------------------------------------------------------
# 4. Compiled C mini VM dispatcher with pre_calls + direct_call tracing
# ---------------------------------------------------------------------------

_MINI_VM_C = r"""
#include <stdint.h>
#include <stddef.h>

#define NOINLINE __attribute__((noinline))
#define USED __attribute__((used))

typedef uint32_t (*vm_op_t)(uint32_t acc);

static vm_op_t g_handlers[4];

static NOINLINE USED uint32_t vm_op_add7(uint32_t acc) { return acc + 7U; }
static NOINLINE USED uint32_t vm_op_xor33(uint32_t acc) { return acc ^ 0x33U; }
static NOINLINE USED uint32_t vm_op_mul5(uint32_t acc) { return acc * 5U; }
static NOINLINE USED uint32_t vm_op_sub2(uint32_t acc) { return acc - 2U; }

NOINLINE USED void init_vm_handlers(void) {
    g_handlers[0] = vm_op_add7;
    g_handlers[1] = vm_op_xor33;
    g_handlers[2] = vm_op_mul5;
    g_handlers[3] = vm_op_sub2;
}

NOINLINE USED uint32_t helper_finalize(uint32_t v) {
    return v ^ 0x10U;
}

NOINLINE USED uint32_t run_vm(const uint8_t *program, size_t count, uint32_t seed) {
    uint32_t acc = seed;
    for (size_t i = 0; i < count; ++i) {
        acc = g_handlers[program[i] & 3U](acc);
    }
    return helper_finalize(acc) + 1U;
}

int main(void) {
    init_vm_handlers();
    const uint8_t p[2] = {0, 1};
    return (int)run_vm(p, 2, 1);
}
"""


def test_trace_function_compiled_c_vm_with_pre_calls_and_direct_calls(tmp_path: Path) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available")

    src = tmp_path / "mini_vm.c"
    bin_path = tmp_path / "mini_vm"
    src.write_text(_MINI_VM_C, encoding="utf-8")
    subprocess.run([cc, "-O1", "-o", str(bin_path), str(src)], check=True)

    meta = parse_binary_metadata(bin_path)
    syms = _resolve_symbols(bin_path, meta.arch)

    init_addr = syms["init_vm_handlers"]
    run_addr = syms["run_vm"]
    op_add7 = syms["vm_op_add7"]
    op_xor33 = syms["vm_op_xor33"]
    op_mul5 = syms["vm_op_mul5"]
    op_sub2 = syms["vm_op_sub2"]
    helper_addr = syms["helper_finalize"]

    program = bytes([0, 2, 1, 0, 3])
    # seed=4 -> add7(11) -> mul5(55) -> xor33(4) -> add7(11) -> sub2(9) -> finalize(9 ^ 0x10) + 1 = 26
    expected_ret = ((((((4 + 7) * 5) ^ 0x33) + 7) - 2) ^ 0x10) + 1

    res = trace_function(
        bin_path,
        meta,
        start_address=run_addr,
        args=[program, len(program), 4],
        pre_calls=[{"address": init_addr}],
        trace_indirect_branches=True,
        trace_direct_calls=True,
    )

    assert res.ok is True, f"compiled VM trace failed: {res.error}"
    assert res.return_value == expected_ret

    indirect_seq = [e.target for e in res.events if e.kind == "indirect_branch"]
    assert indirect_seq == [op_add7, op_mul5, op_xor33, op_add7, op_sub2]
    assert res.unique_indirect_targets == [op_add7, op_mul5, op_xor33, op_sub2]

    direct_calls = [e.target for e in res.events if e.kind == "direct_call"]
    assert helper_addr in direct_calls
    assert helper_addr not in res.unique_indirect_targets


# ---------------------------------------------------------------------------
# 5. Cross-arch indirect call coverage (x64 `call [mem]`, ARM64 `blr`), max_instructions
# ---------------------------------------------------------------------------


def test_trace_bytes_x64_mem_indirect_call_and_arm64_blr() -> None:
    base = 0x100000
    slot_addr = 0x200000
    callee = base + 0x20

    # x86_64: mov rax, slot_addr; call qword ptr [rax]; ret | callee: mov eax, 0x77; ret
    code = bytearray(b"\x90" * 0x40)
    caller = b"\x48\xb8" + struct.pack("<Q", slot_addr) + b"\xff\x10\xc3"
    code[0 : len(caller)] = caller
    code[0x20:0x26] = b"\xb8\x77\x00\x00\x00\xc3"

    res_x64 = trace_bytes(
        bytes(code),
        arch="x86_64",
        base_address=base,
        memory_writes={slot_addr: struct.pack("<Q", callee)},
        trace_indirect_branches=True,
    )
    assert res_x64.ok is True
    assert res_x64.return_value == 0x77
    assert res_x64.unique_indirect_targets == [callee]
    assert len(res_x64.events) == 1
    assert res_x64.events[0].mnemonic == "call"

    # arm64: save lr on stack? Simpler: br x8 tail-call into callee (`mov x0, #0x42; ret`)
    #   +0x00: br x8          (0xd61f0100)
    #   +0x10: mov x0, #0x42  (0xd2800840); ret (0xd65f03c0)
    arm_callee = base + 0x10
    arm_code = struct.pack("<IIIIII", 0xD61F0100, 0xD503201F, 0xD503201F, 0xD503201F, 0xD2800840, 0xD65F03C0)
    res_arm = trace_bytes(
        arm_code,
        arch="arm64",
        base_address=base,
        registers={"x8": arm_callee},
        trace_indirect_branches=True,
    )
    assert res_arm.ok is True
    assert res_arm.return_value == 0x42
    assert res_arm.unique_indirect_targets == [arm_callee]
    assert res_arm.events[0].mnemonic == "br"


def test_trace_bytes_max_instructions_stop_reason() -> None:
    # Infinite x86_64 loop: jmp $ (eb fe)
    res = trace_bytes(
        b"\xeb\xfe",
        arch="x86_64",
        base_address=0x100000,
        max_instructions=25,
        trace_indirect_branches=False,
    )
    assert res.ok is True
    assert res.stop_reason == "max_instructions_reached"
    assert res.instructions_executed == 25

