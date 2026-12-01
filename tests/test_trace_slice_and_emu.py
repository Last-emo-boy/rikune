"""Unit tests for Lane 3: trace VM slicing, RISC-V emulation, Win32 PEB/WinAPI, and ARM64 ObjC."""

from __future__ import annotations

import struct

import pytest
from unicorn import (
    UC_ARCH_ARM64,
    UC_ARCH_X86,
    UC_MODE_32,
    UC_MODE_ARM,
    UC_MODE_LITTLE_ENDIAN,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X16,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
    UC_ARM64_REG_X25,
    UC_ARM64_REG_X26,
)
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ESP

from rikune.verify.platform_stubs import (
    RISCV_LINUX_SYSCALLS,
    ObjCMsgSendStub,
    WinApiStubRecorder,
    build_win32_peb_layout,
    emulate_riscv_snippet,
    get_riscv_arch_descriptor,
    is_riscv_available,
)
from rikune.verify.trace_slice import TraceStep, analyze_and_slice_trace

# ===========================================================================
# 1. VM Dispatcher Detection & Backward Trace Slicing Tests
# ===========================================================================


def _build_synthetic_vm_trace() -> list[TraceStep]:
    """Build a 150-step x86_64 VM trace hiding `rax = (rdi ^ 0x55) + 0x10` across 10 dispatches."""
    steps: list[TraceStep] = []
    dispatcher_base = 0x401000
    handler_addrs = [0x402000 + i * 0x100 for i in range(6)]

    # Payload handlers placed inside specific VM dispatch cycles
    real_ops_by_cycle: dict[int, tuple[int, list[tuple[str, str]]]] = {
        2: (handler_addrs[1], [("mov", "rbx, rdi")]),
        5: (handler_addrs[2], [("xor", "rbx, 0x55")]),
        7: (handler_addrs[3], [("add", "rbx, 0x10")]),
        9: (handler_addrs[4], [("mov", "rax, rbx")]),
    }

    for cycle in range(10):
        # 5-instruction VM fetch/decode/dispatch prologue (constant addresses per cycle)
        steps.append(TraceStep(address=dispatcher_base + 0x00, mnemonic="movzx", op_str="rcx, byte ptr [rsi]"))
        steps.append(TraceStep(address=dispatcher_base + 0x04, mnemonic="inc", op_str="rsi"))
        steps.append(TraceStep(address=dispatcher_base + 0x07, mnemonic="mov", op_str="rdx, qword ptr [r8 + rcx*8]"))
        steps.append(TraceStep(address=dispatcher_base + 0x0B, mnemonic="add", op_str="r14, 1"))
        steps.append(TraceStep(address=dispatcher_base + 0x0F, mnemonic="jmp", op_str="rdx"))

        # Handler body (10 instructions per cycle -> 15 instructions/cycle * 10 cycles = 150 steps)
        if cycle in real_ops_by_cycle:
            h_addr, real_ops = real_ops_by_cycle[cycle]
            # 4 junk instructions, then real semantic op, then 5 junk instructions
            steps.append(TraceStep(address=h_addr + 0x00, mnemonic="push", op_str="r12"))
            steps.append(TraceStep(address=h_addr + 0x02, mnemonic="mov", op_str="r12, r9"))
            steps.append(TraceStep(address=h_addr + 0x05, mnemonic="xor", op_str="r12, 0xdead"))
            steps.append(TraceStep(address=h_addr + 0x0B, mnemonic="add", op_str="r10, r12"))
            for off_idx, (mnem, op) in enumerate(real_ops):
                steps.append(TraceStep(address=h_addr + 0x20 + off_idx * 4, mnemonic=mnem, op_str=op))
            steps.append(TraceStep(address=h_addr + 0x30, mnemonic="sub", op_str="r11, 3"))
            steps.append(TraceStep(address=h_addr + 0x34, mnemonic="rol", op_str="r11, 2"))
            steps.append(TraceStep(address=h_addr + 0x38, mnemonic="pop", op_str="r12"))
            steps.append(TraceStep(address=h_addr + 0x3A, mnemonic="nop", op_str=""))
            steps.append(TraceStep(address=h_addr + 0x3B, mnemonic="jmp", op_str=hex(dispatcher_base)))
        else:
            h_addr = handler_addrs[cycle % len(handler_addrs)]
            steps.append(TraceStep(address=h_addr + 0x00, mnemonic="push", op_str="r13"))
            steps.append(TraceStep(address=h_addr + 0x02, mnemonic="mov", op_str="r13, r14"))
            steps.append(TraceStep(address=h_addr + 0x05, mnemonic="xor", op_str="r13, 0x1337"))
            steps.append(TraceStep(address=h_addr + 0x0B, mnemonic="add", op_str="r9, r13"))
            steps.append(TraceStep(address=h_addr + 0x0E, mnemonic="shl", op_str="r10, 1"))
            steps.append(TraceStep(address=h_addr + 0x11, mnemonic="or", op_str="r10, 0x7"))
            steps.append(TraceStep(address=h_addr + 0x15, mnemonic="dec", op_str="r15"))
            steps.append(TraceStep(address=h_addr + 0x18, mnemonic="pop", op_str="r13"))
            steps.append(TraceStep(address=h_addr + 0x1A, mnemonic="nop", op_str=""))
            steps.append(TraceStep(address=h_addr + 0x1B, mnemonic="jmp", op_str=hex(dispatcher_base)))

    assert len(steps) == 150
    return steps


def test_vm_dispatcher_detection_and_backward_slice_x64() -> None:
    steps = _build_synthetic_vm_trace()
    report = analyze_and_slice_trace(steps, target_reg="rax", arch="x86_64")

    assert report.total_steps == 150
    assert report.vm_detected is True
    assert len(report.vm_dispatchers) == 1

    dispatcher = report.vm_dispatchers[0]
    assert dispatcher.address == 0x40100F
    assert dispatcher.address_hex == "0x40100f"
    assert dispatcher.hit_count == 10
    assert dispatcher.distinct_targets >= 2
    assert dispatcher.indirect_mnemonic == "jmp"
    assert len(report.hot_handlers) >= 2

    # Confirm massive dead-code elimination (>= 70% reduction)
    assert report.reduction_ratio >= 0.70
    assert report.sliced_steps == 4

    sliced_pairs = [(s.mnemonic, s.op_str) for s in report.sliced_instructions]
    assert sliced_pairs == [
        ("mov", "rbx, rdi"),
        ("xor", "rbx, 0x55"),
        ("add", "rbx, 0x10"),
        ("mov", "rax, rbx"),
    ]
    joined_summary = "\n".join(report.semantic_summary)
    assert "xor" in joined_summary
    assert "add" in joined_summary


def test_trace_slice_subregs_push_pop_and_zeroing_idiom() -> None:
    steps = [
        TraceStep(address=0x1000, mnemonic="mov", op_str="rax, 0x9999"),  # killed by xor eax, eax
        TraceStep(address=0x1005, mnemonic="xor", op_str="eax, eax"),     # zeroing idiom
        TraceStep(address=0x1007, mnemonic="mov", op_str="rcx, rdi"),
        TraceStep(address=0x100A, mnemonic="push", op_str="rcx"),           # pushes rcx onto stack
        TraceStep(address=0x100B, mnemonic="push", op_str="r11"),           # unrelated stack noise
        TraceStep(address=0x100D, mnemonic="pop", op_str="r11"),            # unrelated stack noise
        TraceStep(address=0x100F, mnemonic="pop", op_str="rdx"),            # pops rcx into rdx
        TraceStep(address=0x1010, mnemonic="xor", op_str="edx, 0xaa"),
        TraceStep(address=0x1013, mnemonic="add", op_str="eax, edx"),
        TraceStep(address=0x1015, mnemonic="mov", op_str="r9, 0x1234"),     # dead
    ]
    report = analyze_and_slice_trace(steps, target_reg="eax", arch="x86_64")

    assert report.target_register == "rax"
    assert report.vm_detected is False
    kept_addrs = [s.address for s in report.sliced_instructions]
    # 0x1000 is killed by `xor eax, eax`, 0x100B/0x100D/0x1015 are dead
    assert 0x1000 not in kept_addrs
    assert 0x100B not in kept_addrs
    assert 0x100D not in kept_addrs
    assert 0x1015 not in kept_addrs
    assert kept_addrs == [0x1005, 0x1007, 0x100A, 0x100F, 0x1010, 0x1013]


def test_trace_slice_arm64_and_riscv_vm_dispatch() -> None:
    arm_steps = [
        TraceStep(address=0x2000, mnemonic="br", op_str="x8"),
        TraceStep(address=0x2100, mnemonic="eor", op_str="w0, w1, #0x33"),
        TraceStep(address=0x2104, mnemonic="add", op_str="x9, x9, #1"),
        TraceStep(address=0x2000, mnemonic="br", op_str="x8"),
        TraceStep(address=0x2200, mnemonic="add", op_str="x0, x0, #7"),
        TraceStep(address=0x2000, mnemonic="br", op_str="x8"),
        TraceStep(address=0x2300, mnemonic="mov", op_str="x10, #99"),
    ]
    arm_rep = analyze_and_slice_trace(arm_steps, target_reg="w0", arch="arm64")
    assert arm_rep.vm_detected is True
    assert arm_rep.vm_dispatchers[0].indirect_mnemonic == "br"
    assert [(s.mnemonic, s.op_str) for s in arm_rep.sliced_instructions] == [
        ("eor", "w0, w1, #0x33"),
        ("add", "x0, x0, #7"),
    ]

    rv_steps = [
        TraceStep(address=0x3000, mnemonic="jr", op_str="t0"),
        TraceStep(address=0x3100, mnemonic="xori", op_str="a0, a1, 0x55"),
        TraceStep(address=0x3000, mnemonic="jr", op_str="t0"),
        TraceStep(address=0x3200, mnemonic="addi", op_str="a0, a0, 16"),
        TraceStep(address=0x3000, mnemonic="jr", op_str="t0"),
        TraceStep(address=0x3300, mnemonic="addi", op_str="t1, zero, 5"),
    ]
    rv_rep = analyze_and_slice_trace(rv_steps, target_reg="x10", arch="riscv64")
    assert rv_rep.vm_detected is True
    assert rv_rep.target_register == "a0"
    assert [(s.mnemonic, s.op_str) for s in rv_rep.sliced_instructions] == [
        ("xori", "a0, a1, 0x55"),
        ("addi", "a0, a0, 16"),
    ]


# ===========================================================================
# 2. RISC-V 64 / 32 Unicorn Emulation Tests
# ===========================================================================


def _rv_addi(rd: int, rs1: int, imm: int) -> int:
    return ((imm & 0xFFF) << 20) | ((rs1 & 0x1F) << 15) | (0 << 12) | ((rd & 0x1F) << 7) | 0x13


def _rv_auipc(rd: int, imm20: int) -> int:
    return ((imm20 & 0xFFFFF) << 12) | ((rd & 0x1F) << 7) | 0x17


def _rv_ret() -> int:
    # jalr x0, ra(x1), 0
    return (1 << 15) | 0x67


def test_riscv64_and_riscv32_unicorn_execution() -> None:
    assert is_riscv_available() is True
    assert RISCV_LINUX_SYSCALLS[64] == "write"
    assert RISCV_LINUX_SYSCALLS[93] == "exit"
    assert RISCV_LINUX_SYSCALLS[214] == "brk"

    desc64 = get_riscv_arch_descriptor(64)
    assert desc64["bits"] == 64
    assert len(desc64["arg_regs"]) == 8

    # Function: addi a0, a0, 42; ret
    code = struct.pack("<II", _rv_addi(10, 10, 42), _rv_ret())

    res64 = emulate_riscv_snippet(code, bits=64, args=[100])
    assert res64["ok"] is True
    assert res64["arch"] == "riscv64"
    assert res64["return_value"] == 142
    assert res64["stop_reason"] == "returned"
    assert res64["instructions_executed"] >= 2

    res32 = emulate_riscv_snippet(code, bits=32, args=[7])
    assert res32["ok"] is True
    assert res32["arch"] == "riscv32"
    assert res32["return_value"] == 49
    assert res32["stop_reason"] == "returned"


def test_riscv64_ecall_write_and_exit() -> None:
    if not is_riscv_available():
        pytest.skip("RISC-V Unicorn backend unavailable")

    msg = b"hello rv64\n"
    # 8 instructions (32 bytes) followed immediately by `msg` at PC_of_auipc + 28
    # 0x00: addi a0, x0, 1         (fd = stdout)
    # 0x04: auipc a1, 0            (a1 = base + 4)
    # 0x08: addi a1, a1, 28        (a1 = base + 32 -> msg)
    # 0x0C: addi a2, x0, len(msg)
    # 0x10: addi a7, x0, 64        (SYS_write)
    # 0x14: ecall
    # 0x18: addi a0, x0, 0         (exit code = 0)
    # 0x1C: addi a7, x0, 93        (SYS_exit)
    # 0x20: ecall  -> wait: 9 instructions = 36 bytes! So offset from +4 is 32!
    insns = [
        _rv_addi(10, 0, 1),
        _rv_auipc(11, 0),
        _rv_addi(11, 11, 32),
        _rv_addi(12, 0, len(msg)),
        _rv_addi(17, 0, 64),
        0x00000073,  # ecall
        _rv_addi(10, 0, 0),
        _rv_addi(17, 0, 93),
        0x00000073,  # ecall
    ]
    code = struct.pack(f"<{len(insns)}I", *insns) + msg

    res = emulate_riscv_snippet(code, bits=64)
    assert res["ok"] is True
    assert res["stdout"] == "hello rv64\n"
    assert res["stop_reason"] == "syscall_exit"
    assert res["return_value"] == 0
    assert [s["name"] for s in res["syscalls"]] == ["write", "exit"]


# ===========================================================================
# 3. Win32 PEB/TEB Layout & WinApiStubRecorder Tests
# ===========================================================================


def _walk_win32_in_load_order(mu: Uc, list_head: int) -> list[tuple[str, int]]:
    """Walk a 32-bit PEB_LDR_DATA.InLoadOrderModuleList circular linked list."""
    found: list[tuple[str, int]] = []
    cur = struct.unpack("<I", bytes(mu.mem_read(list_head, 4)))[0]
    guard = 0
    while cur != list_head and guard < 32:
        guard += 1
        dll_base = struct.unpack("<I", bytes(mu.mem_read(cur + 0x18, 4)))[0]
        base_len, _base_max, base_buf = struct.unpack("<HHI", bytes(mu.mem_read(cur + 0x2C, 8)))
        name = bytes(mu.mem_read(base_buf, base_len)).decode("utf-16le")
        found.append((name, dll_base))
        cur = struct.unpack("<I", bytes(mu.mem_read(cur, 4)))[0]
    return found


def test_win32_peb_teb_layout_and_fs_segment_walk() -> None:
    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    mods = [
        ("sample.exe", 0x0040_0000),
        ("ntdll.dll", 0x7701_0000),
        ("kernel32.dll", 0x7702_0000),
    ]
    layout = build_win32_peb_layout(
        mu,
        fs_base=0x7FF0_0000,
        image_base=0x0040_0000,
        modules=mods,
    )

    teb = layout["teb_addr"]
    peb = layout["peb_addr"]
    ldr = layout["ldr_addr"]

    assert struct.unpack("<I", bytes(mu.mem_read(teb + 0x18, 4)))[0] == teb
    assert struct.unpack("<I", bytes(mu.mem_read(teb + 0x30, 4)))[0] == peb
    assert struct.unpack("<I", bytes(mu.mem_read(peb + 0x08, 4)))[0] == 0x0040_0000
    assert struct.unpack("<I", bytes(mu.mem_read(peb + 0x0C, 4)))[0] == ldr

    walked = _walk_win32_in_load_order(mu, ldr + 0x0C)
    assert walked == mods

    # Execute real x86-32 shellcode reading PEB via fs:[0x30] -> Ldr at [peb+0x0c]
    code_addr = 0x0040_1000
    mu.mem_map(code_addr, 0x1000)
    # 64 A1 30 00 00 00  -> mov eax, dword ptr fs:[0x30]
    # 8B 40 0C           -> mov eax, dword ptr [eax + 0x0C]
    shellcode = b"\x64\xa1\x30\x00\x00\x00\x8b\x40\x0c"
    mu.mem_write(code_addr, shellcode)
    mu.emu_start(code_addr, code_addr + len(shellcode))
    assert mu.reg_read(UC_X86_REG_EAX) == ldr


def test_winapi_stub_recorder_captures_c2_registry_and_crypto() -> None:
    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    data_addr = 0x0050_0000
    stack_addr = 0x0060_0000
    code_addr = 0x0040_1000
    stub_connect = 0x5FE0_0100
    stub_open_req = 0x5FE0_0200
    mu.mem_map(data_addr, 0x2000)
    mu.mem_map(stack_addr, 0x4000)
    mu.mem_map(code_addr, 0x1000)

    # Write ASCII strings in emulated memory
    host_ptr = data_addr + 0x00
    verb_ptr = data_addr + 0x40
    path_ptr = data_addr + 0x60
    reg_subkey_ptr = data_addr + 0x100
    reg_val_ptr = data_addr + 0x180
    hkey_out_ptr = data_addr + 0x1C0
    crypt_buf_ptr = data_addr + 0x200
    crypt_len_ptr = data_addr + 0x240
    dll_ptr = data_addr + 0x280
    proc_ptr = data_addr + 0x2C0

    mu.mem_write(host_ptr, b"c2.example.test\x00")
    mu.mem_write(verb_ptr, b"POST\x00")
    mu.mem_write(path_ptr, b"/beacon/v1\x00")
    mu.mem_write(reg_subkey_ptr, b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00")
    mu.mem_write(reg_val_ptr, b"Updater\x00")
    mu.mem_write(crypt_buf_ptr, b"decrypted-c2-config")
    mu.mem_write(crypt_len_ptr, struct.pack("<I", len(b"decrypted-c2-config")))
    mu.mem_write(dll_ptr, b"wininet.dll\x00")
    mu.mem_write(proc_ptr, b"InternetConnectA\x00")

    rec = WinApiStubRecorder()
    rec.install_stub(mu, "InternetConnectA", stub_connect, is_64=False)
    rec.install_stub(mu, "HttpOpenRequestA", stub_open_req, is_64=False)

    # Execute real x86-32 stdcall calls to InternetConnectA("c2.example.test", 443) + HttpOpenRequestA
    mu.reg_write(UC_X86_REG_ESP, stack_addr + 0x2000)
    asm = bytearray()
    # Push 8 args right-to-left for InternetConnectA(hInet=1, host, 443, 0, 0, 3, 0, 0)
    for arg in (0, 0, 3, 0, 0, 443, host_ptr, 1):
        asm += b"\x68" + struct.pack("<I", arg)
    # mov eax, stub_connect; call eax
    asm += b"\xb8" + struct.pack("<I", stub_connect) + b"\xff\xd0"
    # Push 8 args right-to-left for HttpOpenRequestA(hConn=eax, "POST", "/beacon/v1", 0, 0, 0, 0x800000, 0)
    for arg in (0, 0x0080_0000, 0, 0, 0, path_ptr, verb_ptr):
        asm += b"\x68" + struct.pack("<I", arg)
    asm += b"\x50"  # push eax (hConnect)
    asm += b"\xb8" + struct.pack("<I", stub_open_req) + b"\xff\xd0"
    mu.mem_write(code_addr, bytes(asm))
    mu.emu_start(code_addr, code_addr + len(asm))

    # Exercise direct WinAPI stubs for Registry, Crypto, LoadLibrary, GetProcAddress, VirtualAlloc
    assert rec.handle_call(
        mu, "RegOpenKeyExA", is_64=False, args=[0x8000_0001, reg_subkey_ptr, 0, 0x20019, hkey_out_ptr]
    ) == 0
    opened_hkey = struct.unpack("<I", bytes(mu.mem_read(hkey_out_ptr, 4)))[0]
    assert rec.handle_call(
        mu, "RegQueryValueExA", is_64=False, args=[opened_hkey, reg_val_ptr, 0, 0, 0, 0]
    ) == 0
    assert rec.handle_call(
        mu, "CryptDecrypt", is_64=False, args=[0x55, 0, 1, 0, crypt_buf_ptr, crypt_len_ptr]
    ) == 1
    h_mod = rec.handle_call(mu, "LoadLibraryA", is_64=False, args=[dll_ptr])
    proc_addr = rec.handle_call(mu, "GetProcAddress", is_64=False, args=[h_mod, proc_ptr])
    va_addr = rec.handle_call(mu, "VirtualAlloc", is_64=False, args=[0, 0x2000, 0x3000, 0x40])

    assert proc_addr != 0
    assert va_addr != 0
    assert any(h["host"] == "c2.example.test" and h["port"] == 443 for h in rec.captured_hosts)
    assert "https://c2.example.test/beacon/v1" in rec.captured_urls
    assert "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" in rec.captured_registry_keys
    assert "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater" in rec.captured_registry_keys
    assert rec.captured_crypto[0]["preview"] == "decrypted-c2-config"
    assert "wininet.dll" in rec.loaded_libraries
    assert rec.resolved_apis[0]["proc"] == "InternetConnectA"
    assert rec.summary()["total_calls"] == len(rec.calls)


# ===========================================================================
# 4. macOS / iOS ARM64 objc_msgSend Stub Tests
# ===========================================================================


def _arm64_mov_reg(rd: int, rm: int) -> int:
    # ORR Xd, XZR, Xm -> 0xAA0003E0 | (rm << 16) | rd
    return 0xAA00_03E0 | ((rm & 0x1F) << 16) | (rd & 0x1F)


def _arm64_blr(rn: int) -> int:
    # BLR Xn -> 0xD63F0000 | (rn << 5)
    return 0xD63F_0000 | ((rn & 0x1F) << 5)


def test_arm64_objc_msgsend_stub_end_to_end() -> None:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    code_addr = 0x1000_0000
    data_addr = 0x1001_0000
    stack_addr = 0x7000_0000
    sentinel = 0x5FFF_0000

    mu.mem_map(code_addr, 0x1000)
    mu.mem_map(data_addr, 0x2000)
    mu.mem_map(stack_addr, 0x4000)
    mu.mem_map(sentinel, 0x1000)

    stub = ObjCMsgSendStub(stub_addr=0x5FFE_0000)
    stub.install(mu)

    # Populate selector C-strings and test UTF-8 strings in memory
    sel_from_utf8 = data_addr + 0x00
    sel_length = data_addr + 0x40
    sel_is_equal = data_addr + 0x80
    sel_utf8_str = data_addr + 0xC0
    cstr_a = data_addr + 0x100
    cstr_b = data_addr + 0x140
    cstr_c = data_addr + 0x180

    mu.mem_write(sel_from_utf8, b"stringWithUTF8String:\x00")
    mu.mem_write(sel_length, b"length\x00")
    mu.mem_write(sel_is_equal, b"isEqualToString:\x00")
    mu.mem_write(sel_utf8_str, b"UTF8String\x00")
    mu.mem_write(cstr_a, b"rikune_secret\x00")
    mu.mem_write(cstr_b, b"rikune_secret\x00")
    mu.mem_write(cstr_c, b"different_val\x00")

    nsstring_cls = 0x1002_0000

    # Pre-load pointers in callee-saved regs x19..x26, x16 = _objc_msgSend stub
    mu.reg_write(UC_ARM64_REG_SP, stack_addr + 0x3000)
    mu.reg_write(UC_ARM64_REG_LR, sentinel)
    mu.reg_write(UC_ARM64_REG_X16, stub.stub_addr)
    mu.reg_write(UC_ARM64_REG_X19, nsstring_cls)
    mu.reg_write(UC_ARM64_REG_X20, sel_from_utf8)
    mu.reg_write(UC_ARM64_REG_X21, sel_length)
    mu.reg_write(UC_ARM64_REG_X22, sel_is_equal)
    mu.reg_write(UC_ARM64_REG_X23, cstr_a)
    mu.reg_write(UC_ARM64_REG_X24, cstr_b)
    mu.reg_write(UC_ARM64_REG_X25, cstr_c)
    mu.reg_write(UC_ARM64_REG_X26, sel_utf8_str)

    # ARM64 sequence:
    #   s1 = objc_msgSend(NSString, "stringWithUTF8String:", cstr_a) -> x27
    #   len = objc_msgSend(s1, "length")                             -> x28
    #   s2 = objc_msgSend(NSString, "stringWithUTF8String:", cstr_b) -> x23
    #   eq1 = objc_msgSend(s1, "isEqualToString:", s2)               -> x24
    #   s3 = objc_msgSend(NSString, "stringWithUTF8String:", cstr_c) -> x25
    #   eq2 = objc_msgSend(s1, "isEqualToString:", s3)               -> x0
    insns = [
        # s1 = [NSString stringWithUTF8String:cstr_a]
        _arm64_mov_reg(0, 19),
        _arm64_mov_reg(1, 20),
        _arm64_mov_reg(2, 23),
        _arm64_blr(16),
        _arm64_mov_reg(27, 0),
        # len = [s1 length]
        _arm64_mov_reg(0, 27),
        _arm64_mov_reg(1, 21),
        _arm64_blr(16),
        _arm64_mov_reg(28, 0),
        # s2 = [NSString stringWithUTF8String:cstr_b]
        _arm64_mov_reg(0, 19),
        _arm64_mov_reg(1, 20),
        _arm64_mov_reg(2, 24),
        _arm64_blr(16),
        _arm64_mov_reg(23, 0),
        # eq1 = [s1 isEqualToString:s2]
        _arm64_mov_reg(0, 27),
        _arm64_mov_reg(1, 22),
        _arm64_mov_reg(2, 23),
        _arm64_blr(16),
        _arm64_mov_reg(24, 0),
        # s3 = [NSString stringWithUTF8String:cstr_c]
        _arm64_mov_reg(0, 19),
        _arm64_mov_reg(1, 20),
        _arm64_mov_reg(2, 25),
        _arm64_blr(16),
        _arm64_mov_reg(25, 0),
        # eq2 = [s1 isEqualToString:s3]
        _arm64_mov_reg(0, 27),
        _arm64_mov_reg(1, 22),
        _arm64_mov_reg(2, 25),
        _arm64_blr(16),
    ]
    raw_code = struct.pack(f"<{len(insns)}I", *insns)
    mu.mem_write(code_addr, raw_code)
    mu.emu_start(code_addr, code_addr + len(raw_code))

    from unicorn.arm64_const import UC_ARM64_REG_X27, UC_ARM64_REG_X28

    s1_addr = int(mu.reg_read(UC_ARM64_REG_X27))
    s1_len = int(mu.reg_read(UC_ARM64_REG_X28))
    eq_same = int(mu.reg_read(UC_ARM64_REG_X24))
    eq_diff = int(mu.reg_read(UC_ARM64_REG_X0))

    assert s1_len == len("rikune_secret")
    assert eq_same == 1
    assert eq_diff == 0
    assert stub.get_string(s1_addr) == "rikune_secret"

    # Also verify UTF8String and retain/autorelease/release direct dispatch
    mu.reg_write(UC_ARM64_REG_X0, s1_addr)
    mu.reg_write(UC_ARM64_REG_X1, sel_utf8_str)
    utf8_ptr = stub.handle_call(mu)
    assert bytes(mu.mem_read(utf8_ptr, len(b"rikune_secret"))) == b"rikune_secret"

    sel_retain = data_addr + 0x1C0
    mu.mem_write(sel_retain, b"retain\x00")
    mu.reg_write(UC_ARM64_REG_X0, s1_addr)
    mu.reg_write(UC_ARM64_REG_X1, sel_retain)
    assert stub.handle_call(mu) == s1_addr

    selectors_seen = [c["selector"] for c in stub.calls]
    assert selectors_seen == [
        "stringWithUTF8String:",
        "length",
        "stringWithUTF8String:",
        "isEqualToString:",
        "stringWithUTF8String:",
        "isEqualToString:",
        "UTF8String",
        "retain",
    ]
