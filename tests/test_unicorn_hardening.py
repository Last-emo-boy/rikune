"""Tests for Unicorn hardening: WinAPI anti-debug/timing stubs, PE IAT fallback, pre_calls, and write tracking."""

from __future__ import annotations

import struct
from collections.abc import Callable
from pathlib import Path

from unicorn import UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_PROT_ALL, Uc
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_ESP,
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RSP,
)

from rikune.static.formats import parse_binary_metadata
from rikune.verify.stubs import StubEngine
from rikune.verify.unicorn_emu import emulate_function


def _map_helper(uc: Uc, mapped: list[tuple[int, int]]) -> Callable[[int, int], None]:
    def _map(start: int, size: int) -> None:
        p_start = start & ~0xFFF
        p_end = ((start + max(1, size) + 0xFFF) // 0x1000) * 0x1000
        uc.mem_map(p_start, p_end - p_start, UC_PROT_ALL)
        mapped.append((p_start, p_end))

    return _map


def _build_pe64_with_data(
    code: bytes,
    imports: list[str],
    *,
    data_init: bytes = b"",
    image_base: int = 0x140000000,
) -> tuple[bytes, dict[str, int], int, int]:
    """Build a minimal valid PE32+ executable with .text (0x1000), .rdata/IAT (0x2000), and .data (0x3000)."""
    text_rva = 0x1000
    rdata_rva = 0x2000
    data_rva = 0x3000

    text_raw_size = max(0x400, ((len(code) + 0x1FF) // 0x200) * 0x200)
    rdata_raw_size = 0x800
    data_raw_size = max(0x1000, ((len(data_init) + 0x1FF) // 0x200) * 0x200)

    rdata = bytearray(rdata_raw_size)
    iat_off = 0x000
    idt_off = 0x100
    ilt_off = 0x140
    dll_off = 0x240
    hn_off = 0x260

    dll_name = b"kernel32.dll\x00"
    rdata[dll_off : dll_off + len(dll_name)] = dll_name

    iat_vas: dict[str, int] = {}
    cur_hn = hn_off
    for i, name in enumerate(imports):
        hn_rva = rdata_rva + cur_hn
        struct.pack_into("<Q", rdata, iat_off + i * 8, hn_rva)
        struct.pack_into("<Q", rdata, ilt_off + i * 8, hn_rva)
        iat_vas[name] = image_base + rdata_rva + iat_off + i * 8
        entry = struct.pack("<H", 0) + name.encode("ascii") + b"\x00"
        if len(entry) % 2:
            entry += b"\x00"
        rdata[cur_hn : cur_hn + len(entry)] = entry
        cur_hn += len(entry)

    if imports:
        struct.pack_into(
            "<IIIII",
            rdata,
            idt_off,
            rdata_rva + ilt_off,
            0,
            0,
            rdata_rva + dll_off,
            rdata_rva + iat_off,
        )

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 3, 0, 0, 0, 240, 0x0022)

    size_of_image = data_rva + ((data_raw_size + 0xFFF) // 0x1000) * 0x1000
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    struct.pack_into("<BB", opt, 2, 14, 0)
    struct.pack_into("<III", opt, 4, text_raw_size, rdata_raw_size + data_raw_size, 0)
    struct.pack_into("<II", opt, 16, text_rva, text_rva)
    struct.pack_into("<Q", opt, 24, image_base)
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<III", opt, 56, size_of_image, 0x200, 0)
    struct.pack_into("<HH", opt, 68, 3, 0x0160)
    struct.pack_into("<QQQQ", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", opt, 104, 0, 16)
    if imports:
        struct.pack_into("<II", opt, 112 + 1 * 8, rdata_rva + idt_off, 40)
        struct.pack_into("<II", opt, 112 + 12 * 8, rdata_rva + iat_off, (len(imports) + 1) * 8)

    text_file_off = 0x200
    rdata_file_off = text_file_off + text_raw_size
    data_file_off = rdata_file_off + rdata_raw_size

    sec_text = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        max(len(code), 0x10),
        text_rva,
        text_raw_size,
        text_file_off,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    sec_rdata = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\x00\x00",
        rdata_raw_size,
        rdata_rva,
        rdata_raw_size,
        rdata_file_off,
        0,
        0,
        0,
        0,
        0xC0000040,
    )
    sec_data = struct.pack(
        "<8sIIIIIIHHI",
        b".data\x00\x00\x00",
        data_raw_size,
        data_rva,
        data_raw_size,
        data_file_off,
        0,
        0,
        0,
        0,
        0xC0000040,
    )

    hdrs = (bytes(dos) + pe_sig + coff + bytes(opt) + sec_text + sec_rdata + sec_data).ljust(
        0x200, b"\x00"
    )
    text_sec = code.ljust(text_raw_size, b"\x00")
    data_sec = data_init.ljust(data_raw_size, b"\x00")
    return hdrs + text_sec + bytes(rdata) + data_sec, iat_vas, image_base + text_rva, image_base + data_rva


def _emit_call_iat(buf: bytearray, text_va: int, target_iat_va: int) -> None:
    next_rip = text_va + len(buf) + 6
    disp = target_iat_va - next_rip
    buf.extend(b"\xff\x15" + struct.pack("<i", disp))


def _emit_lea_rip(buf: bytearray, text_va: int, prefix: bytes, target_va: int) -> None:
    next_rip = text_va + len(buf) + len(prefix) + 4
    disp = target_va - next_rip
    buf.extend(prefix + struct.pack("<i", disp))


# ---------------------------------------------------------------------------
# 1. Win64 PE: anti-debug WinAPIs + GetThreadContext + unimplemented IAT fallback
# ---------------------------------------------------------------------------


def test_win64_pe_antidebug_and_unimplemented_iat_fallback(tmp_path: Path) -> None:
    """Win64 PE calling GetCurrentProcess/CheckRemoteDebuggerPresent/GetCurrentThread/GetThreadContext + unimplemented WinAPI."""
    image_base = 0x140000000
    text_va = image_base + 0x1000
    rdata_va = image_base + 0x2000
    data_va = image_base + 0x3000

    imports = [
        "GetCurrentProcess",
        "CheckRemoteDebuggerPresent",
        "GetCurrentThread",
        "GetThreadContext",
        "GetEnvironmentStringsW",  # Unimplemented WinAPI -> must use safe fallback stub
    ]
    iat_va = {name: rdata_va + i * 8 for i, name in enumerate(imports)}

    # Prepare .data:
    #   +0x000: remote_dbg_flag initialized to 1 (must be cleared to 0 by CheckRemoteDebuggerPresent)
    #   +0x100: x64 CONTEXT buffer with ContextFlags (0x30), dirty DR0..DR7 (0x48..0x78), and sentinel Rax (0x78)
    data = bytearray(0x400)
    remote_dbg_off = 0x000
    ctx_off = 0x100
    struct.pack_into("<I", data, remote_dbg_off, 1)
    struct.pack_into("<I", data, ctx_off + 0x30, 0x00100010)  # CONTEXT_DEBUG_REGISTERS
    for dr_off in range(0x48, 0x78, 8):
        struct.pack_into("<Q", data, ctx_off + dr_off, 0xDEADBEEF_CAFEBABE)
    struct.pack_into("<Q", data, ctx_off + 0x78, 0x11223344_55667788)

    buf = bytearray()
    buf.extend(bytes.fromhex("4883ec28"))  # sub rsp, 0x28
    _emit_call_iat(buf, text_va, iat_va["GetCurrentProcess"])
    buf.extend(bytes.fromhex("4989c4"))  # mov r12, rax
    buf.extend(bytes.fromhex("4889c1"))  # mov rcx, rax
    _emit_lea_rip(buf, text_va, bytes.fromhex("488d15"), data_va + remote_dbg_off)
    _emit_call_iat(buf, text_va, iat_va["CheckRemoteDebuggerPresent"])
    buf.extend(bytes.fromhex("4989c5"))  # mov r13, rax
    _emit_call_iat(buf, text_va, iat_va["GetCurrentThread"])
    buf.extend(bytes.fromhex("4989c6"))  # mov r14, rax
    buf.extend(bytes.fromhex("4889c1"))  # mov rcx, rax
    _emit_lea_rip(buf, text_va, bytes.fromhex("488d15"), data_va + ctx_off)
    _emit_call_iat(buf, text_va, iat_va["GetThreadContext"])
    buf.extend(bytes.fromhex("4989c7"))  # mov r15, rax

    # Accumulate OR of DR0..DR3, DR6, DR7 into rbx (must be 0).
    _emit_lea_rip(buf, text_va, bytes.fromhex("488d15"), data_va + ctx_off)
    buf.extend(bytes.fromhex("488b5a48"))  # mov rbx, [rdx+0x48] (DR0)
    buf.extend(bytes.fromhex("480b5a50"))  # or  rbx, [rdx+0x50] (DR1)
    buf.extend(bytes.fromhex("480b5a58"))  # or  rbx, [rdx+0x58] (DR2)
    buf.extend(bytes.fromhex("480b5a60"))  # or  rbx, [rdx+0x60] (DR3)
    buf.extend(bytes.fromhex("480b5a68"))  # or  rbx, [rdx+0x68] (DR6)
    buf.extend(bytes.fromhex("480b5a70"))  # or  rbx, [rdx+0x70] (DR7)

    # Call unimplemented WinAPI import -> must not crash and must return 0.
    _emit_call_iat(buf, text_va, iat_va["GetEnvironmentStringsW"])
    buf.extend(bytes.fromhex("4809d8"))  # or rax, rbx
    buf.extend(bytes.fromhex("4c09f8"))  # or rax, r15 (GetThreadContext ret == 1)
    buf.extend(bytes.fromhex("4883c428"))  # add rsp, 0x28
    buf.extend(bytes.fromhex("c3"))  # ret

    pe_bytes, built_iat, built_text, built_data = _build_pe64_with_data(
        bytes(buf), imports, data_init=bytes(data), image_base=image_base
    )
    assert built_iat == iat_va
    assert built_text == text_va
    assert built_data == data_va

    pe_path = tmp_path / "antidebug_win64.exe"
    pe_path.write_bytes(pe_bytes)
    meta = parse_binary_metadata(pe_path)

    res = emulate_function(
        pe_path,
        meta,
        start_address=text_va,
        read_memory={
            "remote_dbg": (data_va + remote_dbg_off, 4),
            "ctx_flags": (data_va + ctx_off + 0x30, 4),
            "ctx_dr": (data_va + ctx_off + 0x48, 0x30),
            "ctx_rax": (data_va + ctx_off + 0x78, 8),
        },
    )
    assert res.ok is True, res.error
    assert res.stop_reason == "completed"
    assert res.return_value == 1
    assert res.registers["r12"] == 0xFFFF_FFFF_FFFF_FFFF
    assert res.registers["r13"] == 1
    assert res.registers["r14"] == 0xFFFF_FFFF_FFFF_FFFE
    assert res.registers["r15"] == 1
    assert res.registers["rbx"] == 0

    assert struct.unpack("<I", bytes.fromhex(res.memory_reads["remote_dbg"]["hex"]))[0] == 0
    assert struct.unpack("<I", bytes.fromhex(res.memory_reads["ctx_flags"]["hex"]))[0] == 0x00100010
    assert bytes.fromhex(res.memory_reads["ctx_dr"]["hex"]) == b"\x00" * 0x30
    assert (
        struct.unpack("<Q", bytes.fromhex(res.memory_reads["ctx_rax"]["hex"]))[0]
        == 0x11223344_55667788
    )

    calls = res.memory_reads["__stub_calls__"]["calls"]
    assert [c["symbol"] for c in calls] == imports
    assert calls[4]["symbol"] == "GetEnvironmentStringsW"
    assert calls[4]["return_value"] == 0


# ---------------------------------------------------------------------------
# 2. Timing, PID/TID, FILETIME, Exception & Misc WinAPI stubs (x64 & x86)
# ---------------------------------------------------------------------------


def test_timing_process_thread_and_misc_winapi_stubs() -> None:
    """Verify QueryPerformanceCounter, GetTickCount64, GetTickCount, PID/TID, FILETIME, and misc stubs."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped: list[tuple[int, int]] = []
    map_fn = _map_helper(uc, mapped)

    code_base = 0x10000
    data_base = 0x20000
    stack_base = 0x70000
    heap_base = 0x80000
    sentinel = 0xB0000
    for addr, sz in (
        (code_base, 0x1000),
        (data_base, 0x1000),
        (stack_base, 0x4000),
        (heap_base, 0x20000),
        (sentinel, 0x1000),
    ):
        map_fn(addr, sz)

    engine = StubEngine(
        uc,
        arch="x86_64",
        calling_convention="win64",
        is_64=True,
        heap_cursor=heap_base,
        heap_end=heap_base + 0x20000,
        map_range=map_fn,
    )
    uc.mem_write(code_base, bytes.fromhex("ffd0c3"))  # call rax; ret

    def _invoke(sym: str, rcx: int = 0, rdx: int = 0) -> int:
        slot = engine.allocate_stub_slot(sym)
        assert slot is not None, f"Stub {sym} not registered"
        sp = stack_base + 0x3000
        uc.mem_write(sp, struct.pack("<Q", sentinel))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RAX, slot)
        uc.reg_write(UC_X86_REG_RCX, rcx)
        uc.reg_write(UC_X86_REG_RDX, rdx)
        uc.emu_start(code_base, sentinel, count=50)
        return int(uc.reg_read(UC_X86_REG_RAX))

    # QueryPerformanceCounter writes monotonically increasing 64-bit values and returns 1
    qpc1_addr = data_base + 0x00
    qpc2_addr = data_base + 0x08
    assert _invoke("QueryPerformanceCounter", qpc1_addr) == 1
    assert _invoke("QueryPerformanceCounter", qpc2_addr) == 1
    qpc1 = struct.unpack("<Q", bytes(uc.mem_read(qpc1_addr, 8)))[0]
    qpc2 = struct.unpack("<Q", bytes(uc.mem_read(qpc2_addr, 8)))[0]
    assert 0 < qpc1 < qpc2

    # GetTickCount64 and GetTickCount return monotonically increasing ms values >= 10000
    t1 = _invoke("GetTickCount64")
    t2 = _invoke("GetTickCount64")
    t3 = _invoke("GetTickCount")
    assert 10000 < t1 < t2 < t3

    # PID & TID
    assert _invoke("GetCurrentProcessId") == 0x1337
    assert _invoke("GetCurrentThreadId") == 0x1338

    # GetSystemTimeAsFileTime writes valid 64-bit FILETIME and returns 0
    ft_addr = data_base + 0x10
    assert _invoke("GetSystemTimeAsFileTime", ft_addr) == 0
    ft = struct.unpack("<Q", bytes(uc.mem_read(ft_addr, 8)))[0]
    assert ft == 133_800_000_000_000_000

    # Exception filter / LastError / Sleep stubs return 0 cleanly
    assert _invoke("SetUnhandledExceptionFilter", code_base) == 0
    assert _invoke("UnhandledExceptionFilter", data_base) == 0
    assert _invoke("SetLastError", 5) == 0
    assert _invoke("GetLastError") == 0
    assert _invoke("Sleep", 1000) == 0


def test_x86_32bit_process_thread_handles_and_get_thread_context() -> None:
    """Verify 32-bit pseudo-handles and x86 CONTEXT DR0..DR7 zeroing without clobbering ContextFlags."""
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    mapped: list[tuple[int, int]] = []
    map_fn = _map_helper(uc, mapped)

    code_base = 0x10000
    data_base = 0x20000
    stack_base = 0x70000
    heap_base = 0x80000
    sentinel = 0xB0000
    for addr, sz in (
        (code_base, 0x1000),
        (data_base, 0x1000),
        (stack_base, 0x4000),
        (heap_base, 0x10000),
        (sentinel, 0x1000),
    ):
        map_fn(addr, sz)

    engine = StubEngine(
        uc,
        arch="x86",
        calling_convention="cdecl",
        is_64=False,
        heap_cursor=heap_base,
        heap_end=heap_base + 0x10000,
        map_range=map_fn,
    )

    uc.mem_write(code_base + 0x00, bytes.fromhex("ffd0c3"))          # 0 args: call eax; ret
    uc.mem_write(code_base + 0x10, bytes.fromhex("ffd083c408c3"))    # 2 args: call eax; add esp, 8; ret

    def _invoke32(sym: str, args: list[int]) -> int:
        slot = engine.allocate_stub_slot(sym)
        assert slot is not None
        entry = code_base + (0x10 if len(args) == 2 else 0x00)
        sp = stack_base + 0x3000
        stack_words = [*args, sentinel]
        uc.mem_write(sp, struct.pack(f"<{len(stack_words)}I", *stack_words))
        uc.reg_write(UC_X86_REG_ESP, sp)
        uc.reg_write(UC_X86_REG_EAX, slot)
        uc.emu_start(entry, sentinel, count=50)
        return int(uc.reg_read(UC_X86_REG_EAX))

    assert _invoke32("GetCurrentProcess", []) == 0xFFFF_FFFF
    h_thread = _invoke32("GetCurrentThread", [])
    assert h_thread == 0xFFFF_FFFE

    ctx_addr = data_base + 0x100
    struct.pack_into("<I", buf := bytearray(0x40), 0x00, 0x00010010)  # ContextFlags
    for off in range(0x04, 0x1C, 4):
        struct.pack_into("<I", buf, off, 0xCAFEBABE)
    struct.pack_into("<I", buf, 0x1C, 0xAABBCCDD)  # FloatSave sentinel after DR7
    uc.mem_write(ctx_addr, bytes(buf))

    assert _invoke32("GetThreadContext", [h_thread, ctx_addr]) == 1
    out = bytes(uc.mem_read(ctx_addr, 0x20))
    assert struct.unpack_from("<I", out, 0x00)[0] == 0x00010010
    assert out[0x04:0x1C] == b"\x00" * 0x18
    assert struct.unpack_from("<I", out, 0x1C)[0] == 0xAABBCCDD


# ---------------------------------------------------------------------------
# 3. pre_calls + 2,048-byte .data table initialization & coalesced write capture
# ---------------------------------------------------------------------------


def test_pre_calls_initializes_2048_byte_data_table_and_captures_full_write(tmp_path: Path) -> None:
    """2-function Win64 PE: pre_call init_table() fills 256-entry (2,048-byte) .data table, check_table(42) reads it."""
    image_base = 0x140000000
    text_va = image_base + 0x1000
    data_va = image_base + 0x3000

    init_addr = text_va + 0x000
    check_addr = text_va + 0x080
    table_va = data_va + 0x000

    # Function 1: init_table() at text_va + 0x000
    #   for (uint64_t i = 0; i < 256; i++) table[i] = 0x1000 + i * 7;
    init_code = bytearray()
    _emit_lea_rip(init_code, init_addr, bytes.fromhex("488d3d"), table_va)  # lea rdi, [rip + table]
    init_code.extend(bytes.fromhex("31c9"))              # xor ecx, ecx
    init_code.extend(bytes.fromhex("4889c8"))            # mov rax, rcx
    init_code.extend(bytes.fromhex("486bc007"))          # imul rax, rax, 7
    init_code.extend(bytes.fromhex("480500100000"))      # add rax, 0x1000
    init_code.extend(bytes.fromhex("488904cf"))          # mov [rdi + rcx*8], rax
    init_code.extend(bytes.fromhex("48ffc1"))            # inc rcx
    init_code.extend(bytes.fromhex("4881f900010000"))    # cmp rcx, 256
    init_code.extend(bytes.fromhex("72e3"))              # jb -29 (loop start)
    init_code.extend(bytes.fromhex("31c0"))              # xor eax, eax
    init_code.extend(bytes.fromhex("c3"))                # ret

    # Function 2: check_table(uint64_t index) at text_va + 0x080
    #   return table[index];
    check_code = bytearray()
    _emit_lea_rip(check_code, check_addr, bytes.fromhex("488d15"), table_va)  # lea rdx, [rip + table]
    check_code.extend(bytes.fromhex("488b04ca"))         # mov rax, [rdx + rcx*8]
    check_code.extend(bytes.fromhex("c3"))               # ret

    assert len(init_code) <= 0x80
    code_sec = bytes(init_code).ljust(0x80, b"\x90") + bytes(check_code)

    pe_bytes, _, _, _ = _build_pe64_with_data(code_sec, [], image_base=image_base)
    pe_path = tmp_path / "two_fn_table.exe"
    pe_path.write_bytes(pe_bytes)
    meta = parse_binary_metadata(pe_path)

    # Without pre_calls, .data table is still zeroed -> returns 0.
    res_no_init = emulate_function(pe_path, meta, start_address=check_addr, args=[42])
    assert res_no_init.ok is True, res_no_init.error
    assert res_no_init.return_value == 0

    # With pre_calls=[{"address": init_addr}], init_table() populates .data before check_table(42).
    res = emulate_function(
        pe_path,
        meta,
        start_address=check_addr,
        args=[42],
        pre_calls=[{"address": init_addr}],
    )
    assert res.ok is True, res.error
    assert res.stop_reason == "completed"
    assert res.return_value == 0x1000 + 42 * 7

    # memory_writes must capture the full 2,048-byte coalesced .data write!
    table_writes = [w for w in res.memory_writes if w.address == table_va]
    assert len(table_writes) == 1
    assert table_writes[0].size == 2048
    expected_table = struct.pack("<256Q", *(0x1000 + i * 7 for i in range(256)))
    assert bytes.fromhex(table_writes[0].hex_preview) == expected_table


def test_pre_calls_uc_error_returns_pre_call_error(tmp_path: Path) -> None:
    """A failing pre_call aborts cleanly with ok=False and stop_reason='pre_call_error'."""
    image_base = 0x140000000
    text_va = image_base + 0x1000

    # Primary function: mov eax, 7; ret
    code = bytes.fromhex("b807000000c3")
    pe_bytes, _, _, _ = _build_pe64_with_data(code, [], image_base=image_base)
    pe_path = tmp_path / "pre_call_err.exe"
    pe_path.write_bytes(pe_bytes)
    meta = parse_binary_metadata(pe_path)

    # Pre-call pointing at an unmapped address triggers UcError -> stop_reason == "pre_call_error".
    res = emulate_function(
        pe_path,
        meta,
        start_address=text_va,
        pre_calls=[{"address": 0xDEAD_0000}],
    )
    assert res.ok is False
    assert res.stop_reason == "pre_call_error"
    assert res.error is not None and "pre_call[0]" in res.error
