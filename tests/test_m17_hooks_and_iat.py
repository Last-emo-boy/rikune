"""Tests for M17: non-invasive code hooks, recovered-IAT detection, @reg memory reads, bounded stub summaries, and trace fault diagnostics."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from rikune.static.formats import parse_binary_metadata
from rikune.verify.trace import trace_bytes, trace_function
from rikune.verify.unicorn_emu import (
    _attach_stub_write_tracker,
    _build_stub_calls_payload,
    emulate_bytes,
    emulate_function,
)


def _build_pe64_text_and_data(
    code: bytes,
    *,
    data_init: bytes = b"",
    image_base: int = 0x140000000,
) -> tuple[bytes, int, int]:
    """Build a minimal PE32+ executable with .text (RVA 0x1000) and .data (RVA 0x2000)."""
    text_rva = 0x1000
    data_rva = 0x2000

    text_raw_size = max(0x400, ((len(code) + 0x1FF) // 0x200) * 0x200)
    data_raw_size = max(0x400, ((len(data_init) + 0x1FF) // 0x200) * 0x200)

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 240, 0x0022)

    size_of_image = data_rva + ((data_raw_size + 0xFFF) // 0x1000) * 0x1000
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    struct.pack_into("<BB", opt, 2, 14, 0)
    struct.pack_into("<III", opt, 4, text_raw_size, data_raw_size, 0)
    struct.pack_into("<II", opt, 16, text_rva, text_rva)
    struct.pack_into("<Q", opt, 24, image_base)
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<III", opt, 56, size_of_image, 0x200, 0)
    struct.pack_into("<HH", opt, 68, 3, 0x0160)
    struct.pack_into("<QQQQ", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", opt, 104, 0, 16)

    text_file_off = 0x200
    data_file_off = text_file_off + text_raw_size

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

    hdrs = (bytes(dos) + pe_sig + coff + bytes(opt) + sec_text + sec_data).ljust(0x200, b"\x00")
    text_sec = code.ljust(text_raw_size, b"\x00")
    data_sec = data_init.ljust(data_raw_size, b"\x00")
    return hdrs + text_sec + data_sec, image_base + text_rva, image_base + data_rva


# ---------------------------------------------------------------------------
# 1. hook_returns overrides return value without modifying .text bytes
# ---------------------------------------------------------------------------


def test_hook_returns_overrides_anti_debug_without_modifying_text(tmp_path: Path) -> None:
    """Overriding anti-debug check via hook_returns must preserve .text integrity bytes."""
    image_base = 0x140000000
    text_va = image_base + 0x1000
    anti_debug_off = 0x40
    anti_debug_va = text_va + anti_debug_off
    anti_debug_body = bytes.fromhex("b801000000c3")  # mov eax, 1; ret

    # Entry at text_va:
    #   call anti_debug_va             ; returns 1 normally, 0 when hooked
    #   test eax, eax                  ; 85 c0
    #   jnz detected                   ; 75 0d
    #   lea rsi, [rip + disp]          ; point to anti_debug_va
    #   mov eax, dword ptr [rsi]       ; read original .text bytes (self-integrity check!)
    #   ret                            ; c3
    # detected:
    #   mov eax, 0xdead                ; b8 ad de 00 00
    #   ret                            ; c3
    buf = bytearray(b"\x90" * 0x60)
    code = bytearray()
    code.extend(b"\xe8" + struct.pack("<i", anti_debug_off - 5))  # call anti_debug
    code.extend(bytes.fromhex("85c0"))  # test eax, eax
    jnz_pos = len(code)
    code.extend(b"\x75\x00")  # jnz detected (patched below)
    lea_next_rip = text_va + len(code) + 7
    code.extend(b"\x48\x8d\x35" + struct.pack("<i", anti_debug_va - lea_next_rip))
    code.extend(bytes.fromhex("8b06c3"))  # mov eax, dword ptr [rsi]; ret
    detected_pos = len(code)
    code[jnz_pos + 1] = detected_pos - (jnz_pos + 2)
    code.extend(bytes.fromhex("b8adde0000c3"))  # mov eax, 0xdead; ret

    buf[0 : len(code)] = code
    buf[anti_debug_off : anti_debug_off + len(anti_debug_body)] = anti_debug_body

    pe_bytes, entry_va, _data_va = _build_pe64_text_and_data(bytes(buf), image_base=image_base)
    pe_path = tmp_path / "anti_debug.exe"
    pe_path.write_bytes(pe_bytes)
    meta = parse_binary_metadata(pe_path)

    # Without hook_returns, anti_debug returns 1 -> detected path (0xdead).
    res_unhooked = emulate_function(pe_path, meta, start_address=entry_va)
    assert res_unhooked.ok is True, res_unhooked.error
    assert res_unhooked.return_value == 0xDEAD

    # With hook_returns={anti_debug_va: 0}, bypasses anti-debug AND .text bytes are intact.
    expected_text_dword = struct.unpack_from("<I", anti_debug_body, 0)[0]
    res_hooked = emulate_function(
        pe_path,
        meta,
        start_address=entry_va,
        hook_returns={anti_debug_va: 0},
        read_memory={"anti_debug_text": (anti_debug_va, len(anti_debug_body))},
    )
    assert res_hooked.ok is True, res_hooked.error
    assert res_hooked.return_value == expected_text_dword
    assert bytes.fromhex(res_hooked.memory_reads["anti_debug_text"]["hex"]) == anti_debug_body

    # Also verify trace_function supports hook_returns cleanly without spurious computed_ret.
    traced = trace_function(
        pe_path,
        meta,
        start_address=entry_va,
        hook_returns={anti_debug_va: 0},
        trace_indirect_branches=True,
    )
    assert traced.ok is True, traced.error
    assert traced.return_value == expected_text_dword
    assert not any(ev.mnemonic == "computed_ret" for ev in traced.events)


def test_hook_returns_arm64_redirects_to_lr() -> None:
    """Verify hook_returns writes x0 and sets pc = lr cleanly on ARM64."""
    base = 0x100000
    callee_va = base + 0x10
    # stp x29, x30, [sp, #-16]!; bl callee; ldp x29, x30, [sp], #16; ret
    # callee: mov x0, #99; ret
    arm_code = struct.pack(
        "<IIIIII",
        0xA9BF7BFD,
        0x94000003,
        0xA8C17BFD,
        0xD65F03C0,
        0xD2800C60,
        0xD65F03C0,
    )
    res = emulate_bytes(
        arm_code,
        arch="arm64",
        base_address=base,
        hook_returns={callee_va: 0x1337},
        read_memory={"callee_insn": (callee_va, 8)},
    )
    assert res.ok is True, res.error
    assert res.return_value == 0x1337
    assert bytes.fromhex(res.memory_reads["callee_insn"]["hex"]) == struct.pack(
        "<II", 0xD2800C60, 0xD65F03C0
    )


# ---------------------------------------------------------------------------
# 2. hook_skips jumps cleanly over an intentional ud2 (0f 0b) instruction
# ---------------------------------------------------------------------------


def test_hook_skips_jumps_over_ud2_cleanly() -> None:
    """hook_skips must redirect RIP past ud2 (0f 0b) without modifying code bytes."""
    base = 0x100000
    # mov eax, 10; ud2; add eax, 32; ret
    code = bytes.fromhex("b80a000000") + b"\x0f\x0b" + bytes.fromhex("83c020c3")
    ud2_va = base + 5
    after_ud2_va = base + 7

    # Without hook_skips, ud2 triggers a Unicorn error.
    res_fail = emulate_bytes(code, arch="x86_64", base_address=base)
    assert res_fail.ok is False

    # With hook_skips, execution jumps over ud2 and finishes cleanly with 10 + 32 == 42.
    res_ok = emulate_bytes(
        code,
        arch="x86_64",
        base_address=base,
        hook_skips={ud2_va: after_ud2_va},
        read_memory={"ud2_bytes": (ud2_va, 2)},
    )
    assert res_ok.ok is True, res_ok.error
    assert res_ok.return_value == 42
    assert res_ok.memory_reads["ud2_bytes"]["hex"] == "0f0b"

    # Also verify trace_bytes supports hook_skips over ud2.
    res_trace = trace_bytes(
        code,
        arch="x86_64",
        base_address=base,
        hook_skips={ud2_va: after_ud2_va},
    )
    assert res_trace.ok is True, res_trace.error
    assert res_trace.return_value == 42


# ---------------------------------------------------------------------------
# 3. Register-indirect read_memory expressions (@reg, @reg+off, @reg-off)
# ---------------------------------------------------------------------------


def test_register_indirect_read_memory_reads_heap_return_pointer() -> None:
    """read_memory={'out': ('@rax+4', 8)} must read from dynamically allocated heap memory."""
    # SysV x86_64:
    #   mov edi, 32            ; bf 20 00 00 00
    #   call r12               ; 41 ff d4 (malloc stub -> returns heap pointer in rax)
    #   mov dword ptr [rax], "HDR_"
    #   movabs rcx, "PAYLOAD!"
    #   mov qword ptr [rax+4], rcx
    #   lea rbx, [rax+0x10]    ; 48 8d 58 10 (test @rbx-0xc as well)
    #   ret                    ; c3
    code = (
        bytes.fromhex("bf2000000041ffd4")
        + b"\xc7\x00" + b"HDR_"
        + b"\x48\xb9" + b"PAYLOAD!"
        + bytes.fromhex("48894804488d5810c3")
    )

    res = emulate_bytes(
        code,
        arch="x86_64",
        calling_convention="sysv",
        stub_registers={"r12": "malloc"},
        read_memory={
            "out": ("@rax+4", 8),
            "full": ("@rax", 12),
            "hex_off": ("@rax+0x4", 8),
            "neg_off": ("@rbx-0xc", 8),
            "bad_reg": ("@no_such_reg+4", 4),
        },
    )
    assert res.ok is True, res.error
    assert res.return_value is not None
    heap_ptr = res.return_value

    assert res.memory_reads["out"]["address"] == heap_ptr + 4
    assert res.memory_reads["out"]["ascii"] == "PAYLOAD!"
    assert bytes.fromhex(res.memory_reads["out"]["hex"]) == b"PAYLOAD!"

    assert res.memory_reads["full"]["address"] == heap_ptr
    assert res.memory_reads["full"]["ascii"] == "HDR_PAYLOAD!"

    assert res.memory_reads["hex_off"]["address"] == heap_ptr + 4
    assert res.memory_reads["hex_off"]["ascii"] == "PAYLOAD!"

    assert res.memory_reads["neg_off"]["address"] == heap_ptr + 4
    assert res.memory_reads["neg_off"]["ascii"] == "PAYLOAD!"

    assert "error" in res.memory_reads["bad_reg"]


# ---------------------------------------------------------------------------
# 4. dump_dirty_sections automatically populates recovered_iat & bounded stub calls
# ---------------------------------------------------------------------------


def test_dump_dirty_sections_populates_recovered_iat_from_getprocaddress(tmp_path: Path) -> None:
    """Storing GetProcAddress stub pointers into .data must populate __dirty_image__.recovered_iat."""
    image_base = 0x140000000
    text_va = image_base + 0x1000
    data_va = image_base + 0x2000

    # Layout in .data:
    #   +0x00: "VirtualAlloc\0"
    #   +0x20: "VirtualProtect\0"
    #   +0x40: manual IAT slot for GetProcAddress
    #   +0x80: recovered slot 0 (VirtualAlloc)
    #   +0x88: recovered slot 1 (VirtualProtect)
    data_buf = bytearray(0x100)
    data_buf[0x00:0x0D] = b"VirtualAlloc\x00"
    data_buf[0x20:0x2F] = b"VirtualProtect\x00"

    str_va_alloc = data_va + 0x00
    str_va_protect = data_va + 0x20
    gpa_iat_slot = data_va + 0x40
    out_slot_alloc = data_va + 0x80
    out_slot_protect = data_va + 0x88

    # Win64 x86_64:
    #   sub rsp, 0x28
    #   xor ecx, ecx
    #   lea rdx, [rip + disp(str_va_alloc)]
    #   call qword ptr [rip + disp(gpa_iat_slot)]
    #   mov qword ptr [rip + disp(out_slot_alloc)], rax
    #   xor ecx, ecx
    #   lea rdx, [rip + disp(str_va_protect)]
    #   call qword ptr [rip + disp(gpa_iat_slot)]
    #   mov qword ptr [rip + disp(out_slot_protect)], rax
    #   xor eax, eax
    #   add rsp, 0x28
    #   ret
    code = bytearray()
    code.extend(bytes.fromhex("4883ec28"))

    for str_va, dst_slot in ((str_va_alloc, out_slot_alloc), (str_va_protect, out_slot_protect)):
        code.extend(bytes.fromhex("31c9"))  # xor ecx, ecx
        lea_next = text_va + len(code) + 7
        code.extend(b"\x48\x8d\x15" + struct.pack("<i", str_va - lea_next))  # lea rdx, [rip+disp]
        call_next = text_va + len(code) + 6
        code.extend(b"\xff\x15" + struct.pack("<i", gpa_iat_slot - call_next))  # call [rip+disp]
        mov_next = text_va + len(code) + 7
        code.extend(b"\x48\x89\x05" + struct.pack("<i", dst_slot - mov_next))  # mov [rip+disp], rax

    code.extend(bytes.fromhex("31c04883c428c3"))

    pe_bytes, entry_va, _data_va = _build_pe64_text_and_data(
        bytes(code),
        data_init=bytes(data_buf),
        image_base=image_base,
    )
    pe_path = tmp_path / "dyn_iat.exe"
    pe_path.write_bytes(pe_bytes)
    meta = parse_binary_metadata(pe_path)

    res = emulate_function(
        pe_path,
        meta,
        start_address=entry_va,
        manual_iat_map={gpa_iat_slot: "GetProcAddress"},
        dump_dirty_sections=True,
    )
    assert res.ok is True, res.error
    dirty = res.memory_reads["__dirty_image__"]
    recovered_iat = dirty["recovered_iat"]
    assert recovered_iat[hex(out_slot_alloc)] == "VirtualAlloc"
    assert recovered_iat[hex(out_slot_protect)] == "VirtualProtect"
    assert dirty["recovered_iat_count"] >= 2


def test_bounded_stub_calls_payload_and_summary_delegation() -> None:
    """__stub_calls__ must cap at 200 entries with truncated=True and honor summary_payload."""
    # Loop calling GetTickCount64 (in r12) 210 times:
    #   mov ebx, 210            ; bb d2 00 00 00
    # loop:
    #   call r12                ; 41 ff d4
    #   dec ebx                 ; ff cb
    #   jnz loop                ; 75 f9
    #   ret                     ; c3
    code = bytes.fromhex("bbd200000041ffd4ffcb75f9c3")
    res = emulate_bytes(
        code,
        arch="x86_64",
        calling_convention="win64",
        stub_registers={"r12": "GetTickCount64"},
        max_instructions=5000,
    )
    assert res.ok is True, res.error
    stub_calls = res.memory_reads["__stub_calls__"]
    assert stub_calls["count"] == 210
    assert len(stub_calls["calls"]) == 200
    assert stub_calls["truncated"] is True

    class _FakeSummaryEngine:
        def summary_payload(self, max_calls: int = 200) -> dict[str, Any]:
            return {"count": 500, "calls": [], "truncated": True, "max_calls": max_calls}

    delegated = _build_stub_calls_payload(_FakeSummaryEngine(), max_calls=200)
    assert delegated == {"count": 500, "calls": [], "truncated": True, "max_calls": 200}


def test_attach_stub_write_tracker_wires_on_mem_write_when_supported() -> None:
    """Stub engines exposing on_mem_write receive write_tracker.record callbacks."""
    recorded: list[tuple[int, int]] = []

    class _WithWriteHook:
        on_mem_write: Any = None

    class _WithoutWriteHook:
        pass

    eng_with = _WithWriteHook()
    _attach_stub_write_tracker(eng_with, lambda addr, sz: recorded.append((addr, sz)))
    assert callable(eng_with.on_mem_write)
    eng_with.on_mem_write(0x140002000, 16)
    assert recorded == [(0x140002000, 16)]

    eng_without = _WithoutWriteHook()
    _attach_stub_write_tracker(eng_without, lambda addr, sz: recorded.append((addr, sz)))
    assert not hasattr(eng_without, "on_mem_write")


# ---------------------------------------------------------------------------
# 5. trace_bytes UC_HOOK_MEM_INVALID fault diagnostics
# ---------------------------------------------------------------------------


def test_trace_bytes_unmapped_read_reports_fault_address_and_mnemonic() -> None:
    """trace_bytes must report the exact faulting address, access kind, and Capstone mnemonic."""
    bad_addr = 0xDEADBEEF00
    # movabs rax, 0xdeadbeef00; mov rax, qword ptr [rax]; ret
    code = b"\x48\xb8" + struct.pack("<Q", bad_addr) + b"\x48\x8b\x00\xc3"
    res = trace_bytes(code, arch="x86_64", base_address=0x100000)

    assert res.ok is False
    assert res.stop_reason == "uc_error"
    assert res.error is not None
    assert "0xdeadbeef00" in res.error.lower()
    assert "READ_UNMAPPED" in res.error
    assert "0x10000a" in res.error.lower()
    assert "mov" in res.error.lower()
