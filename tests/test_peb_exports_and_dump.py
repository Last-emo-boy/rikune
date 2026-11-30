"""Tests for synthetic PEB DLL exports/trampolines, large reads, write_memory, manual IAT, dirty dump, fault diagnostics, and computed-ret tracing."""

from __future__ import annotations

import struct
from pathlib import Path

from rikune.static.formats import parse_binary_metadata
from rikune.verify.peb import (
    KERNEL32_EXPORTS,
    NTDLL_EXPORTS,
    SYNTHETIC_DLL_IMAGE_SIZE,
    SYNTHETIC_KERNEL32_BASE_32,
    SYNTHETIC_KERNEL32_BASE_64,
    SYNTHETIC_NTDLL_BASE_32,
    SYNTHETIC_NTDLL_BASE_64,
)
from rikune.verify.trace import trace_bytes, trace_function
from rikune.verify.unicorn_emu import (
    HEAP_BASE,
    HEAP_SIZE,
    MAX_READ_MEMORY_SIZE,
    build_dirty_image_bytes,
    emulate_bytes,
    emulate_function,
)


def _build_pe64_text_and_data(
    code: bytes,
    *,
    data_init: bytes = b"",
    image_base: int = 0x140000000,
) -> tuple[bytes, int, int, int]:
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
    return hdrs + text_sec + data_sec, image_base + text_rva, image_base + data_rva, data_file_off


def _assemble_x64_peb_export_walk_virtualalloc() -> bytes:
    """Assemble x86_64 code walking PEB -> kernel32.dll -> EAT -> VirtualAlloc and writing PEB_EXPORT_OK."""
    buf = bytearray()
    fixups_jne_fail: list[int] = []
    fixups_jae_fail: list[int] = []
    fixups_jne_next: list[int] = []

    def _emit(raw: bytes) -> None:
        buf.extend(raw)

    # Walk gs:[0x60] -> PEB.Ldr (+0x18) -> InMemoryOrderModuleList (+0x20):
    # entry0 (sample.exe) -> entry1 (ntdll.dll) -> entry2 (kernel32.dll)
    _emit(bytes.fromhex("65488b042560000000"))  # mov rax, gs:[0x60]
    _emit(bytes.fromhex("488b4018"))            # mov rax, [rax+0x18]
    _emit(bytes.fromhex("488b4020"))            # mov rax, [rax+0x20]
    _emit(bytes.fromhex("488b00"))              # mov rax, [rax] (ntdll)
    _emit(bytes.fromhex("488b00"))              # mov rax, [rax] (kernel32)
    _emit(bytes.fromhex("488b5820"))            # mov rbx, [rax+0x20] (DllBase)

    # Verify 'MZ' (0x5A4D)
    _emit(bytes.fromhex("66813b4d5a"))          # cmp word ptr [rbx], 0x5A4D
    _emit(b"\x0f\x85\x00\x00\x00\x00")          # jne fail
    fixups_jne_fail.append(len(buf) - 4)

    # Read e_lfanew and verify 'PE\x00\x00'
    _emit(bytes.fromhex("8b433c"))              # mov eax, dword ptr [rbx+0x3c]
    _emit(bytes.fromhex("488d1403"))            # lea rdx, [rbx+rax]
    _emit(bytes.fromhex("813a50450000"))        # cmp dword ptr [rdx], 0x00004550
    _emit(b"\x0f\x85\x00\x00\x00\x00")          # jne fail
    fixups_jne_fail.append(len(buf) - 4)

    # Read IMAGE_EXPORT_DIRECTORY from OptionalHeader64.DataDirectory[0] (nt + 0x88)
    _emit(bytes.fromhex("8b8288000000"))        # mov eax, dword ptr [rdx+0x88]
    _emit(bytes.fromhex("488d3403"))            # lea rsi, [rbx+rax]
    _emit(bytes.fromhex("448b5618"))            # mov r10d, dword ptr [rsi+0x18] (NumberOfNames)
    _emit(bytes.fromhex("8b461c"))              # mov eax, dword ptr [rsi+0x1c]
    _emit(bytes.fromhex("4c8d1c03"))            # lea r11, [rbx+rax] (AddressOfFunctions)
    _emit(bytes.fromhex("8b4620"))              # mov eax, dword ptr [rsi+0x20]
    _emit(bytes.fromhex("4c8d2403"))            # lea r12, [rbx+rax] (AddressOfNames)
    _emit(bytes.fromhex("8b4624"))              # mov eax, dword ptr [rsi+0x24]
    _emit(bytes.fromhex("4c8d2c03"))            # lea r13, [rbx+rax] (AddressOfNameOrdinals)

    # Search for "VirtualAlloc\0"
    _emit(bytes.fromhex("31c9"))                # xor ecx, ecx
    loop_off = len(buf)
    _emit(bytes.fromhex("4439d1"))              # cmp ecx, r10d
    _emit(b"\x0f\x83\x00\x00\x00\x00")          # jae fail
    fixups_jae_fail.append(len(buf) - 4)

    _emit(bytes.fromhex("418b048c"))            # mov eax, dword ptr [r12+rcx*4]
    _emit(bytes.fromhex("488d3c03"))            # lea rdi, [rbx+rax]
    _emit(b"\x48\xb8" + b"VirtualA")            # movabs rax, "VirtualA"
    _emit(bytes.fromhex("483907"))              # cmp qword ptr [rdi], rax
    _emit(b"\x0f\x85\x00\x00\x00\x00")          # jne next_iter
    fixups_jne_next.append(len(buf) - 4)
    _emit(b"\x81\x7f\x08" + b"lloc")            # cmp dword ptr [rdi+8], "lloc"
    _emit(b"\x0f\x85\x00\x00\x00\x00")          # jne next_iter
    fixups_jne_next.append(len(buf) - 4)
    _emit(bytes.fromhex("807f0c00"))            # cmp byte ptr [rdi+12], 0
    _emit(b"\x0f\x84\x00\x00\x00\x00")          # je found
    fixup_je_found = len(buf) - 4

    next_off = len(buf)
    _emit(bytes.fromhex("ffc1"))                # inc ecx
    rel_loop = loop_off - (len(buf) + 5)
    _emit(b"\xe9" + struct.pack("<i", rel_loop))  # jmp loop

    found_off = len(buf)
    # Compute DllBase + AddressOfFunctions[AddressOfNameOrdinals[rcx]]
    _emit(bytes.fromhex("410fb7444d00"))        # movzx eax, word ptr [r13+rcx*2]
    _emit(bytes.fromhex("418b0483"))            # mov eax, dword ptr [r11+rax*4]
    _emit(bytes.fromhex("488d0403"))            # lea rax, [rbx+rax]

    # Call VirtualAlloc(NULL, 0x1000, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    _emit(bytes.fromhex("4883ec28"))            # sub rsp, 0x28
    _emit(bytes.fromhex("31c9"))                # xor ecx, ecx
    _emit(bytes.fromhex("ba00100000"))          # mov edx, 0x1000
    _emit(bytes.fromhex("41b800300000"))        # mov r8d, 0x3000
    _emit(bytes.fromhex("41b940000000"))        # mov r9d, 0x40
    _emit(bytes.fromhex("ffd0"))                # call rax
    _emit(bytes.fromhex("4883c428"))            # add rsp, 0x28

    # Write "PEB_EXPORT_OK\0" into allocated buffer and return pointer in rax
    _emit(b"\x48\xb9" + b"PEB_EXPO")            # movabs rcx, "PEB_EXPO"
    _emit(bytes.fromhex("488908"))              # mov [rax], rcx
    _emit(b"\xc7\x40\x08" + b"RT_O")            # mov dword ptr [rax+8], "RT_O"
    _emit(bytes.fromhex("66c7400c4b00"))        # mov word ptr [rax+12], "K\0"
    _emit(bytes.fromhex("c3"))                  # ret

    fail_off = len(buf)
    _emit(bytes.fromhex("31c0c3"))              # xor eax, eax; ret

    for off in fixups_jne_fail + fixups_jae_fail:
        struct.pack_into("<i", buf, off, fail_off - (off + 4))
    for off in fixups_jne_next:
        struct.pack_into("<i", buf, off, next_off - (off + 4))
    struct.pack_into("<i", buf, fixup_je_found, found_off - (fixup_je_found + 4))
    return bytes(buf)


# ---------------------------------------------------------------------------
# 1. PEB Export-Table Walk E2E (x64 + x86 + ntdll & new WinAPI stubs)
# ---------------------------------------------------------------------------


def test_x64_peb_export_table_walk_calls_virtualalloc_directly() -> None:
    """Walk PEB -> InMemoryOrderModuleList -> kernel32.dll -> EAT -> call VirtualAlloc directly."""
    shellcode = _assemble_x64_peb_export_walk_virtualalloc()
    res = emulate_bytes(shellcode, arch="x86_64", calling_convention="win64")
    assert res.ok is True, res.error
    assert res.return_value is not None
    assert HEAP_BASE <= res.return_value < HEAP_BASE + HEAP_SIZE
    assert res.return_value % 0x1000 == 0

    matching_writes = [w for w in res.memory_writes if w.address == res.return_value]
    assert len(matching_writes) == 1
    assert matching_writes[0].ascii_preview == "PEB_EXPORT_OK"

    calls = res.memory_reads["__stub_calls__"]["calls"]
    assert [c["symbol"] for c in calls] == ["VirtualAlloc"]
    assert calls[0]["return_value"] == res.return_value


def test_synthetic_dll_headers_and_exports_both_64_and_32_bit() -> None:
    """Verify valid MZ/PE/Export tables on both ntdll.dll and kernel32.dll for x64 and x86."""
    # Check x64 images directly via read_memory
    res64 = emulate_bytes(
        b"\x31\xc0\xc3",
        arch="x86_64",
        read_memory={
            "ntdll": (SYNTHETIC_NTDLL_BASE_64, SYNTHETIC_DLL_IMAGE_SIZE),
            "kernel32": (SYNTHETIC_KERNEL32_BASE_64, SYNTHETIC_DLL_IMAGE_SIZE),
        },
    )
    assert res64.ok is True, res64.error

    for label, expected_exports in (("ntdll", NTDLL_EXPORTS), ("kernel32", KERNEL32_EXPORTS)):
        img = bytes.fromhex(res64.memory_reads[label]["hex"])
        assert img[0:2] == b"MZ"
        e_lfanew = struct.unpack_from("<I", img, 0x3C)[0]
        assert img[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
        magic = struct.unpack_from("<H", img, e_lfanew + 0x18)[0]
        assert magic == 0x020B
        exp_rva, exp_size = struct.unpack_from("<II", img, e_lfanew + 0x88)
        assert exp_rva > 0 and exp_size > 0
        num_funcs, num_names, eat_rva, ent_rva, eot_rva = struct.unpack_from(
            "<IIIII", img, exp_rva + 0x14
        )
        assert num_funcs == num_names == len(expected_exports)
        parsed_names: list[str] = []
        for i in range(num_names):
            name_rva = struct.unpack_from("<I", img, ent_rva + i * 4)[0]
            end = img.index(b"\x00", name_rva)
            parsed_names.append(img[name_rva:end].decode("ascii"))
            ord_idx = struct.unpack_from("<H", img, eot_rva + i * 2)[0]
            fn_rva = struct.unpack_from("<I", img, eat_rva + ord_idx * 4)[0]
            assert not (exp_rva <= fn_rva < exp_rva + exp_size)
        assert parsed_names == sorted(parsed_names)
        assert tuple(parsed_names) == expected_exports

    # Check x86 (32-bit) PE32 headers and direct call to exported kernel32!GetCurrentProcessId
    res32_hdr = emulate_bytes(
        b"\x31\xc0\xc3",
        arch="x86",
        read_memory={
            "ntdll": (SYNTHETIC_NTDLL_BASE_32, 0x2000),
            "kernel32": (SYNTHETIC_KERNEL32_BASE_32, 0x2000),
        },
    )
    assert res32_hdr.ok is True, res32_hdr.error
    k32_32 = bytes.fromhex(res32_hdr.memory_reads["kernel32"]["hex"])
    nt_32 = bytes.fromhex(res32_hdr.memory_reads["ntdll"]["hex"])
    for blob in (k32_32, nt_32):
        assert blob[0:2] == b"MZ"
        e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
        assert blob[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
        assert struct.unpack_from("<H", blob, e_lfanew + 0x18)[0] == 0x010B

    # Locate GetCurrentProcessId trampoline VA in 32-bit kernel32 and call it directly
    e_lfanew = struct.unpack_from("<I", k32_32, 0x3C)[0]
    exp_rva = struct.unpack_from("<I", k32_32, e_lfanew + 0x78)[0]
    eat_rva = struct.unpack_from("<I", k32_32, exp_rva + 0x1C)[0]
    pid_idx = KERNEL32_EXPORTS.index("GetCurrentProcessId")
    pid_fn_rva = struct.unpack_from("<I", k32_32, eat_rva + pid_idx * 4)[0]
    pid_tramp_va = SYNTHETIC_KERNEL32_BASE_32 + pid_fn_rva

    # x86: mov eax, pid_tramp_va; call eax; ret
    x86_call = b"\xb8" + struct.pack("<I", pid_tramp_va) + b"\xff\xd0\xc3"
    res32_call = emulate_bytes(x86_call, arch="x86")
    assert res32_call.ok is True, res32_call.error
    assert res32_call.return_value == 0x1337


def test_new_ntdll_and_kernel32_winapi_stubs() -> None:
    """Verify NtSetInformationThread, NtQueryInformationProcess, RtlAddVectoredExceptionHandler, CreateThread, GetProcessHeap, HeapAlloc, and ExitProcess."""
    buf_addr = 0x210000
    # Call NtQueryInformationProcess(hProc=-1, cls=7, buf=buf_addr, len=8, retLen=0) -> zeros buf & returns 0
    # Then RtlAddVectoredExceptionHandler(1, 0x1234) -> returns 1
    # Then CreateThread(0,0,0,0) -> returns 0x100
    # Then GetProcessHeap() -> r14, HeapAlloc(r14, 8, 32) -> r15
    # Return (r12 + r13) in rdx and HeapAlloc ptr in rax
    code = (
        bytes.fromhex("4883ec38")                       # sub rsp, 0x38
        + bytes.fromhex("48c7c1ffffffff")               # mov rcx, -1
        + bytes.fromhex("ba07000000")                   # mov edx, 7
        + b"\x49\xb8" + struct.pack("<Q", buf_addr)     # movabs r8, buf_addr
        + bytes.fromhex("41b908000000")                 # mov r9d, 8
        + bytes.fromhex("48c744242000000000")           # mov qword ptr [rsp+0x20], 0
        + bytes.fromhex("41ffd4")                       # call r12 (NtQueryInformationProcess)
        + bytes.fromhex("4889c3")                       # mov rbx, rax (should be 0)
        + bytes.fromhex("41ffd5")                       # call r13 (NtSetInformationThread)
        + bytes.fromhex("4809c3")                       # or rbx, rax (still 0)
        + bytes.fromhex("41ffd6")                       # call r14 (RtlAddVectoredExceptionHandler)
        + bytes.fromhex("4889c6")                       # mov rsi, rax (1)
        + bytes.fromhex("41ffd7")                       # call r15 (CreateThread)
        + bytes.fromhex("4889c7")                       # mov rdi, rax (0x100)
        + bytes.fromhex("4883c438c3")                   # add rsp, 0x38; ret
    )
    res = emulate_bytes(
        code,
        arch="x86_64",
        calling_convention="win64",
        write_memory={buf_addr: b"\xff" * 8},
        read_memory={"proc_info": (buf_addr, 8)},
        stub_registers={
            "r12": "NtQueryInformationProcess",
            "r13": "NtSetInformationThread",
            "r14": "RtlAddVectoredExceptionHandler",
            "r15": "CreateThread",
        },
    )
    assert res.ok is True, res.error
    assert res.registers["rbx"] == 0
    assert res.registers["rsi"] == 1
    assert res.registers["rdi"] == 0x100
    assert bytes.fromhex(res.memory_reads["proc_info"]["hex"]) == b"\x00" * 8

    # Test GetProcessHeap + HeapAlloc(hHeap, HEAP_ZERO_MEMORY, 64)
    heap_code = (
        bytes.fromhex("4883ec28")       # sub rsp, 0x28
        + bytes.fromhex("41ffd4")       # call r12 (GetProcessHeap)
        + bytes.fromhex("4889c1")       # mov rcx, rax (hHeap)
        + bytes.fromhex("4889c3")       # mov rbx, rax (save hHeap)
        + bytes.fromhex("ba08000000")   # mov edx, 8 (HEAP_ZERO_MEMORY)
        + bytes.fromhex("41b840000000") # mov r8d, 64
        + bytes.fromhex("41ffd5")       # call r13 (HeapAlloc)
        + bytes.fromhex("4883c428c3")   # add rsp, 0x28; ret
    )
    res_heap = emulate_bytes(
        heap_code,
        arch="x86_64",
        calling_convention="win64",
        stub_registers={"r12": "GetProcessHeap", "r13": "HeapAlloc"},
    )
    assert res_heap.ok is True, res_heap.error
    assert HEAP_BASE <= res_heap.registers["rbx"] < HEAP_BASE + HEAP_SIZE
    assert res_heap.return_value is not None
    assert HEAP_BASE <= res_heap.return_value < HEAP_BASE + HEAP_SIZE

    # Test ExitProcess stops cleanly with stop_reason == "stub_stop:ExitProcess"
    exit_code = bytes.fromhex("4883ec2831c941ffd44883c428c3")
    res_exit = emulate_bytes(
        exit_code,
        arch="x86_64",
        calling_convention="win64",
        stub_registers={"r12": "ExitProcess"},
    )
    assert res_exit.ok is True, res_exit.error
    assert res_exit.stop_reason == "stub_stop:ExitProcess"


# ---------------------------------------------------------------------------
# 2. Read > 4096 bytes, explicit 1 MiB truncation, and write_memory
# ---------------------------------------------------------------------------


def test_read_memory_large_buffer_no_silent_clamp_and_write_memory() -> None:
    """Verify read_memory reads 12,288 bytes intact, flags > 1 MiB truncation, and write_memory seeds RAM."""
    seed_addr = 0x300000
    large_addr = 0x310000
    large_payload = bytes((i * 37 + 11) & 0xFF for i in range(12288))

    # Emulated code reads the first 8 bytes of SEEDED_DATA at seed_addr and returns them in rax
    code = b"\x48\xb8" + struct.pack("<Q", seed_addr) + b"\x48\x8b\x00\xc3"
    res = emulate_bytes(
        code,
        arch="x86_64",
        write_memory={
            seed_addr: b"SEEDED_DATA\x00",
            large_addr: large_payload,
        },
        read_memory={
            "seeded": (seed_addr, 11),
            "large": (large_addr, len(large_payload)),
        },
    )
    assert res.ok is True, res.error
    assert res.return_value == int.from_bytes(b"SEEDED_D", "little")
    assert res.memory_reads["seeded"]["ascii"] == "SEEDED_DATA"
    assert res.memory_reads["large"]["size"] == 12288
    assert "truncated" not in res.memory_reads["large"]
    assert bytes.fromhex(res.memory_reads["large"]["hex"]) == large_payload

    # Requesting > MAX_READ_MEMORY_SIZE clamps cleanly and reports truncated=True + requested_size
    oversized_req = MAX_READ_MEMORY_SIZE + 512
    big_addr = 0x500000
    res_trunc = emulate_bytes(
        b"\x31\xc0\xc3",
        arch="x86_64",
        write_memory={big_addr: b"\xAA" * (MAX_READ_MEMORY_SIZE + 0x1000)},
        read_memory={"oversized": (big_addr, oversized_req)},
    )
    assert res_trunc.ok is True, res_trunc.error
    ov = res_trunc.memory_reads["oversized"]
    assert ov["size"] == MAX_READ_MEMORY_SIZE
    assert ov["truncated"] is True
    assert ov["requested_size"] == oversized_req


# ---------------------------------------------------------------------------
# 3. manual_iat_map in emulate_function
# ---------------------------------------------------------------------------


def test_manual_iat_map_wires_indirect_slot_to_gettickcount64(tmp_path: Path) -> None:
    """Wire a manual IAT slot in .data to GetTickCount64 and invoke it via indirect call."""
    image_base = 0x140000000
    text_va = image_base + 0x1000
    data_va = image_base + 0x2000
    manual_slot_va = data_va + 0x40

    # sub rsp, 0x28; call qword ptr [rip + disp]; add rsp, 0x28; ret
    buf = bytearray(bytes.fromhex("4883ec28"))
    next_rip = text_va + len(buf) + 6
    buf.extend(b"\xff\x15" + struct.pack("<i", manual_slot_va - next_rip))
    buf.extend(bytes.fromhex("4883c428c3"))

    pe_bytes, entry_va, _data_va, _data_off = _build_pe64_text_and_data(
        bytes(buf),
        data_init=b"\x00" * 0x100,
        image_base=image_base,
    )
    pe_path = tmp_path / "manual_iat.exe"
    pe_path.write_bytes(pe_bytes)
    meta = parse_binary_metadata(pe_path)

    res = emulate_function(
        pe_path,
        meta,
        start_address=entry_va,
        manual_iat_map={manual_slot_va: "GetTickCount64"},
    )
    assert res.ok is True, res.error
    assert res.return_value == 10_015
    calls = res.memory_reads["__stub_calls__"]["calls"]
    assert [c["symbol"] for c in calls] == ["GetTickCount64"]


# ---------------------------------------------------------------------------
# 4. dump_dirty_sections (+ set_oep & build_dirty_image_bytes)
# ---------------------------------------------------------------------------


def test_dump_dirty_sections_copies_decrypted_payload_to_exact_file_offset(tmp_path: Path) -> None:
    """Emulate an in-place XOR decryptor writing .data and verify patched file bytes and OEP."""
    image_base = 0x140000000
    text_va = image_base + 0x1000
    data_va = image_base + 0x2000
    plaintext = b"DECRYPTED_16BYTE"
    xor_key = 0x5A
    ciphertext = bytes(b ^ xor_key for b in plaintext)

    # lea rsi, [rip + disp_to_data]
    # xor ecx, ecx
    # loop:
    #   xor byte ptr [rsi + rcx], 0x5A   (80 34 0e 5a)
    #   inc rcx                          (48 ff c1)
    #   cmp rcx, 16                      (48 83 f9 10)
    #   jb loop                          (72 f3)
    # xor eax, eax
    # ret
    buf = bytearray()
    lea_next_rip = text_va + 7
    buf.extend(b"\x48\x8d\x35" + struct.pack("<i", data_va - lea_next_rip))
    buf.extend(bytes.fromhex("31c9"))
    loop_off = len(buf)
    buf.extend(bytes.fromhex("80340e5a"))
    buf.extend(bytes.fromhex("48ffc1"))
    buf.extend(bytes.fromhex("4883f910"))
    rel = loop_off - (len(buf) + 2)
    buf.extend(b"\x72" + struct.pack("<b", rel))
    buf.extend(bytes.fromhex("31c0c3"))

    pe_bytes, entry_va, _data_va, data_file_off = _build_pe64_text_and_data(
        bytes(buf),
        data_init=ciphertext,
        image_base=image_base,
    )
    pe_path = tmp_path / "xor_payload.exe"
    pe_path.write_bytes(pe_bytes)
    meta = parse_binary_metadata(pe_path)

    # Default (dump_dirty_sections=False) keeps response compact without __dirty_image__
    res_plain = emulate_function(pe_path, meta, start_address=entry_va)
    assert res_plain.ok is True, res_plain.error
    assert "__dirty_image__" not in res_plain.memory_reads

    # With dump_dirty_sections=True and set_oep, patched image has decrypted .data + updated OEP
    new_oep_va = text_va + 0x100
    res_dump = emulate_function(
        pe_path,
        meta,
        start_address=entry_va,
        dump_dirty_sections=True,
        set_oep=new_oep_va,
    )
    assert res_dump.ok is True, res_dump.error
    dirty = res_dump.memory_reads["__dirty_image__"]
    assert dirty["dirty_bytes_written"] == 16
    assert ".data" in dirty["sections_modified"]
    assert dirty["oep_address"] == new_oep_va

    patched = bytes.fromhex(dirty["hex"])
    assert len(patched) == len(pe_bytes)
    assert patched[data_file_off : data_file_off + 16] == plaintext
    # Confirm original file on disk was untouched
    assert pe_path.read_bytes()[data_file_off : data_file_off + 16] == ciphertext

    # Confirm PE AddressOfEntryPoint was updated to new_oep_va - image_base
    e_lfanew = struct.unpack_from("<I", patched, 0x3C)[0]
    patched_oep_rva = struct.unpack_from("<I", patched, e_lfanew + 0x28)[0]
    assert patched_oep_rva == new_oep_va - image_base

    # Sanity-check exported helper build_dirty_image_bytes signature directly
    from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, Uc

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(data_va, 0x1000, UC_PROT_ALL)
    uc.mem_write(data_va, plaintext)
    direct_bytes, direct_n = build_dirty_image_bytes(
        uc, pe_bytes, meta, [(data_va, data_va + 16)], new_oep=new_oep_va
    )
    assert direct_n == 16
    assert direct_bytes[data_file_off : data_file_off + 16] == plaintext


# ---------------------------------------------------------------------------
# 5. UC_HOOK_MEM_INVALID fault diagnostics
# ---------------------------------------------------------------------------


def test_mem_invalid_fault_diagnostics_include_address_kind_and_disasm() -> None:
    """Deliberate unmapped read at 0xdeadbeef00 must report faulting address, kind, and mnemonic."""
    bad_addr = 0xDEADBEEF00
    # movabs rax, 0xdeadbeef00; mov rax, qword ptr [rax]; ret
    code = b"\x48\xb8" + struct.pack("<Q", bad_addr) + b"\x48\x8b\x00\xc3"
    res = emulate_bytes(code, arch="x86_64", base_address=0x100000)

    assert res.ok is False
    assert res.stop_reason == "uc_error"
    assert res.error is not None
    assert "0xdeadbeef00" in res.error.lower()
    assert "READ_UNMAPPED" in res.error
    assert "mov" in res.error.lower()

    fault = res.memory_reads["__fault__"]
    assert fault["fault_address"] == bad_addr
    assert fault["access"] == "READ_UNMAPPED"
    assert fault["pc"] == 0x10000A
    assert fault["instruction"] is not None
    assert fault["instruction"].startswith("mov")


# ---------------------------------------------------------------------------
# 6. Shadow-stack computed-ret detection & write_memory in trace.py
# ---------------------------------------------------------------------------


def test_trace_computed_ret_push_target_ret_and_xchg_trampoline() -> None:
    """Detect obfuscated `push target; ret` and `call +5; xchg [rsp], rax; ret` as computed_ret."""
    base = 0x100000
    target1 = base + 0x40
    target2 = base + 0x60
    normal_helper = base + 0x80

    # Entry at base:
    #   movabs rax, target1; push rax; ret          (computed_ret -> target1)
    # target1 (base + 0x40):
    #   movabs rax, target2
    #   call +5 (next insn)
    #   xchg [rsp], rax
    #   ret                                         (computed_ret -> target2)
    # target2 (base + 0x60):
    #   call normal_helper                          (normal call/ret -> MUST NOT trigger computed_ret)
    #   ret                                         (normal return to sentinel)
    # normal_helper (base + 0x80):
    #   mov eax, 0x42
    #   ret
    blob = bytearray(b"\x90" * 0x100)

    entry = b"\x48\xb8" + struct.pack("<Q", target1) + b"\x50\xc3"
    blob[0 : len(entry)] = entry

    t1 = (
        b"\x48\xb8"
        + struct.pack("<Q", target2)
        + b"\xe8\x00\x00\x00\x00"  # call +5
        + b"\x48\x87\x04\x24"      # xchg [rsp], rax
        + b"\xc3"                  # ret
    )
    blob[0x40 : 0x40 + len(t1)] = t1

    rel_helper = normal_helper - (target2 + 5)
    t2 = b"\xe8" + struct.pack("<i", rel_helper) + b"\xc3"
    blob[0x60 : 0x60 + len(t2)] = t2

    helper = b"\xb8\x42\x00\x00\x00\xc3"
    blob[0x80 : 0x80 + len(helper)] = helper

    res = trace_bytes(
        bytes(blob),
        arch="x86_64",
        base_address=base,
        trace_indirect_branches=True,
    )
    assert res.ok is True, res.error
    assert res.return_value == 0x42

    computed_events = [
        ev for ev in res.events if ev.kind == "indirect_branch" and ev.mnemonic == "computed_ret"
    ]
    assert [ev.target for ev in computed_events] == [target1, target2]
    assert res.unique_indirect_targets == [target1, target2]


def test_trace_write_memory_parameter(tmp_path: Path) -> None:
    """Verify write_memory seeds initial RAM in both trace_bytes and trace_function."""
    data_addr = 0x240000
    # movabs rax, data_addr; mov eax, dword ptr [rax]; ret
    code = b"\x48\xb8" + struct.pack("<Q", data_addr) + b"\x8b\x00\xc3"
    res_b = trace_bytes(
        code,
        arch="x86_64",
        write_memory={data_addr: struct.pack("<I", 0xCAFEBABE)},
    )
    assert res_b.ok is True, res_b.error
    assert res_b.return_value == 0xCAFEBABE

    pe_bytes, entry_va, _data_va, _data_off = _build_pe64_text_and_data(code)
    pe_path = tmp_path / "trace_seed.exe"
    pe_path.write_bytes(pe_bytes)
    meta = parse_binary_metadata(pe_path)

    res_f = trace_function(
        pe_path,
        meta,
        start_address=entry_va,
        write_memory={data_addr: struct.pack("<I", 0x1337C0DE)},
    )
    assert res_f.ok is True, res_f.error
    assert res_f.return_value == 0x1337C0DE
