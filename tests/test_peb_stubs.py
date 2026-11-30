"""Tests for synthetic Windows TEB/PEB mapping and dynamic API resolution stubs."""

from __future__ import annotations

import struct
from collections.abc import Callable
from pathlib import Path

from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RSP,
)

from rikune.static.formats import parse_binary_metadata
from rikune.verify.stubs import (
    PEB_BASE_32,
    PEB_BASE_64,
    SYNTHETIC_KERNEL32_BASE_32,
    SYNTHETIC_KERNEL32_BASE_64,
    SYNTHETIC_NTDLL_BASE_32,
    SYNTHETIC_NTDLL_BASE_64,
    StubEngine,
)
from rikune.verify.unicorn_emu import (
    HEAP_BASE,
    HEAP_SIZE,
    emulate_bytes,
    emulate_function,
)


def _map_helper(uc: Uc, mapped: list[tuple[int, int]]) -> Callable[[int, int], None]:
    def _map(start: int, size: int) -> None:
        p_start = start & ~0xFFF
        p_end = ((start + max(1, size) + 0xFFF) // 0x1000) * 0x1000
        uc.mem_map(p_start, p_end - p_start, UC_PROT_ALL)
        mapped.append((p_start, p_end))

    return _map


def _build_minimal_pe64(
    code: bytes,
    imports: list[str],
    extra_rdata: dict[int, bytes] | None = None,
    image_base: int = 0x140000000,
) -> tuple[bytes, dict[str, int]]:
    """Build a minimal valid PE32+ (x86_64) executable with a kernel32.dll IAT at RVA 0x2000."""
    text_rva = 0x1000
    rdata_rva = 0x2000

    rdata = bytearray(0x400)
    iat_off = 0x000
    idt_off = 0x080
    ilt_off = 0x0C0
    dll_off = 0x140
    hn_off = 0x160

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

    # Import Directory Table descriptor (OriginalFirstThunk, TimeDateStamp, Forwarder, Name, FirstThunk)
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

    for off, blob in (extra_rdata or {}).items():
        rdata[off : off + len(blob)] = blob

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 240, 0x0022)

    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    struct.pack_into("<BB", opt, 2, 14, 0)
    struct.pack_into("<III", opt, 4, 0x200, 0x400, 0)
    struct.pack_into("<II", opt, 16, text_rva, text_rva)
    struct.pack_into("<Q", opt, 24, image_base)
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<III", opt, 56, 0x3000, 0x200, 0)
    struct.pack_into("<HH", opt, 68, 3, 0x0160)
    struct.pack_into("<QQQQ", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", opt, 104, 0, 16)
    struct.pack_into("<II", opt, 112 + 1 * 8, rdata_rva + idt_off, 40)
    struct.pack_into("<II", opt, 112 + 12 * 8, rdata_rva + iat_off, (len(imports) + 1) * 8)

    sec_text = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        max(len(code), 0x10),
        text_rva,
        0x200,
        0x200,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    sec_rdata = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\x00\x00",
        len(rdata),
        rdata_rva,
        0x400,
        0x400,
        0,
        0,
        0,
        0,
        0xC0000040,
    )

    hdrs = (bytes(dos) + pe_sig + coff + bytes(opt) + sec_text + sec_rdata).ljust(0x200, b"\x00")
    text_sec = code.ljust(0x200, b"\x00")
    return hdrs + text_sec + bytes(rdata), iat_vas


# ---------------------------------------------------------------------------
# 1. Synthetic x86_64 TEB / PEB / PEB_LDR_DATA tests
# ---------------------------------------------------------------------------


def test_x64_peb_being_debugged_and_teb_via_gs() -> None:
    # mov rax, gs:[0x60]; movzx eax, byte ptr [rax+2]; ret
    code_dbg = bytes.fromhex("65488b0425600000000fb64002c3")
    res_dbg = emulate_bytes(code_dbg, arch="x86_64")
    assert res_dbg.ok is True, res_dbg.error
    assert res_dbg.return_value == 0

    # mov rax, gs:[0x30]; ret -> TEB Self pointer
    code_teb = bytes.fromhex("65488b042530000000c3")
    res_teb = emulate_bytes(code_teb, arch="x86_64")
    assert res_teb.ok is True, res_teb.error
    assert res_teb.return_value == PEB_BASE_64

    # mov rax, gs:[0x60]; mov eax, dword ptr [rax+0x68]; ret -> NtGlobalFlag == 0
    code_ntg = bytes.fromhex("65488b0425600000008b4068c3")
    res_ntg = emulate_bytes(code_ntg, arch="x86_64")
    assert res_ntg.ok is True, res_ntg.error
    assert res_ntg.return_value == 0


def test_x64_peb_walk_ldr_in_load_and_in_memory_order_lists() -> None:
    # Walk PEB -> Ldr (+0x18) -> InLoadOrderModuleList (+0x10):
    #   entry0 = sample.exe, entry1 = ntdll.dll, entry2 = kernel32.dll
    # Return ntdll DllBase in rdx, kernel32 DllBase in rax, kernel32 BaseDllName.Buffer in r8,
    # kernel32 BaseDllName.Length in r9, and sample.exe DllBase in r10.
    code = bytes.fromhex(
        "65488b042560000000"  # mov rax, gs:[0x60]          ; PEB
        "488b4018"            # mov rax, [rax+0x18]         ; PEB.Ldr
        "488b4810"            # mov rcx, [rax+0x10]         ; entry0 (sample.exe)
        "4c8b5130"            # mov r10, [rcx+0x30]         ; sample.exe DllBase
        "488b09"              # mov rcx, [rcx]              ; entry1 (ntdll.dll)
        "488b5130"            # mov rdx, [rcx+0x30]         ; ntdll.dll DllBase
        "488b09"              # mov rcx, [rcx]              ; entry2 (kernel32.dll)
        "488b4130"            # mov rax, [rcx+0x30]         ; kernel32.dll DllBase
        "4c8b4160"            # mov r8,  [rcx+0x60]         ; BaseDllName.Buffer
        "440fb74958"          # movzx r9d, word ptr [rcx+0x58] ; BaseDllName.Length
        "c3"                  # ret
    )
    res = emulate_bytes(code, arch="x86_64", base_address=0x100000)
    assert res.ok is True, res.error
    assert res.registers["r10"] == 0x100000
    assert res.registers["rdx"] == SYNTHETIC_NTDLL_BASE_64
    assert res.return_value == SYNTHETIC_KERNEL32_BASE_64
    assert res.registers["r9"] == len("kernel32.dll".encode("utf-16le"))

    # Read the UTF-16LE BaseDllName buffer directly via read_memory on a second run.
    k32_name_buf = res.registers["r8"]
    res2 = emulate_bytes(
        code,
        arch="x86_64",
        base_address=0x100000,
        read_memory={"k32_name": (k32_name_buf, res.registers["r9"])},
    )
    assert res2.ok is True, res2.error
    raw_name = bytes.fromhex(res2.memory_reads["k32_name"]["hex"])
    assert raw_name.decode("utf-16le") == "kernel32.dll"

    # Also verify InMemoryOrderModuleList (+0x20): DllBase is at [flink + 0x20]
    code_mem = bytes.fromhex(
        "65488b042560000000"  # mov rax, gs:[0x60]
        "488b4018"            # mov rax, [rax+0x18]         ; PEB.Ldr
        "488b4820"            # mov rcx, [rax+0x20]         ; entry0.InMemoryOrderLinks
        "488b09"              # mov rcx, [rcx]              ; entry1.InMemoryOrderLinks (ntdll)
        "488b5120"            # mov rdx, [rcx+0x20]         ; ntdll.dll DllBase
        "488b09"              # mov rcx, [rcx]              ; entry2.InMemoryOrderLinks (kernel32)
        "488b4120"            # mov rax, [rcx+0x20]         ; kernel32.dll DllBase
        "c3"                  # ret
    )
    res_mem = emulate_bytes(code_mem, arch="x86_64")
    assert res_mem.ok is True, res_mem.error
    assert res_mem.registers["rdx"] == SYNTHETIC_NTDLL_BASE_64
    assert res_mem.return_value == SYNTHETIC_KERNEL32_BASE_64


# ---------------------------------------------------------------------------
# 2. Synthetic x86 (32-bit) TEB / PEB via FS GDT descriptor
# ---------------------------------------------------------------------------


def test_x86_32bit_peb_being_debugged_and_ldr_via_fs() -> None:
    # mov eax, fs:[0x30]; movzx eax, byte ptr [eax+2]; ret
    code_dbg = bytes.fromhex("64a1300000000fb64002c3")
    res_dbg = emulate_bytes(code_dbg, arch="x86")
    assert res_dbg.ok is True, res_dbg.error
    assert res_dbg.return_value == 0

    # mov eax, fs:[0x18]; ret -> 32-bit TEB Self pointer
    code_teb = bytes.fromhex("64a118000000c3")
    res_teb = emulate_bytes(code_teb, arch="x86")
    assert res_teb.ok is True, res_teb.error
    assert res_teb.return_value == PEB_BASE_32

    # Walk 32-bit PEB -> Ldr (+0x0C) -> InLoadOrderModuleList (+0x0C):
    # entry0 (sample.exe) -> entry1 (ntdll.dll) -> entry2 (kernel32.dll)
    # Return kernel32 DllBase in eax and ntdll DllBase in edx.
    code_ldr = bytes.fromhex(
        "64a130000000"  # mov eax, fs:[0x30]      ; PEB
        "8b400c"        # mov eax, [eax+0x0c]     ; PEB.Ldr
        "8b480c"        # mov ecx, [eax+0x0c]     ; entry0 (sample.exe)
        "8b09"          # mov ecx, [ecx]          ; entry1 (ntdll.dll)
        "8b5118"        # mov edx, [ecx+0x18]     ; ntdll.dll DllBase
        "8b09"          # mov ecx, [ecx]          ; entry2 (kernel32.dll)
        "8b4118"        # mov eax, [ecx+0x18]     ; kernel32.dll DllBase
        "c3"            # ret
    )
    res_ldr = emulate_bytes(code_ldr, arch="x86")
    assert res_ldr.ok is True, res_ldr.error
    assert res_ldr.registers["edx"] == SYNTHETIC_NTDLL_BASE_32
    assert res_ldr.return_value == SYNTHETIC_KERNEL32_BASE_32


# ---------------------------------------------------------------------------
# 3. Two-step dynamic resolution chain: LoadLibraryA -> GetProcAddress -> VirtualAlloc
# ---------------------------------------------------------------------------


def test_win64_dynamic_resolution_chain_loadlibrary_getprocaddress_virtualalloc() -> None:
    """Emulate Win64 code resolving VirtualAlloc dynamically and writing WIN64_DYNAMIC_OK."""
    # Win64 calling convention:
    #   arg0 (rcx) = ptr to "kernel32.dll"
    #   arg1 (rdx) = ptr to "VirtualAlloc"
    #   r12 = LoadLibraryA stub slot (injected via stub_registers)
    #   r13 = GetProcAddress stub slot (injected via stub_registers)
    #
    # Pseudocode:
    #   sub rsp, 0x28
    #   mov r14, rdx                   ; save "VirtualAlloc" string ptr
    #   call r12                       ; rax = LoadLibraryA("kernel32.dll")
    #   mov rcx, rax                   ; arg0 = hModule
    #   mov rdx, r14                   ; arg1 = "VirtualAlloc"
    #   call r13                       ; rax = GetProcAddress(hModule, "VirtualAlloc")
    #   xor ecx, ecx                   ; lpAddress = NULL
    #   mov edx, 0x1000                ; dwSize = 0x1000
    #   mov r8d, 0x3000                ; flAllocationType = MEM_COMMIT|MEM_RESERVE
    #   mov r9d, 0x40                  ; flProtect = PAGE_EXECUTE_READWRITE
    #   call rax                       ; rax = VirtualAlloc(...)
    #   mov r15, rax                   ; save allocated buffer ptr
    #   mov rcx, 0x59445f34364e4957    ; "WIN64_DY"
    #   mov [r15], rcx
    #   mov rcx, 0x4b4f5f43494d414e    ; "NAMIC_OK"
    #   mov [r15+8], rcx
    #   mov byte ptr [r15+16], 0
    #   mov rax, r15                   ; return buffer pointer
    #   add rsp, 0x28
    #   ret
    q1 = int.from_bytes(b"WIN64_DY", "little")
    q2 = int.from_bytes(b"NAMIC_OK", "little")
    shellcode = (
        bytes.fromhex("4883ec28")                 # sub rsp, 0x28
        + bytes.fromhex("4989d6")                 # mov r14, rdx
        + bytes.fromhex("41ffd4")                 # call r12 (LoadLibraryA)
        + bytes.fromhex("4889c1")                 # mov rcx, rax
        + bytes.fromhex("4c89f2")                 # mov rdx, r14
        + bytes.fromhex("41ffd5")                 # call r13 (GetProcAddress)
        + bytes.fromhex("31c9")                   # xor ecx, ecx
        + bytes.fromhex("ba00100000")             # mov edx, 0x1000
        + bytes.fromhex("41b800300000")           # mov r8d, 0x3000
        + bytes.fromhex("41b940000000")           # mov r9d, 0x40
        + bytes.fromhex("ffd0")                   # call rax (VirtualAlloc)
        + bytes.fromhex("4989c7")                 # mov r15, rax
        + b"\x48\xb9" + struct.pack("<Q", q1)     # movabs rcx, "WIN64_DY"
        + bytes.fromhex("49890f")                 # mov [r15], rcx
        + b"\x48\xb9" + struct.pack("<Q", q2)     # movabs rcx, "NAMIC_OK"
        + bytes.fromhex("49894f08")               # mov [r15+8], rcx
        + bytes.fromhex("41c6471000")             # mov byte ptr [r15+16], 0
        + bytes.fromhex("4c89f8")                 # mov rax, r15
        + bytes.fromhex("4883c428")               # add rsp, 0x28
        + bytes.fromhex("c3")                     # ret
    )

    res = emulate_bytes(
        shellcode,
        arch="x86_64",
        calling_convention="win64",
        args=["kernel32.dll", "VirtualAlloc"],
        stub_registers={"r12": "LoadLibraryA", "r13": "GetProcAddress"},
    )
    assert res.ok is True, res.error
    assert res.return_value is not None
    assert HEAP_BASE <= res.return_value < HEAP_BASE + HEAP_SIZE
    assert res.return_value % 0x1000 == 0

    # Verify the written payload at the returned VirtualAlloc address.
    matching_writes = [w for w in res.memory_writes if w.address == res.return_value]
    assert len(matching_writes) == 1
    assert matching_writes[0].ascii_preview == "WIN64_DYNAMIC_OK"

    # Verify __stub_calls__ recorded the complete dynamic resolution chain.
    calls = res.memory_reads["__stub_calls__"]["calls"]
    assert [c["symbol"] for c in calls] == ["LoadLibraryA", "GetProcAddress", "VirtualAlloc"]
    assert calls[0]["return_value"] == SYNTHETIC_KERNEL32_BASE_64
    assert calls[2]["return_value"] == res.return_value

    # Direct Unicorn memory inspection check using StubEngine to confirm live bytes in RAM.
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped: list[tuple[int, int]] = []
    map_fn = _map_helper(uc, mapped)
    code_base = 0x10000
    data_base = 0x20000
    stack_base = 0x70000
    heap_base = 0x80000
    sentinel = 0xB0000
    map_fn(code_base, 0x1000)
    map_fn(data_base, 0x1000)
    map_fn(stack_base, 0x4000)
    map_fn(heap_base, 0x20000)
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
    engine.setup_peb(image_base=code_base, stack_base=stack_base, stack_top=stack_base + 0x4000)
    loadlib_slot = engine.allocate_stub_slot("LoadLibraryA")
    getproc_slot = engine.allocate_stub_slot("GetProcAddress")
    assert loadlib_slot is not None and getproc_slot is not None

    uc.mem_write(data_base, b"kernel32.dll\x00")
    uc.mem_write(data_base + 0x40, b"VirtualAlloc\x00")
    uc.mem_write(code_base, shellcode)

    sp = stack_base + 0x3000
    uc.mem_write(sp, struct.pack("<Q", sentinel))
    uc.reg_write(UC_X86_REG_RSP, sp)
    uc.reg_write(UC_X86_REG_RCX, data_base)
    uc.reg_write(UC_X86_REG_RDX, data_base + 0x40)
    uc.reg_write(UC_X86_REG_R8, 0)
    uc.reg_write(UC_X86_REG_R9, 0)
    from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R13

    uc.reg_write(UC_X86_REG_R12, loadlib_slot)
    uc.reg_write(UC_X86_REG_R13, getproc_slot)
    uc.emu_start(code_base, sentinel, count=200)

    buf_ptr = int(uc.reg_read(UC_X86_REG_RAX))
    assert heap_base <= buf_ptr < heap_base + 0x20000
    assert bytes(uc.mem_read(buf_ptr, 17)) == b"WIN64_DYNAMIC_OK\x00"


# ---------------------------------------------------------------------------
# 4. Unit tests for LoadLibraryW, GetModuleHandleA/W, VirtualProtect,
#    IsDebuggerPresent, ordinal/unknown GetProcAddress, and dlopen/dlsym
# ---------------------------------------------------------------------------


def test_dynamic_stubs_unit_behaviors() -> None:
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
        image_base=0x140000000,
    )
    engine.setup_peb(image_base=0x140000000)

    # call rax; ret
    uc.mem_write(code_base, bytes.fromhex("ffd0c3"))

    def _invoke(target: int, rcx: int = 0, rdx: int = 0, r8: int = 0, r9: int = 0) -> int:
        sp = stack_base + 0x3000
        uc.mem_write(sp, struct.pack("<Q", sentinel))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RAX, target)
        uc.reg_write(UC_X86_REG_RCX, rcx)
        uc.reg_write(UC_X86_REG_RDX, rdx)
        uc.reg_write(UC_X86_REG_R8, r8)
        uc.reg_write(UC_X86_REG_R9, r9)
        uc.emu_start(code_base, sentinel, count=50)
        return int(uc.reg_read(UC_X86_REG_RAX))

    ll_a = engine.allocate_stub_slot("LoadLibraryA")
    ll_w = engine.allocate_stub_slot("LoadLibraryW")
    gmh_a = engine.allocate_stub_slot("GetModuleHandleA")
    gmh_w = engine.allocate_stub_slot("GetModuleHandleW")
    gpa = engine.allocate_stub_slot("GetProcAddress")
    vp = engine.allocate_stub_slot("VirtualProtect")
    idp = engine.allocate_stub_slot("IsDebuggerPresent")
    dlopen_s = engine.allocate_stub_slot("dlopen")
    dlsym_s = engine.allocate_stub_slot("dlsym")
    assert all(x is not None for x in (ll_a, ll_w, gmh_a, gmh_w, gpa, vp, idp, dlopen_s, dlsym_s))
    assert (
        ll_a is not None
        and ll_w is not None
        and gmh_a is not None
        and gmh_w is not None
        and gpa is not None
        and vp is not None
        and idp is not None
        and dlopen_s is not None
        and dlsym_s is not None
    )

    # GetModuleHandleA(NULL) and GetModuleHandleW(NULL) return image_base
    assert _invoke(gmh_a, 0) == 0x140000000
    assert _invoke(gmh_w, 0) == 0x140000000

    # LoadLibraryW(L"KERNEL32") matches PEB kernel32.dll base
    w_k32 = data_base + 0x000
    uc.mem_write(w_k32, "KERNEL32".encode("utf-16le") + b"\x00\x00")
    assert _invoke(ll_w, w_k32) == SYNTHETIC_KERNEL32_BASE_64

    # LoadLibraryA("C:\\Windows\\System32\\ntdll.dll") matches PEB ntdll.dll base
    a_nt = data_base + 0x080
    uc.mem_write(a_nt, b"C:\\Windows\\System32\\ntdll.dll\x00")
    assert _invoke(ll_a, a_nt) == SYNTHETIC_NTDLL_BASE_64

    # Fresh custom DLL returns deterministic handle across repeated calls
    a_custom = data_base + 0x100
    uc.mem_write(a_custom, b"advapi32.dll\x00")
    h_adv1 = _invoke(ll_a, a_custom)
    h_adv2 = _invoke(gmh_a, a_custom)
    assert h_adv1 != 0 and h_adv1 == h_adv2

    # GetProcAddress with ordinal (< 0x10000) returns a callable generic stub slot
    ord_fn = _invoke(gpa, h_adv1, 42)
    assert ord_fn != 0
    assert _invoke(ord_fn) == 0

    # GetProcAddress with unknown API name allocates and reuses a safe generic logging stub
    unk_name = data_base + 0x180
    uc.mem_write(unk_name, b"CryptAcquireContextA\x00")
    unk_fn1 = _invoke(gpa, h_adv1, unk_name)
    unk_fn2 = _invoke(gpa, h_adv1, unk_name)
    assert unk_fn1 != 0 and unk_fn1 == unk_fn2
    assert _invoke(unk_fn1) == 0

    # VirtualProtect writes PAGE_EXECUTE_READWRITE (0x40) to lpflOldProtect and returns TRUE (1)
    old_prot_addr = data_base + 0x200
    uc.mem_write(old_prot_addr, struct.pack("<I", 0))
    assert _invoke(vp, code_base, 0x1000, 0x40, old_prot_addr) == 1
    assert struct.unpack("<I", bytes(uc.mem_read(old_prot_addr, 4)))[0] == 0x40

    # IsDebuggerPresent returns 0
    assert _invoke(idp) == 0

    # dlopen + dlsym resolves real strlen stub
    libc_s = data_base + 0x240
    strlen_s = data_base + 0x280
    sample_s = data_base + 0x2C0
    uc.mem_write(libc_s, b"libc.so.6\x00")
    uc.mem_write(strlen_s, b"strlen\x00")
    uc.mem_write(sample_s, b"rikune-dlsym\x00")
    h_libc = _invoke(dlopen_s, libc_s, 1)
    assert h_libc != 0
    strlen_fn = _invoke(dlsym_s, h_libc, strlen_s)
    assert strlen_fn != 0
    assert _invoke(strlen_fn, sample_s) == len("rikune-dlsym")

    called_syms = [c["symbol"] for c in engine.calls]
    assert "ordinal_42" in called_syms
    assert "CryptAcquireContextA" in called_syms
    assert "VirtualProtect" in called_syms
    assert "IsDebuggerPresent" in called_syms
    assert "strlen" in called_syms


# ---------------------------------------------------------------------------
# 5. End-to-end synthetic minimal valid PE32+ (x86_64) via emulate_function
# ---------------------------------------------------------------------------


def test_minimal_pe64_end_to_end_peb_iat_and_dynamic_resolution(tmp_path: Path) -> None:
    """Build a minimal valid PE32+ binary and emulate it end-to-end via emulate_function."""
    image_base = 0x140000000
    text_va = image_base + 0x1000
    rdata_va = image_base + 0x2000

    # Put constant strings in .rdata at offsets 0x300 and 0x320, plus writable old_prot at 0x340.
    k32_str_off = 0x300
    va_str_off = 0x320
    old_prot_off = 0x340
    extra_rdata = {
        k32_str_off: b"kernel32.dll\x00",
        va_str_off: b"VirtualAlloc\x00",
        old_prot_off: b"\x00\x00\x00\x00",
    }

    imports = ["IsDebuggerPresent", "LoadLibraryA", "GetProcAddress", "VirtualProtect"]
    # Pre-compute IAT virtual addresses (RVA 0x2000 + i*8)
    iat_va = {name: rdata_va + i * 8 for i, name in enumerate(imports)}

    # Assemble Win64 entry point at text_va:
    #   sub rsp, 0x28
    #   mov rax, gs:[0x60]              ; PEB
    #   movzx eax, byte ptr [rax+2]     ; PEB.BeingDebugged (0)
    #   test eax, eax
    #   jnz fail (not taken -> skipped by compact direct check: add into r14 accumulator)
    #   call qword ptr [rip + iat(IsDebuggerPresent)]
    #   or r14, rax                     ; r14 stays 0 if both anti-debug checks return 0
    #   lea rcx, [rip + "kernel32.dll"]
    #   call qword ptr [rip + iat(LoadLibraryA)]
    #   mov rcx, rax
    #   lea rdx, [rip + "VirtualAlloc"]
    #   call qword ptr [rip + iat(GetProcAddress)]
    #   xor ecx, ecx
    #   mov edx, 0x1000
    #   mov r8d, 0x3000
    #   mov r9d, 0x04
    #   call rax                        ; VirtualAlloc -> buf in rax
    #   mov r15, rax                    ; save buf
    #   mov rcx, r15                    ; lpAddress = buf
    #   mov edx, 0x1000                 ; dwSize
    #   mov r8d, 0x40                   ; PAGE_EXECUTE_READWRITE
    #   lea r9, [rip + old_prot]        ; lpflOldProtect
    #   call qword ptr [rip + iat(VirtualProtect)]
    #   mov rcx, "PE64_E2E"
    #   mov [r15], rcx
    #   mov rcx, "_VERIFIE"
    #   mov [r15+8], rcx
    #   mov word ptr [r15+16], 0x0044   ; "D\0"
    #   mov rax, r15                    ; return buf (or 0 if r14 != 0 -> or rax, r14)
    #   or rax, r14
    #   add rsp, 0x28
    #   ret
    buf = bytearray()

    def _emit(raw: bytes) -> None:
        buf.extend(raw)

    def _emit_call_iat(name: str) -> None:
        next_rip = text_va + len(buf) + 6
        disp = iat_va[name] - next_rip
        _emit(b"\xff\x15" + struct.pack("<i", disp))

    def _emit_lea_rip(rex_opcode_modrm: bytes, target_va: int) -> None:
        next_rip = text_va + len(buf) + len(rex_opcode_modrm) + 4
        disp = target_va - next_rip
        _emit(rex_opcode_modrm + struct.pack("<i", disp))

    _emit(bytes.fromhex("4883ec28"))                  # sub rsp, 0x28
    _emit(bytes.fromhex("65488b042560000000"))        # mov rax, gs:[0x60]
    _emit(bytes.fromhex("440fb67002"))                # movzx r14d, byte ptr [rax+2]
    _emit_call_iat("IsDebuggerPresent")
    _emit(bytes.fromhex("4909c6"))                    # or r14, rax
    _emit_lea_rip(bytes.fromhex("488d0d"), rdata_va + k32_str_off)  # lea rcx, [rip + k32]
    _emit_call_iat("LoadLibraryA")
    _emit(bytes.fromhex("4889c1"))                    # mov rcx, rax
    _emit_lea_rip(bytes.fromhex("488d15"), rdata_va + va_str_off)   # lea rdx, [rip + "VirtualAlloc"]
    _emit_call_iat("GetProcAddress")
    _emit(bytes.fromhex("31c9"))                      # xor ecx, ecx
    _emit(bytes.fromhex("ba00100000"))                # mov edx, 0x1000
    _emit(bytes.fromhex("41b800300000"))              # mov r8d, 0x3000
    _emit(bytes.fromhex("41b904000000"))              # mov r9d, 0x04
    _emit(bytes.fromhex("ffd0"))                      # call rax (VirtualAlloc)
    _emit(bytes.fromhex("4989c7"))                    # mov r15, rax
    _emit(bytes.fromhex("4c89f9"))                    # mov rcx, r15
    _emit(bytes.fromhex("ba00100000"))                # mov edx, 0x1000
    _emit(bytes.fromhex("41b840000000"))              # mov r8d, 0x40
    _emit_lea_rip(bytes.fromhex("4c8d0d"), rdata_va + old_prot_off)  # lea r9, [rip + old_prot]
    _emit_call_iat("VirtualProtect")
    q1 = int.from_bytes(b"PE64_E2E", "little")
    q2 = int.from_bytes(b"_VERIFIE", "little")
    _emit(b"\x48\xb9" + struct.pack("<Q", q1))        # movabs rcx, "PE64_E2E"
    _emit(bytes.fromhex("49890f"))                    # mov [r15], rcx
    _emit(b"\x48\xb9" + struct.pack("<Q", q2))        # movabs rcx, "_VERIFIE"
    _emit(bytes.fromhex("49894f08"))                  # mov [r15+8], rcx
    _emit(bytes.fromhex("6641c747104400"))            # mov word ptr [r15+16], 0x0044 ("D\0")
    _emit(bytes.fromhex("4c89f8"))                    # mov rax, r15
    _emit(bytes.fromhex("4c09f0"))                    # or rax, r14
    _emit(bytes.fromhex("4883c428"))                  # add rsp, 0x28
    _emit(bytes.fromhex("c3"))                        # ret

    pe_bytes, built_iat = _build_minimal_pe64(
        bytes(buf),
        imports,
        extra_rdata=extra_rdata,
        image_base=image_base,
    )
    assert built_iat == iat_va

    pe_path = tmp_path / "synthetic_win64.exe"
    pe_path.write_bytes(pe_bytes)

    meta = parse_binary_metadata(pe_path)
    assert meta.file_format == "pe"
    assert meta.arch == "x86_64"
    assert meta.entry_point == text_va

    res = emulate_function(
        pe_path,
        meta,
        start_address=meta.entry_point,
        read_memory={"old_prot": (rdata_va + old_prot_off, 4)},
    )
    assert res.ok is True, res.error
    assert res.return_value is not None
    assert HEAP_BASE <= res.return_value < HEAP_BASE + HEAP_SIZE
    assert res.return_value % 0x1000 == 0

    # Verify VirtualProtect wrote PAGE_EXECUTE_READWRITE (0x40) into .rdata!
    old_prot_val = struct.unpack("<I", bytes.fromhex(res.memory_reads["old_prot"]["hex"]))[0]
    assert old_prot_val == 0x40

    # Verify the written payload at the allocated buffer.
    buf_writes = [w for w in res.memory_writes if w.address == res.return_value]
    assert len(buf_writes) == 1
    assert buf_writes[0].ascii_preview == "PE64_E2E_VERIFIED"

    # Verify all 5 WinAPI calls were traced in order.
    called = [c["symbol"] for c in res.memory_reads["__stub_calls__"]["calls"]]
    assert called == [
        "IsDebuggerPresent",
        "LoadLibraryA",
        "GetProcAddress",
        "VirtualAlloc",
        "VirtualProtect",
    ]
