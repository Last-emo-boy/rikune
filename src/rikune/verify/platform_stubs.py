"""Cross-platform emulation helpers: RISC-V 32/64, Win32 PEB/WinAPI stubs, and ARM64 ObjC."""

from __future__ import annotations

import contextlib
import struct
from typing import Any

import capstone
import unicorn
from unicorn import (
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
)
from unicorn.x86_const import (
    UC_X86_REG_CS,
    UC_X86_REG_DS,
    UC_X86_REG_EAX,
    UC_X86_REG_ES,
    UC_X86_REG_ESP,
    UC_X86_REG_FS,
    UC_X86_REG_GDTR,
    UC_X86_REG_GS,
    UC_X86_REG_MXCSR,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RSP,
    UC_X86_REG_SS,
)

PAGE_SIZE = 0x1000
_MAX_CSTR_LEN = 4096
_MAX_SYSCALL_IO = 65536


def _align_down(addr: int, align: int = PAGE_SIZE) -> int:
    return addr & ~(align - 1)


def _align_up(size: int, align: int = PAGE_SIZE) -> int:
    return (size + align - 1) & ~(align - 1)


def _ensure_mapped(mu: Uc, addr: int, size: int, perms: int = UC_PROT_ALL) -> None:
    """Map every unmapped 4 KiB page covering `[addr, addr + size)`."""
    if size <= 0:
        return
    start = _align_down(addr)
    end = _align_up(addr + size)
    existing = [(r_start, r_end + 1) for r_start, r_end, _ in mu.mem_regions()]
    cur = start
    while cur < end:
        page_end = cur + PAGE_SIZE
        covered = any(r_s <= cur and page_end <= r_e for r_s, r_e in existing)
        if not covered:
            mu.mem_map(cur, PAGE_SIZE, perms)
            existing.append((cur, page_end))
        cur = page_end


def _read_cstring(mu: Uc, addr: int, max_len: int = _MAX_CSTR_LEN) -> bytes:
    """Read a NUL-terminated byte string safely from Unicorn memory."""
    if addr == 0:
        return b""
    out = bytearray()
    chunk = 64
    offset = 0
    while offset < max_len:
        try:
            data = bytes(mu.mem_read(addr + offset, min(chunk, max_len - offset)))
        except UcError:
            # Retry byte-by-byte near page boundaries
            for b_off in range(min(chunk, max_len - offset)):
                try:
                    b = bytes(mu.mem_read(addr + offset + b_off, 1))
                except UcError:
                    return bytes(out)
                if b == b"\x00":
                    return bytes(out)
                out.extend(b)
            break
        nul = data.find(b"\x00")
        if nul != -1:
            out.extend(data[:nul])
            return bytes(out)
        out.extend(data)
        offset += len(data)
    return bytes(out)


def _read_utf16le_string(mu: Uc, addr: int, max_chars: int = _MAX_CSTR_LEN) -> str:
    """Read a NUL-terminated UTF-16LE string safely from Unicorn memory."""
    if addr == 0:
        return ""
    out = bytearray()
    for i in range(max_chars):
        try:
            pair = bytes(mu.mem_read(addr + i * 2, 2))
        except UcError:
            break
        if pair == b"\x00\x00":
            break
        out.extend(pair)
    return out.decode("utf-16le", errors="replace")


# ===========================================================================
# 1. RISC-V 32/64 Support
# ===========================================================================

RISCV_LINUX_SYSCALLS: dict[int, str] = {
    56: "openat",
    57: "close",
    63: "read",
    64: "write",
    93: "exit",
    94: "exit_group",
    113: "clock_gettime",
    160: "uname",
    172: "getpid",
    174: "getuid",
    175: "geteuid",
    176: "getgid",
    177: "getegid",
    178: "gettid",
    214: "brk",
    215: "munmap",
    221: "execve",
    222: "mmap",
    226: "mprotect",
    278: "getrandom",
}

_RISCV_AVAILABLE: bool = (
    hasattr(unicorn, "UC_ARCH_RISCV")
    and hasattr(unicorn, "UC_MODE_RISCV64")
    and hasattr(unicorn, "UC_MODE_RISCV32")
    and hasattr(capstone, "CS_ARCH_RISCV")
    and hasattr(capstone, "CS_MODE_RISCV64")
    and hasattr(capstone, "CS_MODE_RISCV32")
)

RISCV_REG_MAP: dict[str, int] = {}
RISCV_ABI_ARG_REGS: tuple[int, ...] = ()
RISCV_RET_REG: int = 0
RISCV_RA_REG: int = 0
RISCV_SP_REG: int = 0
RISCV_PC_REG: int = 0
RISCV_ARCH_DESCRIPTORS: dict[str, dict[str, Any]] = {}

if _RISCV_AVAILABLE:
    from unicorn import riscv_const as _rc

    RISCV_ABI_ARG_REGS = (
        int(_rc.UC_RISCV_REG_A0),
        int(_rc.UC_RISCV_REG_A1),
        int(_rc.UC_RISCV_REG_A2),
        int(_rc.UC_RISCV_REG_A3),
        int(_rc.UC_RISCV_REG_A4),
        int(_rc.UC_RISCV_REG_A5),
        int(_rc.UC_RISCV_REG_A6),
        int(_rc.UC_RISCV_REG_A7),
    )
    RISCV_RET_REG = int(_rc.UC_RISCV_REG_A0)
    RISCV_RA_REG = int(_rc.UC_RISCV_REG_RA)
    RISCV_SP_REG = int(_rc.UC_RISCV_REG_SP)
    RISCV_PC_REG = int(_rc.UC_RISCV_REG_PC)

    _rv_abi_names = (
        "zero", "ra", "sp", "gp", "tp",
        "t0", "t1", "t2",
        "s0", "s1",
        "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
        "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
        "t3", "t4", "t5", "t6",
    )
    for _idx, _abi in enumerate(_rv_abi_names):
        _reg_id = int(getattr(_rc, f"UC_RISCV_REG_X{_idx}"))
        RISCV_REG_MAP[_abi] = _reg_id
        RISCV_REG_MAP[f"x{_idx}"] = _reg_id
    RISCV_REG_MAP["fp"] = int(_rc.UC_RISCV_REG_S0)
    RISCV_REG_MAP["pc"] = RISCV_PC_REG

    _cs_mode_c = int(getattr(capstone, "CS_MODE_RISCVC", 0))
    RISCV_ARCH_DESCRIPTORS = {
        "riscv32": {
            "arch": "riscv32",
            "bits": 32,
            "uc_arch": int(unicorn.UC_ARCH_RISCV),
            "uc_mode": int(unicorn.UC_MODE_RISCV32),
            "cs_arch": int(capstone.CS_ARCH_RISCV),
            "cs_mode": int(capstone.CS_MODE_RISCV32) | _cs_mode_c,
            "arg_regs": RISCV_ABI_ARG_REGS,
            "ret_reg": RISCV_RET_REG,
            "ra_reg": RISCV_RA_REG,
            "sp_reg": RISCV_SP_REG,
            "pc_reg": RISCV_PC_REG,
            "syscall_num_reg": int(_rc.UC_RISCV_REG_A7),
            "syscall_arg_regs": RISCV_ABI_ARG_REGS[:6],
            "syscall_ret_reg": RISCV_RET_REG,
            "reg_map": RISCV_REG_MAP,
        },
        "riscv64": {
            "arch": "riscv64",
            "bits": 64,
            "uc_arch": int(unicorn.UC_ARCH_RISCV),
            "uc_mode": int(unicorn.UC_MODE_RISCV64),
            "cs_arch": int(capstone.CS_ARCH_RISCV),
            "cs_mode": int(capstone.CS_MODE_RISCV64) | _cs_mode_c,
            "arg_regs": RISCV_ABI_ARG_REGS,
            "ret_reg": RISCV_RET_REG,
            "ra_reg": RISCV_RA_REG,
            "sp_reg": RISCV_SP_REG,
            "pc_reg": RISCV_PC_REG,
            "syscall_num_reg": int(_rc.UC_RISCV_REG_A7),
            "syscall_arg_regs": RISCV_ABI_ARG_REGS[:6],
            "syscall_ret_reg": RISCV_RET_REG,
            "reg_map": RISCV_REG_MAP,
        },
    }


def is_riscv_available() -> bool:
    """Return True if Unicorn and Capstone RISC-V backends are installed."""
    return _RISCV_AVAILABLE


def get_riscv_arch_descriptor(bits: int = 64) -> dict[str, Any]:
    """Return the RISC-V Unicorn/Capstone architecture descriptor for 32- or 64-bit mode."""
    if not is_riscv_available():
        raise RuntimeError("RISC-V emulation is unavailable in installed Unicorn/Capstone builds")
    key = "riscv64" if bits == 64 else "riscv32" if bits == 32 else ""
    if key not in RISCV_ARCH_DESCRIPTORS:
        raise ValueError(f"Unsupported RISC-V bit width: {bits} (expected 32 or 64)")
    return dict(RISCV_ARCH_DESCRIPTORS[key])


def emulate_riscv_snippet(
    code: bytes,
    *,
    bits: int = 64,
    base_addr: int = 0x10000,
    args: list[int] | None = None,
    max_instructions: int = 10000,
) -> dict[str, Any]:
    """Emulate a RISC-V 32/64 code snippet with Linux `ecall` syscall support."""
    arch_name = f"riscv{bits}"
    if bits not in (32, 64):
        return {
            "ok": False,
            "arch": arch_name,
            "return_value": 0,
            "instructions_executed": 0,
            "stdout": "",
            "stop_reason": "error",
            "syscalls": [],
            "error": f"Unsupported RISC-V bit width: {bits}",
        }
    if not is_riscv_available():
        return {
            "ok": False,
            "arch": arch_name,
            "return_value": 0,
            "instructions_executed": 0,
            "stdout": "",
            "stop_reason": "unavailable",
            "syscalls": [],
            "error": "Unicorn/Capstone RISC-V support is not available",
        }

    desc = RISCV_ARCH_DESCRIPTORS[arch_name]
    mask = (1 << bits) - 1
    mu = Uc(desc["uc_arch"], desc["uc_mode"])

    # Memory layout (safe for both RV32 and RV64 address spaces)
    code_size = max(0x10000, _align_up((base_addr & (PAGE_SIZE - 1)) + len(code) + PAGE_SIZE))
    sentinel_ret = 0x5FF0_0000
    heap_base = 0x2000_0000
    heap_size = 0x10_0000
    stack_base = 0x7000_0000
    stack_size = 0x4_0000
    stack_top = stack_base + stack_size - 0x100

    _ensure_mapped(mu, base_addr, code_size)
    _ensure_mapped(mu, sentinel_ret, PAGE_SIZE)
    _ensure_mapped(mu, heap_base, heap_size)
    _ensure_mapped(mu, stack_base, stack_size)

    if code:
        mu.mem_write(base_addr, code)

    mu.reg_write(desc["sp_reg"], stack_top & mask)
    mu.reg_write(desc["ra_reg"], sentinel_ret & mask)
    for idx, val in enumerate((args or [])[: len(RISCV_ABI_ARG_REGS)]):
        mu.reg_write(RISCV_ABI_ARG_REGS[idx], int(val) & mask)

    state: dict[str, Any] = {
        "instructions": 0,
        "stop_reason": None,
        "stdout": bytearray(),
        "brk": heap_base + 0x10000,
        "mmap_cursor": heap_base + 0x40000,
        "syscalls": [],
        "exit_code": None,
    }

    def _code_hook(uc: Uc, address: int, size: int, user_data: Any) -> None:
        if address == sentinel_ret:
            state["stop_reason"] = "returned"
            uc.emu_stop()
            return
        state["instructions"] += 1
        if state["instructions"] > max_instructions:
            state["instructions"] = max_instructions
            state["stop_reason"] = "max_instructions"
            uc.emu_stop()

    def _intr_hook(uc: Uc, intno: int, user_data: Any) -> None:
        # RISC-V ecall raises EXCP_U_ECALL (8), EXCP_S_ECALL (9), or EXCP_M_ECALL (11).
        # Unicorn already advances PC past ecall before invoking UC_HOOK_INTR.
        if intno not in (8, 9, 11):
            state["stop_reason"] = f"interrupt_{intno}"
            uc.emu_stop()
            return

        sysno = int(uc.reg_read(desc["syscall_num_reg"]))
        sys_args = [int(uc.reg_read(r)) for r in desc["syscall_arg_regs"]]
        sys_name = RISCV_LINUX_SYSCALLS.get(sysno, f"syscall_{sysno}")
        ret_val = 0

        if sysno == 64:  # write(fd, buf, count)
            fd, buf_ptr, count = sys_args[0], sys_args[1], min(sys_args[2], _MAX_SYSCALL_IO)
            try:
                data = bytes(uc.mem_read(buf_ptr, count)) if count > 0 else b""
                if fd in (1, 2):
                    state["stdout"].extend(data)
                ret_val = len(data)
            except UcError:
                ret_val = (-14) & mask  # -EFAULT
        elif sysno in (93, 94):  # exit / exit_group
            state["exit_code"] = sys_args[0] & mask
            state["stop_reason"] = "syscall_exit"
            state["syscalls"].append({"num": sysno, "name": sys_name, "args": sys_args[:1], "ret": sys_args[0]})
            uc.emu_stop()
            return
        elif sysno == 214:  # brk(addr)
            req = sys_args[0]
            if req == 0 or req < heap_base:
                ret_val = state["brk"]
            else:
                if req > state["brk"]:
                    with contextlib.suppress(UcError):
                        _ensure_mapped(uc, state["brk"], req - state["brk"])
                state["brk"] = req
                ret_val = state["brk"]
        elif sysno == 222:  # mmap(addr, length, ...)
            length = _align_up(max(PAGE_SIZE, min(sys_args[1], 0x100_000)))
            addr = state["mmap_cursor"]
            state["mmap_cursor"] += length
            with contextlib.suppress(UcError):
                _ensure_mapped(uc, addr, length)
            ret_val = addr
        elif sysno == 172:  # getpid
            ret_val = 0x1000
        elif sysno in (57, 63, 215, 226):  # close, read (EOF), munmap, mprotect
            ret_val = 0
        else:
            ret_val = (-38) & mask  # -ENOSYS

        state["syscalls"].append(
            {"num": sysno, "name": sys_name, "args": sys_args[:3], "ret": ret_val}
        )
        uc.reg_write(desc["syscall_ret_reg"], ret_val & mask)

    mu.hook_add(UC_HOOK_CODE, _code_hook)
    mu.hook_add(UC_HOOK_INTR, _intr_hook)

    error_msg: str | None = None
    ok = True
    try:
        mu.emu_start(base_addr, sentinel_ret, count=max_instructions + 1)
    except UcError as exc:
        ok = False
        error_msg = str(exc)
        state["stop_reason"] = state["stop_reason"] or "uc_error"

    if state["stop_reason"] is None:
        pc = int(mu.reg_read(desc["pc_reg"]))
        if pc == sentinel_ret:
            state["stop_reason"] = "returned"
        elif state["instructions"] >= max_instructions:
            state["stop_reason"] = "max_instructions"
        else:
            state["stop_reason"] = "completed"

    ret_value = (
        state["exit_code"]
        if state["exit_code"] is not None
        else int(mu.reg_read(desc["ret_reg"]))
    )

    return {
        "ok": ok,
        "arch": arch_name,
        "return_value": ret_value,
        "instructions_executed": state["instructions"],
        "stdout": bytes(state["stdout"]).decode("utf-8", errors="replace"),
        "stop_reason": state["stop_reason"],
        "syscalls": state["syscalls"],
        "error": error_msg,
    }


# ===========================================================================
# 2. Win32 (x86 32-bit) Ring-3 PEB/TEB & Defensive WinAPI Stub Recorder
# ===========================================================================

_DEFAULT_WIN32_MODULES: list[tuple[str, int]] = [
    ("sample.exe", 0x0040_0000),
    ("ntdll.dll", 0x7701_0000),
    ("kernel32.dll", 0x7702_0000),
    ("advapi32.dll", 0x7703_0000),
    ("wininet.dll", 0x7704_0000),
    ("crypt32.dll", 0x7705_0000),
]

_WIN32_HKEY_NAMES: dict[int, str] = {
    0x8000_0000: "HKEY_CLASSES_ROOT",
    0x8000_0001: "HKEY_CURRENT_USER",
    0x8000_0002: "HKEY_LOCAL_MACHINE",
    0x8000_0003: "HKEY_USERS",
    0x8000_0004: "HKEY_PERFORMANCE_DATA",
    0x8000_0005: "HKEY_CURRENT_CONFIG",
}

_WIN32_STDCALL_ARG_COUNTS: dict[str, int] = {
    "InternetOpenA": 5,
    "InternetOpenW": 5,
    "InternetConnectA": 8,
    "InternetConnectW": 8,
    "HttpOpenRequestA": 8,
    "HttpOpenRequestW": 8,
    "InternetOpenUrlA": 6,
    "InternetOpenUrlW": 6,
    "WinHttpOpen": 5,
    "WinHttpConnect": 4,
    "WinHttpOpenRequest": 7,
    "CryptDecrypt": 6,
    "CryptUnprotectData": 7,
    "RegOpenKeyExA": 5,
    "RegOpenKeyExW": 5,
    "RegQueryValueExA": 6,
    "RegQueryValueExW": 6,
    "LoadLibraryA": 1,
    "LoadLibraryW": 1,
    "GetProcAddress": 2,
    "VirtualAlloc": 4,
}


def _encode_gdt_descriptor(base: int, limit: int, access: int, flags: int) -> bytes:
    desc = limit & 0xFFFF
    desc |= (base & 0xFFFFFF) << 16
    desc |= (access & 0xFF) << 40
    desc |= ((limit >> 16) & 0xF) << 48
    desc |= (flags & 0xF) << 52
    desc |= ((base >> 24) & 0xFF) << 56
    return struct.pack("<Q", desc)


def _link_circular_list_32(mu: Uc, head_addr: int, node_addrs: list[int]) -> None:
    nodes = [head_addr, *node_addrs]
    n = len(nodes)
    for idx, cur in enumerate(nodes):
        flink = nodes[(idx + 1) % n] & 0xFFFF_FFFF
        blink = nodes[(idx - 1) % n] & 0xFFFF_FFFF
        mu.mem_write(cur, struct.pack("<II", flink, blink))


def build_win32_peb_layout(
    mu: Uc,
    *,
    fs_base: int = 0x7FF0_0000,
    image_base: int = 0x0040_0000,
    modules: list[tuple[str, int]] | None = None,
) -> dict[str, int]:
    """Build a valid 32-bit Windows Ring-3 TEB -> PEB -> PEB_LDR_DATA layout in Unicorn."""
    mask32 = 0xFFFF_FFFF
    teb_addr = _align_down(fs_base) & mask32
    peb_addr = (teb_addr + 0x1000) & mask32
    ldr_addr = (teb_addr + 0x2000) & mask32
    str_base = (teb_addr + 0x3000) & mask32
    gdt_addr = (teb_addr + 0x4000) & mask32
    tls_addr = (teb_addr + 0x5000) & mask32

    _ensure_mapped(mu, teb_addr, 0x6000)
    mu.mem_write(teb_addr, b"\x00" * 0x6000)

    # TLS array slot 0
    tls_slot_0 = (tls_addr + 0x100) & mask32
    mu.mem_write(tls_addr, struct.pack("<I", tls_slot_0))

    # 32-bit TEB (FS segment base)
    mu.mem_write(teb_addr + 0x00, struct.pack("<I", mask32))  # NtTib.ExceptionList
    mu.mem_write(teb_addr + 0x04, struct.pack("<I", 0x0019_F000))  # NtTib.StackBase
    mu.mem_write(teb_addr + 0x08, struct.pack("<I", 0x0018_0000))  # NtTib.StackLimit
    mu.mem_write(teb_addr + 0x18, struct.pack("<I", teb_addr))  # NtTib.Self (fs:[0x18])
    mu.mem_write(teb_addr + 0x20, struct.pack("<I", 0x1000))  # ClientId.UniqueProcess
    mu.mem_write(teb_addr + 0x24, struct.pack("<I", 0x1004))  # ClientId.UniqueThread
    mu.mem_write(teb_addr + 0x2C, struct.pack("<I", tls_addr))  # ThreadLocalStoragePointer
    mu.mem_write(teb_addr + 0x30, struct.pack("<I", peb_addr))  # ProcessEnvironmentBlock (fs:[0x30])

    # 32-bit PEB
    mu.mem_write(peb_addr + 0x02, b"\x00")  # BeingDebugged = 0
    mu.mem_write(peb_addr + 0x08, struct.pack("<I", image_base & mask32))  # ImageBaseAddress
    mu.mem_write(peb_addr + 0x0C, struct.pack("<I", ldr_addr))  # Ldr
    mu.mem_write(peb_addr + 0x18, struct.pack("<I", 0x6000_0000))  # ProcessHeap
    mu.mem_write(peb_addr + 0x68, struct.pack("<I", 0))  # NtGlobalFlag

    # PEB_LDR_DATA + circular LDR_DATA_TABLE_ENTRY lists
    mod_list = list(modules) if modules is not None else [
        (name, image_base if idx == 0 else base)
        for idx, (name, base) in enumerate(_DEFAULT_WIN32_MODULES)
    ]

    mu.mem_write(ldr_addr + 0x00, struct.pack("<II", 0x30, 1))  # Length, Initialized
    str_cursor = str_base
    entry_addrs: list[int] = []

    for idx, (mod_name, dll_base) in enumerate(mod_list):
        entry_addr = (ldr_addr + 0x100 + idx * 0x80) & mask32
        entry_addrs.append(entry_addr)

        base_name = mod_name.replace("/", "\\").rsplit("\\", 1)[-1]
        full_name = (
            mod_name
            if "\\" in mod_name
            else (f"C:\\Windows\\System32\\{base_name}" if base_name.lower().endswith(".dll") else f"C:\\{base_name}")
        )

        full_enc = full_name.encode("utf-16le")
        full_buf = str_cursor
        mu.mem_write(full_buf, full_enc + b"\x00\x00")
        str_cursor = (str_cursor + len(full_enc) + 2 + 7) & ~7

        base_enc = base_name.encode("utf-16le")
        base_buf = str_cursor
        mu.mem_write(base_buf, base_enc + b"\x00\x00")
        str_cursor = (str_cursor + len(base_enc) + 2 + 7) & ~7

        mu.mem_write(entry_addr + 0x18, struct.pack("<I", dll_base & mask32))  # DllBase
        mu.mem_write(entry_addr + 0x1C, struct.pack("<I", (dll_base + 0x1000) & mask32))  # EntryPoint
        mu.mem_write(entry_addr + 0x20, struct.pack("<I", 0x10000))  # SizeOfImage
        # FullDllName UNICODE_STRING (Length, MaximumLength, Buffer)
        mu.mem_write(
            entry_addr + 0x24,
            struct.pack("<HHI", len(full_enc), len(full_enc) + 2, full_buf & mask32),
        )
        # BaseDllName UNICODE_STRING (Length, MaximumLength, Buffer)
        mu.mem_write(
            entry_addr + 0x2C,
            struct.pack("<HHI", len(base_enc), len(base_enc) + 2, base_buf & mask32),
        )

    _link_circular_list_32(mu, ldr_addr + 0x0C, [a + 0x00 for a in entry_addrs])
    _link_circular_list_32(mu, ldr_addr + 0x14, [a + 0x08 for a in entry_addrs])
    init_entries = entry_addrs[1:] if len(entry_addrs) > 1 else entry_addrs
    _link_circular_list_32(mu, ldr_addr + 0x1C, [a + 0x10 for a in init_entries])

    # Configure flat 32-bit GDT with FS selector 0x3B pointing to TEB
    entries = [b"\x00" * 8] * 16
    entries[1] = _encode_gdt_descriptor(0, 0xFFFFF, 0x9A, 0xC)  # ring0 flat code (0x08)
    entries[2] = _encode_gdt_descriptor(0, 0xFFFFF, 0x92, 0xC)  # ring0 flat data (0x10)
    entries[3] = _encode_gdt_descriptor(0, 0xFFFFF, 0xFA, 0xC)  # ring3 flat code (0x1B)
    entries[4] = _encode_gdt_descriptor(0, 0xFFFFF, 0xF2, 0xC)  # ring3 flat data (0x23)
    entries[7] = _encode_gdt_descriptor(teb_addr, 0xFFFF, 0xF2, 0x4)  # TEB FS selector (0x3B)
    mu.mem_write(gdt_addr, b"".join(entries))
    with contextlib.suppress(UcError):
        mu.reg_write(UC_X86_REG_GDTR, (0, gdt_addr, len(entries) * 8 - 1, 0))
        mu.reg_write(UC_X86_REG_CS, 0x08)
        mu.reg_write(UC_X86_REG_DS, 0x10)
        mu.reg_write(UC_X86_REG_ES, 0x10)
        mu.reg_write(UC_X86_REG_SS, 0x10)
        mu.reg_write(UC_X86_REG_GS, 0x10)
        mu.reg_write(UC_X86_REG_FS, (7 << 3) | 3)
        mu.reg_write(UC_X86_REG_MXCSR, 0x1F80)

    return {
        "teb_addr": teb_addr,
        "peb_addr": peb_addr,
        "ldr_addr": ldr_addr,
        "gdt_addr": gdt_addr,
        "tls_addr": tls_addr,
        "image_base": image_base & mask32,
        "in_load_order_list": (ldr_addr + 0x0C) & mask32,
        "in_memory_order_list": (ldr_addr + 0x14) & mask32,
        "in_init_order_list": (ldr_addr + 0x1C) & mask32,
        "module_count": len(mod_list),
    }


class WinApiStubRecorder:
    """Defensive offline Win32/Win64 WinAPI stub handler and artifact recorder."""

    def __init__(
        self,
        *,
        alloc_base: int = 0x6400_0000,
        module_base: int = 0x7710_0000,
        proc_base: int = 0x5FD8_0000,
    ) -> None:
        self.calls: list[dict[str, Any]] = []
        self.captured_urls: list[str] = []
        self.captured_hosts: list[dict[str, Any]] = []
        self.captured_registry_keys: list[str] = []
        self.captured_crypto: list[dict[str, Any]] = []
        self.loaded_libraries: list[str] = []
        self.resolved_apis: list[dict[str, Any]] = []
        self.allocations: list[dict[str, Any]] = []

        self._next_handle: int = 0x1000_0100
        self._alloc_cursor: int = alloc_base
        self._module_cursor: int = module_base
        self._proc_cursor: int = proc_base

        self._inet_sessions: dict[int, dict[str, Any]] = {}
        self._inet_connections: dict[int, dict[str, Any]] = {}
        self._reg_handles: dict[int, str] = dict(_WIN32_HKEY_NAMES)
        self._module_handles: dict[str, int] = {}
        self._handle_to_module: dict[int, str] = {}
        self._proc_addresses: dict[tuple[str, str], int] = {}
        self._installed_hooks: list[int] = []

    def _alloc_handle(self) -> int:
        handle = self._next_handle
        self._next_handle += 0x10
        return handle

    def _read_str(self, mu: Uc, ptr: int, wide: bool) -> str:
        if ptr == 0:
            return ""
        if wide:
            return _read_utf16le_string(mu, ptr)
        return _read_cstring(mu, ptr).decode("latin-1", errors="replace")

    def _read_abi_args(self, mu: Uc, count: int, *, is_64: bool) -> list[int]:
        if is_64:
            reg_ids = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
            out = [int(mu.reg_read(r)) for r in reg_ids[:count]]
            if count > 4:
                rsp = int(mu.reg_read(UC_X86_REG_RSP))
                for idx in range(4, count):
                    try:
                        val = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28 + (idx - 4) * 8, 8)))[0]
                    except UcError:
                        val = 0
                    out.append(val)
            return out

        esp = int(mu.reg_read(UC_X86_REG_ESP))
        out = []
        for idx in range(count):
            try:
                val = struct.unpack("<I", bytes(mu.mem_read(esp + 4 + idx * 4, 4)))[0]
            except UcError:
                val = 0
            out.append(val)
        return out

    def install_stub(
        self,
        mu: Uc,
        api_name: str,
        stub_addr: int,
        *,
        is_64: bool = False,
    ) -> int:
        """Write a clean ABI return stub at `stub_addr` and hook it to `handle_call`."""
        _ensure_mapped(mu, stub_addr, 16)
        if is_64:
            mu.mem_write(stub_addr, b"\xc3")
        else:
            argc = _WIN32_STDCALL_ARG_COUNTS.get(api_name, 0)
            if argc > 0:
                mu.mem_write(stub_addr, b"\xc2" + struct.pack("<H", argc * 4))
            else:
                mu.mem_write(stub_addr, b"\xc3")

        def _hook(uc: Uc, address: int, size: int, user_data: Any) -> None:
            ret = self.handle_call(uc, api_name, is_64=is_64)
            if is_64:
                uc.reg_write(UC_X86_REG_RAX, ret & 0xFFFF_FFFF_FFFF_FFFF)
            else:
                uc.reg_write(UC_X86_REG_EAX, ret & 0xFFFF_FFFF)

        h = mu.hook_add(UC_HOOK_CODE, _hook, begin=stub_addr, end=stub_addr)
        self._installed_hooks.append(h)
        return stub_addr

    def handle_call(
        self,
        mu: Uc,
        api_name: str,
        *,
        is_64: bool = False,
        args: list[int] | None = None,
    ) -> int:
        """Execute a defensive WinAPI stub, record captured IOCs/artifacts, and return ABI value."""
        argc = _WIN32_STDCALL_ARG_COUNTS.get(api_name, 6)
        raw_args = list(args) if args is not None else self._read_abi_args(mu, argc, is_64=is_64)
        while len(raw_args) < argc:
            raw_args.append(0)

        wide = api_name.endswith("W") or api_name.startswith("WinHttp")
        ptr_fmt = "<Q" if is_64 else "<I"
        ptr_size = 8 if is_64 else 4

        if api_name in ("InternetOpenA", "InternetOpenW", "WinHttpOpen"):
            agent = self._read_str(mu, raw_args[0], wide)
            proxy = self._read_str(mu, raw_args[2], wide)
            handle = self._alloc_handle()
            self._inet_sessions[handle] = {"user_agent": agent, "proxy": proxy}
            self.calls.append(
                {"api": api_name, "user_agent": agent, "proxy": proxy, "handle": handle}
            )
            return handle

        if api_name in ("InternetConnectA", "InternetConnectW", "WinHttpConnect"):
            host = self._read_str(mu, raw_args[1], wide)
            port = raw_args[2] & 0xFFFF
            service = raw_args[5] if api_name.startswith("Internet") else 3
            handle = self._alloc_handle()
            entry = {"host": host, "port": port, "service": service, "handle": handle}
            self._inet_connections[handle] = entry
            self.captured_hosts.append({"host": host, "port": port, "service": service})
            scheme = "https" if port == 443 else "http"
            url = f"{scheme}://{host}:{port}" if host else ""
            if url and url not in self.captured_urls:
                self.captured_urls.append(url)
            self.calls.append({"api": api_name, **entry})
            return handle

        if api_name in ("HttpOpenRequestA", "HttpOpenRequestW", "WinHttpOpenRequest"):
            h_conn = raw_args[0]
            verb = self._read_str(mu, raw_args[1], wide) or "GET"
            path = self._read_str(mu, raw_args[2], wide) or "/"
            flags = raw_args[6] if api_name.startswith("Http") else raw_args[5]
            conn = self._inet_connections.get(h_conn, {})
            host = str(conn.get("host", ""))
            port = int(conn.get("port", 80))
            is_tls = bool(flags & 0x0080_0000) or port == 443
            scheme = "https" if is_tls else "http"
            norm_path = path if path.startswith("/") else f"/{path}"
            if host:
                default_port = 443 if is_tls else 80
                host_port = host if port == default_port else f"{host}:{port}"
                full_url = f"{scheme}://{host_port}{norm_path}"
            else:
                full_url = norm_path
            if full_url not in self.captured_urls:
                self.captured_urls.append(full_url)
            handle = self._alloc_handle()
            self.calls.append(
                {"api": api_name, "verb": verb, "path": path, "url": full_url, "handle": handle}
            )
            return handle

        if api_name in ("InternetOpenUrlA", "InternetOpenUrlW"):
            url = self._read_str(mu, raw_args[1], wide)
            if url and url not in self.captured_urls:
                self.captured_urls.append(url)
            handle = self._alloc_handle()
            self.calls.append({"api": api_name, "url": url, "handle": handle})
            return handle

        if api_name == "CryptDecrypt":
            pb_data = raw_args[4]
            pdw_len = raw_args[5]
            data_len = 0
            raw_bytes = b""
            if pdw_len:
                with contextlib.suppress(UcError):
                    data_len = struct.unpack("<I", bytes(mu.mem_read(pdw_len, 4)))[0]
            if pb_data and 0 < data_len <= _MAX_SYSCALL_IO:
                with contextlib.suppress(UcError):
                    raw_bytes = bytes(mu.mem_read(pb_data, data_len))
            record = {
                "api": api_name,
                "key_handle": raw_args[0],
                "length": len(raw_bytes),
                "data_hex": raw_bytes.hex(),
                "preview": raw_bytes.decode("utf-8", errors="replace")[:128],
            }
            self.captured_crypto.append(record)
            self.calls.append(record)
            return 1  # TRUE

        if api_name == "CryptUnprotectData":
            p_data_in = raw_args[0]
            p_data_out = raw_args[6]
            raw_bytes = b""
            if p_data_in:
                with contextlib.suppress(UcError):
                    cb_in = struct.unpack("<I", bytes(mu.mem_read(p_data_in, 4)))[0]
                    pb_off = 8 if is_64 else 4
                    pb_in = struct.unpack(ptr_fmt, bytes(mu.mem_read(p_data_in + pb_off, ptr_size)))[0]
                    if pb_in and 0 < cb_in <= _MAX_SYSCALL_IO:
                        raw_bytes = bytes(mu.mem_read(pb_in, cb_in))
            if p_data_out and raw_bytes:
                out_buf = self._bump_alloc(mu, max(len(raw_bytes), 16))
                with contextlib.suppress(UcError):
                    mu.mem_write(out_buf, raw_bytes)
                    mu.mem_write(p_data_out, struct.pack("<I", len(raw_bytes)))
                    pb_off = 8 if is_64 else 4
                    mu.mem_write(p_data_out + pb_off, struct.pack(ptr_fmt, out_buf))
            record = {
                "api": api_name,
                "length": len(raw_bytes),
                "data_hex": raw_bytes.hex(),
                "preview": raw_bytes.decode("utf-8", errors="replace")[:128],
            }
            self.captured_crypto.append(record)
            self.calls.append(record)
            return 1  # TRUE

        if api_name in ("RegOpenKeyExA", "RegOpenKeyExW"):
            h_key = raw_args[0] & 0xFFFF_FFFF
            subkey = self._read_str(mu, raw_args[1], wide)
            phk_result = raw_args[4]
            root_name = self._reg_handles.get(h_key, hex(h_key))
            full_path = f"{root_name}\\{subkey}" if subkey else root_name
            new_handle = self._alloc_handle()
            self._reg_handles[new_handle] = full_path
            if full_path not in self.captured_registry_keys:
                self.captured_registry_keys.append(full_path)
            if phk_result:
                with contextlib.suppress(UcError):
                    mu.mem_write(phk_result, struct.pack(ptr_fmt, new_handle))
            self.calls.append(
                {"api": api_name, "path": full_path, "handle": new_handle}
            )
            return 0  # ERROR_SUCCESS

        if api_name in ("RegQueryValueExA", "RegQueryValueExW"):
            h_key = raw_args[0] & 0xFFFF_FFFF
            val_name = self._read_str(mu, raw_args[1], wide)
            lp_type = raw_args[3]
            lp_data = raw_args[4]
            lpcb_data = raw_args[5]
            root_path = self._reg_handles.get(h_key, hex(h_key))
            full_val = f"{root_path}\\{val_name}" if val_name else root_path
            if full_val not in self.captured_registry_keys:
                self.captured_registry_keys.append(full_val)
            if lp_type:
                with contextlib.suppress(UcError):
                    mu.mem_write(lp_type, struct.pack("<I", 1))  # REG_SZ
            if lpcb_data:
                with contextlib.suppress(UcError):
                    buf_cap = struct.unpack("<I", bytes(mu.mem_read(lpcb_data, 4)))[0]
                    nul_bytes = b"\x00\x00" if wide else b"\x00"
                    if lp_data and buf_cap >= len(nul_bytes):
                        mu.mem_write(lp_data, nul_bytes)
                    mu.mem_write(lpcb_data, struct.pack("<I", len(nul_bytes)))
            self.calls.append({"api": api_name, "path": full_val, "value_name": val_name})
            return 0  # ERROR_SUCCESS

        if api_name in ("LoadLibraryA", "LoadLibraryW"):
            dll_name = self._read_str(mu, raw_args[0], wide)
            key = dll_name.lower()
            if dll_name and dll_name not in self.loaded_libraries:
                self.loaded_libraries.append(dll_name)
            mod_handle = self._module_handles.get(key)
            if mod_handle is None:
                mod_handle = self._module_cursor
                self._module_cursor += 0x1_0000
                self._module_handles[key] = mod_handle
                self._handle_to_module[mod_handle] = dll_name
            self.calls.append({"api": api_name, "library": dll_name, "handle": mod_handle})
            return mod_handle

        if api_name == "GetProcAddress":
            h_mod = raw_args[0]
            proc_arg = raw_args[1]
            mod_name = self._handle_to_module.get(h_mod, hex(h_mod))
            if proc_arg < 0x10000:
                proc_name = f"ordinal_{proc_arg}"
            else:
                proc_name = _read_cstring(mu, proc_arg).decode("latin-1", errors="replace")
            pair = (mod_name.lower(), proc_name)
            addr = self._proc_addresses.get(pair)
            if addr is None:
                addr = self._proc_cursor
                self._proc_cursor += 0x20
                self._proc_addresses[pair] = addr
            entry = {"module": mod_name, "proc": proc_name, "address": addr}
            self.resolved_apis.append(entry)
            self.calls.append({"api": api_name, **entry})
            return addr

        if api_name == "VirtualAlloc":
            req_addr = raw_args[0]
            size = max(PAGE_SIZE, _align_up(min(raw_args[1] or PAGE_SIZE, 0x40_0000)))
            protect = raw_args[3]
            if req_addr:
                alloc_addr = _align_down(req_addr)
                _ensure_mapped(mu, alloc_addr, size)
            else:
                alloc_addr = self._bump_alloc(mu, size)
            entry = {"address": alloc_addr, "size": size, "protect": protect}
            self.allocations.append(entry)
            self.calls.append({"api": api_name, **entry})
            return alloc_addr

        self.calls.append({"api": api_name, "args": raw_args})
        return 0

    def _bump_alloc(self, mu: Uc, size: int) -> int:
        aligned = _align_up(max(PAGE_SIZE, size))
        addr = self._alloc_cursor
        self._alloc_cursor += aligned
        _ensure_mapped(mu, addr, aligned)
        return addr

    def summary(self) -> dict[str, Any]:
        """Return a structured summary of all captured WinAPI artifacts."""
        return {
            "total_calls": len(self.calls),
            "captured_urls": list(self.captured_urls),
            "captured_hosts": list(self.captured_hosts),
            "captured_registry_keys": list(self.captured_registry_keys),
            "captured_crypto": list(self.captured_crypto),
            "loaded_libraries": list(self.loaded_libraries),
            "resolved_apis": list(self.resolved_apis),
            "allocations": list(self.allocations),
        }


# ===========================================================================
# 3. macOS / iOS ARM64 objc_msgSend Stub Handler
# ===========================================================================

_ARM64_RET_INSN = b"\xc0\x03\x5f\xd6"  # RET (0xD65F03C0)


class ObjCMsgSendStub:
    """Offline ARM64 `_objc_msgSend` stub handler with Foundation selector support."""

    def __init__(
        self,
        *,
        stub_addr: int = 0x5FFE_0000,
        heap_base: int = 0x6200_0000,
        heap_size: int = 0x4_0000,
    ) -> None:
        self.stub_addr = stub_addr
        self.heap_base = heap_base
        self.heap_size = heap_size
        self.calls: list[dict[str, Any]] = []
        self._heap_cursor = heap_base + 0x100
        self._objects: dict[int, dict[str, Any]] = {}
        self._hook_id: int | None = None

    def install(self, mu: Uc) -> int:
        """Map stub + synthetic ObjC heap, emit ARM64 `ret`, and attach Unicorn code hook."""
        _ensure_mapped(mu, self.stub_addr, PAGE_SIZE)
        _ensure_mapped(mu, self.heap_base, self.heap_size)
        mu.mem_write(self.stub_addr, _ARM64_RET_INSN)

        def _hook(uc: Uc, address: int, size: int, user_data: Any) -> None:
            ret_val = self.handle_call(uc)
            uc.reg_write(UC_ARM64_REG_X0, ret_val & 0xFFFF_FFFF_FFFF_FFFF)

        self._hook_id = mu.hook_add(
            UC_HOOK_CODE, _hook, begin=self.stub_addr, end=self.stub_addr
        )
        return self.stub_addr

    def _alloc_heap(self, mu: Uc, size: int) -> int:
        aligned = (max(16, size) + 15) & ~15
        addr = self._heap_cursor
        self._heap_cursor += aligned
        if self._heap_cursor > self.heap_base + self.heap_size:
            _ensure_mapped(mu, addr, aligned)
        return addr

    def register_string(self, mu: Uc, text: str) -> int:
        """Allocate and register a synthetic `NSString` object in emulated memory."""
        raw = text.encode("utf-8")
        return self._create_nsstring(mu, raw)

    def get_string(self, obj_addr: int) -> str | None:
        """Return the Python string backing a synthetic `NSString` object, if tracked."""
        obj = self._objects.get(obj_addr)
        if obj is None:
            return None
        data = obj.get("data")
        if isinstance(data, bytes):
            return data.decode("utf-8", errors="replace")
        return None

    def _create_nsstring(self, mu: Uc, raw: bytes) -> int:
        obj_addr = self._alloc_heap(mu, 0x40)
        buf_addr = self._alloc_heap(mu, len(raw) + 1)
        mu.mem_write(buf_addr, raw + b"\x00")
        # Store pointer to UTF-8 buffer and length inside the synthetic object header too.
        mu.mem_write(obj_addr, struct.pack("<QQ", buf_addr, len(raw)))
        self._objects[obj_addr] = {
            "class": "NSString",
            "data": raw,
            "utf8_ptr": buf_addr,
            "refcount": 1,
        }
        return obj_addr

    def _resolve_bytes(self, mu: Uc, addr: int) -> bytes | None:
        if addr == 0:
            return None
        obj = self._objects.get(addr)
        if obj is not None and isinstance(obj.get("data"), bytes):
            return obj["data"]
        # Fallback: treat untracked non-null address as raw C-string if readable
        raw = _read_cstring(mu, addr)
        return raw if raw else None

    def handle_call(self, mu: Uc) -> int:
        """Dispatch a single ARM64 `_objc_msgSend(x0=self, x1=SEL, x2..x7=args)` invocation."""
        self_addr = int(mu.reg_read(UC_ARM64_REG_X0))
        sel_ptr = int(mu.reg_read(UC_ARM64_REG_X1))
        arg_regs = (
            UC_ARM64_REG_X2,
            UC_ARM64_REG_X3,
            UC_ARM64_REG_X4,
            UC_ARM64_REG_X5,
            UC_ARM64_REG_X6,
            UC_ARM64_REG_X7,
        )
        all_args = [int(mu.reg_read(r)) for r in arg_regs]
        selector = _read_cstring(mu, sel_ptr).decode("utf-8", errors="replace")
        arg_count = selector.count(":")
        used_args = all_args[:arg_count] if arg_count > 0 else []

        ret_val = 0
        if selector in ("stringWithUTF8String:", "initWithUTF8String:"):
            cstr_ptr = all_args[0]
            raw = _read_cstring(mu, cstr_ptr) if cstr_ptr else b""
            ret_val = self._create_nsstring(mu, raw)
        elif selector in ("UTF8String", "bytes"):
            obj = self._objects.get(self_addr)
            ret_val = int(obj["utf8_ptr"]) if obj is not None and "utf8_ptr" in obj else self_addr
        elif selector == "length":
            obj = self._objects.get(self_addr)
            if obj is not None and isinstance(obj.get("data"), bytes):
                data = obj["data"]
                if obj.get("class") == "NSString":
                    ret_val = len(data.decode("utf-8", errors="replace"))
                else:
                    ret_val = len(data)
            elif self_addr:
                ret_val = len(_read_cstring(mu, self_addr))
        elif selector == "isEqualToString:":
            other_addr = all_args[0]
            if self_addr != 0 and self_addr == other_addr:
                ret_val = 1
            else:
                lhs = self._resolve_bytes(mu, self_addr)
                rhs = self._resolve_bytes(mu, other_addr)
                ret_val = 1 if (lhs is not None and rhs is not None and lhs == rhs) else 0
        elif selector == "dataWithBytes:length:":
            src_ptr, length = all_args[0], min(all_args[1], _MAX_SYSCALL_IO)
            raw = b""
            if src_ptr and length > 0:
                with contextlib.suppress(UcError):
                    raw = bytes(mu.mem_read(src_ptr, length))
            obj_addr = self._alloc_heap(mu, 0x40)
            buf_addr = self._alloc_heap(mu, max(1, len(raw)))
            if raw:
                mu.mem_write(buf_addr, raw)
            self._objects[obj_addr] = {
                "class": "NSData",
                "data": raw,
                "utf8_ptr": buf_addr,
                "refcount": 1,
            }
            ret_val = obj_addr
        elif selector in ("alloc", "init", "retain", "autorelease"):
            obj = self._objects.get(self_addr)
            if obj is not None and selector == "retain":
                obj["refcount"] = int(obj.get("refcount", 1)) + 1
            ret_val = self_addr
        elif selector == "release":
            obj = self._objects.get(self_addr)
            if obj is not None:
                obj["refcount"] = max(0, int(obj.get("refcount", 1)) - 1)
            ret_val = 0

        formatted_args = ", ".join(hex(a) for a in used_args)
        self.calls.append(
            {
                "self_addr": self_addr,
                "selector": selector,
                "args": used_args,
                "return_value": ret_val,
                "formatted": f"-[0x{self_addr:x} {selector}]({formatted_args})",
            }
        )
        return ret_val
