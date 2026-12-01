"""Synthetic Windows TEB/PEB/LDR/GDT setup, module handle registry, and WinAPI stubs."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from unicorn import Uc, UcError
from unicorn.x86_const import (
    UC_X86_REG_CS,
    UC_X86_REG_DS,
    UC_X86_REG_ES,
    UC_X86_REG_FS,
    UC_X86_REG_GDTR,
    UC_X86_REG_GS,
    UC_X86_REG_GS_BASE,
    UC_X86_REG_MXCSR,
    UC_X86_REG_SS,
)

if TYPE_CHECKING:
    from rikune.verify.stubs import StubEngine, StubHandler

PAGE_SIZE = 0x1000

PEB_BASE_64 = 0x5FFD_0000_0000
PEB_BASE_32 = 0x5FD0_0000
PEB_REGION_SIZE = 0x6000  # TEB, PEB, PEB_LDR_DATA + entries, UTF-16LE strings, GDT, TLS array

KUSER_SHARED_DATA_ADDR = 0x7FFE_0000
INIT_THREAD_EPOCH_DEFAULT = 0x8000_0000  # INT_MIN (MSVC C++11 _Init_thread_epoch)

DEFAULT_STACK_BASE_64 = 0x7FFF_0000_0000
DEFAULT_STACK_SIZE = 0x40_000
DEFAULT_STACK_BASE_32 = 0x7FF0_0000

DEFAULT_IMAGE_BASE_64 = 0x0000_0001_4000_0000
DEFAULT_IMAGE_BASE_32 = 0x0040_0000

SYNTHETIC_NTDLL_BASE_64 = 0x7FF0_0001_0000
SYNTHETIC_KERNEL32_BASE_64 = 0x7FF0_0002_0000
SYNTHETIC_BCRYPT_BASE_64 = 0x7FF0_0003_0000
SYNTHETIC_DYNAMIC_MOD_BASE_64 = 0x7FF0_0004_0000

SYNTHETIC_NTDLL_BASE_32 = 0x7701_0000
SYNTHETIC_KERNEL32_BASE_32 = 0x7702_0000
SYNTHETIC_BCRYPT_BASE_32 = 0x7703_0000
SYNTHETIC_DYNAMIC_MOD_BASE_32 = 0x7704_0000
SYNTHETIC_MOD_STRIDE = 0x1_0000

SYNTHETIC_DLL_IMAGE_SIZE = 0x8000  # 32 KiB per synthetic DLL (fits in SYNTHETIC_MOD_STRIDE)
SYNTHETIC_EXPORT_DIR_RVA = 0x1000
SYNTHETIC_TRAMPOLINE_RVA = 0x2000
SYNTHETIC_TRAMPOLINE_STRIDE = 32

BCRYPT_ALG_HANDLE_HMAC_FLAG = 0x0000_0008
STATUS_SUCCESS = 0
STATUS_INVALID_HANDLE = 0xC000_0008
STATUS_BUFFER_TOO_SMALL = 0xC000_0023

_BCRYPT_HASH_ALGS: dict[str, tuple[str, int, int]] = {
    "SHA256": ("sha256", 32, 64),
    "SHA512": ("sha512", 64, 128),
    "SHA1": ("sha1", 20, 64),
    "MD5": ("md5", 16, 64),
}

KERNEL32_EXPORTS: tuple[str, ...] = tuple(
    sorted(
        {
            "LoadLibraryA",
            "LoadLibraryW",
            "LoadLibraryExA",
            "LoadLibraryExW",
            "GetProcAddress",
            "GetModuleHandleA",
            "GetModuleHandleW",
            "VirtualAlloc",
            "VirtualProtect",
            "VirtualQuery",
            "VirtualFree",
            "GetCurrentProcess",
            "GetCurrentThread",
            "GetCurrentProcessId",
            "GetCurrentThreadId",
            "GetThreadContext",
            "CheckRemoteDebuggerPresent",
            "IsDebuggerPresent",
            "QueryPerformanceCounter",
            "GetTickCount",
            "GetTickCount64",
            "GetSystemTimeAsFileTime",
            "GetLastError",
            "SetLastError",
            "Sleep",
            "CloseHandle",
            "FreeLibrary",
            "ExitProcess",
            "TerminateProcess",
            "TerminateThread",
            "lstrlenA",
            "lstrlenW",
            "SetUnhandledExceptionFilter",
            "CreateThread",
            "GetCommandLineA",
            "GetModuleFileNameA",
            "GetModuleFileNameW",
            "HeapAlloc",
            "HeapFree",
            "GetProcessHeap",
            "FlsAlloc",
            "FlsGetValue",
            "FlsSetValue",
            "FlsFree",
            "RaiseException",
            "InitializeSRWLock",
            "AcquireSRWLockExclusive",
            "ReleaseSRWLockExclusive",
            "AcquireSRWLockShared",
            "ReleaseSRWLockShared",
            "SleepConditionVariableSRW",
            "WakeAllConditionVariable",
            "WakeConditionVariable",
        }
    )
)

NTDLL_EXPORTS: tuple[str, ...] = tuple(
    sorted(
        {
            "NtSetInformationThread",
            "NtQueryInformationProcess",
            "NtGetContextThread",
            "NtContinue",
            "NtAllocateVirtualMemory",
            "NtProtectVirtualMemory",
            "NtWriteVirtualMemory",
            "NtClose",
            "RtlAddVectoredExceptionHandler",
            "RtlRemoveVectoredExceptionHandler",
            "RtlPcToFileHeader",
            "RtlZeroMemory",
            "RtlCopyMemory",
            "NtDelayExecution",
            "NtQuerySystemInformation",
            "LdrLoadDll",
        }
    )
)

BCRYPT_EXPORTS: tuple[str, ...] = tuple(
    sorted(
        {
            "BCryptOpenAlgorithmProvider",
            "BCryptCloseAlgorithmProvider",
            "BCryptGetProperty",
            "BCryptSetProperty",
            "BCryptCreateHash",
            "BCryptHashData",
            "BCryptFinishHash",
            "BCryptDestroyHash",
            "BCryptGenRandom",
        }
    )
)

ModuleSpec = tuple[str, str, int, int]


@dataclass(slots=True)
class WindowsPebLayout:
    """Addresses and synthetic module map for the emulated Windows TEB/PEB structures."""

    is_64: bool
    teb_addr: int
    peb_addr: int
    ldr_addr: int
    image_base: int
    modules: dict[str, int]
    tls_addr: int = 0
    kuser_shared_data_addr: int = 0
    export_trampolines: dict[int, str] = field(default_factory=dict)


class SyntheticModuleRegistry:
    """Deterministic synthetic DLL/module handle table aligned with PEB LDR entries."""

    def __init__(self, *, is_64: bool, image_base: int | None = None) -> None:
        self.is_64 = is_64
        self.image_base = (
            image_base
            if image_base
            else (DEFAULT_IMAGE_BASE_64 if is_64 else DEFAULT_IMAGE_BASE_32)
        )
        ntdll_base = SYNTHETIC_NTDLL_BASE_64 if is_64 else SYNTHETIC_NTDLL_BASE_32
        kernel32_base = SYNTHETIC_KERNEL32_BASE_64 if is_64 else SYNTHETIC_KERNEL32_BASE_32
        bcrypt_base = SYNTHETIC_BCRYPT_BASE_64 if is_64 else SYNTHETIC_BCRYPT_BASE_32
        self.module_handles: dict[str, int] = {
            "sample.exe": self.image_base,
            "ntdll.dll": ntdll_base,
            "kernel32.dll": kernel32_base,
            "bcrypt.dll": bcrypt_base,
        }
        self.handle_to_module: dict[int, str] = {
            handle: name for name, handle in self.module_handles.items()
        }
        self._next_module_base = (
            SYNTHETIC_DYNAMIC_MOD_BASE_64 if is_64 else SYNTHETIC_DYNAMIC_MOD_BASE_32
        )

    def sync_layout(self, layout: WindowsPebLayout) -> None:
        """Synchronize registered module handles with a populated `WindowsPebLayout`."""
        self.image_base = layout.image_base
        for mod_name, mod_base in layout.modules.items():
            self.module_handles[mod_name] = mod_base
            self.handle_to_module[mod_base] = mod_name

    def resolve(
        self,
        raw_name: str | None,
        *,
        default_ext: str | None = ".dll",
        null_returns_image_base: bool = False,
    ) -> int:
        """Return an existing synthetic handle matching PEB entries or allocate a new slot."""
        if raw_name is None:
            return self.image_base if null_returns_image_base else 0
        cleaned = raw_name.strip().rstrip("\x00")
        if not cleaned:
            return self.image_base if null_returns_image_base else 0
        base = cleaned.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if default_ext and "." not in base:
            base = f"{base}{default_ext}"
        existing = self.module_handles.get(base)
        if existing is not None:
            return existing
        handle = self._next_module_base
        self._next_module_base += SYNTHETIC_MOD_STRIDE
        self.module_handles[base] = handle
        self.handle_to_module[handle] = base
        return handle


def _encode_gdt_entry(base: int, limit: int, access: int, flags: int) -> bytes:
    """Encode an 8-byte x86 GDT segment descriptor."""
    desc = limit & 0xFFFF
    desc |= (base & 0xFFFFFF) << 16
    desc |= (access & 0xFF) << 40
    desc |= ((limit >> 16) & 0xF) << 48
    desc |= (flags & 0xF) << 52
    desc |= ((base >> 24) & 0xFF) << 56
    return struct.pack("<Q", desc)


def _setup_gdt_segments_64(uc: Uc, gdt_addr: int, teb_addr: int) -> None:
    """Populate a Win64 Ring-3 GDT (CS=0x33, SS/DS/ES=0x2B), GS_BASE=TEB, and MXCSR=0x1F80."""
    entries = [b"\x00" * 8] * 16
    entries[1] = _encode_gdt_entry(0, 0xFFFFF, 0x9A, 0xA)  # ring0 64-bit code (0x08)
    entries[2] = _encode_gdt_entry(0, 0xFFFFF, 0x92, 0xC)  # ring0 data (0x10)
    entries[5] = _encode_gdt_entry(0, 0xFFFFF, 0xF2, 0xC)  # ring3 flat data (0x2B)
    entries[6] = _encode_gdt_entry(0, 0xFFFFF, 0xFA, 0xA)  # ring3 64-bit code (0x33, L=1, D=0)
    uc.mem_write(gdt_addr, b"".join(entries))
    uc.reg_write(UC_X86_REG_GDTR, (0, gdt_addr, len(entries) * 8 - 1, 0))
    uc.reg_write(UC_X86_REG_CS, 0x33)
    uc.reg_write(UC_X86_REG_SS, 0x2B)
    uc.reg_write(UC_X86_REG_DS, 0x2B)
    uc.reg_write(UC_X86_REG_ES, 0x2B)
    uc.reg_write(UC_X86_REG_GS_BASE, teb_addr)
    uc.reg_write(UC_X86_REG_MXCSR, 0x1F80)


def _setup_gdt_segments_32(uc: Uc, gdt_addr: int, teb_addr: int) -> None:
    """Populate a flat 32-bit GDT and configure FS selector 0x3B (index 7, RPL 3) for TEB."""
    entries = [b"\x00" * 8] * 16
    entries[1] = _encode_gdt_entry(0, 0xFFFFF, 0x9A, 0xC)  # ring0 flat code (0x08)
    entries[2] = _encode_gdt_entry(0, 0xFFFFF, 0x92, 0xC)  # ring0 flat data (0x10)
    entries[3] = _encode_gdt_entry(0, 0xFFFFF, 0xFA, 0xC)  # ring3 flat code (0x1B)
    entries[4] = _encode_gdt_entry(0, 0xFFFFF, 0xF2, 0xC)  # ring3 flat data (0x23)
    entries[7] = _encode_gdt_entry(teb_addr, 0xFFFF, 0xF2, 0x4)  # TEB FS selector (0x3B)
    uc.mem_write(gdt_addr, b"".join(entries))
    uc.reg_write(UC_X86_REG_GDTR, (0, gdt_addr, len(entries) * 8 - 1, 0))
    uc.reg_write(UC_X86_REG_CS, 0x08)
    uc.reg_write(UC_X86_REG_DS, 0x10)
    uc.reg_write(UC_X86_REG_ES, 0x10)
    uc.reg_write(UC_X86_REG_SS, 0x10)
    uc.reg_write(UC_X86_REG_GS, 0x10)
    uc.reg_write(UC_X86_REG_FS, (7 << 3) | 3)
    uc.reg_write(UC_X86_REG_MXCSR, 0x1F80)


def _populate_kuser_shared_data(uc: Uc, map_range: Callable[[int, int], None]) -> int:
    """Map and populate Windows 10 KUSER_SHARED_DATA at 0x7FFE0000 if unmapped."""
    already_mapped = any(
        start <= KUSER_SHARED_DATA_ADDR <= end for start, end, _perms in uc.mem_regions()
    )
    if not already_mapped:
        with contextlib.suppress(UcError):
            map_range(KUSER_SHARED_DATA_ADDR, PAGE_SIZE)
    buf = bytearray(PAGE_SIZE)
    struct.pack_into("<I", buf, 0x004, 0x0FA0_0000)  # TickCountMultiplier
    # InterruptTime (KSYSTEM_TIME at +0x08: LowPart, High1Time, High2Time)
    struct.pack_into("<III", buf, 0x008, 0x0010_0000, 1, 1)
    # SystemTime (KSYSTEM_TIME at +0x14: non-zero Windows FILETIME ~2026)
    struct.pack_into("<III", buf, 0x014, 0x2000_0000, 0x01DC_0000, 0x01DC_0000)
    struct.pack_into("<I", buf, 0x260, 19045)  # NtBuildNumber (Windows 10 22H2)
    struct.pack_into("<I", buf, 0x264, 1)  # NtProductType (NtProductWinNt)
    buf[0x268] = 1  # ProductTypeIsValid
    struct.pack_into("<I", buf, 0x26C, 10)  # NtMajorVersion
    struct.pack_into("<I", buf, 0x270, 0)  # NtMinorVersion
    struct.pack_into("<Q", buf, 0x320, 10_000)  # TickCountQuad
    with contextlib.suppress(UcError):
        uc.mem_write(KUSER_SHARED_DATA_ADDR, bytes(buf))
    return KUSER_SHARED_DATA_ADDR


def _link_circular_list(
    uc: Uc,
    head_addr: int,
    node_addrs: list[int],
    ptr_fmt: str,
) -> None:
    """Wire a Windows LIST_ENTRY circular doubly-linked list starting at `head_addr`."""
    nodes = [head_addr, *node_addrs]
    n = len(nodes)
    for idx, cur in enumerate(nodes):
        flink = nodes[(idx + 1) % n]
        blink = nodes[(idx - 1) % n]
        uc.mem_write(cur, struct.pack(ptr_fmt, flink) + struct.pack(ptr_fmt, blink))


def _write_utf16_string(uc: Uc, cursor: int, text: str) -> tuple[int, int, int, int]:
    """Write a NUL-terminated UTF-16LE string and return (byte_len, max_len, buf_addr, next_cursor)."""
    encoded = text.encode("utf-16le")
    uc.mem_write(cursor, encoded + b"\x00\x00")
    next_cursor = (cursor + len(encoded) + 2 + 7) & ~7
    return len(encoded), len(encoded) + 2, cursor, next_cursor


def _populate_teb_peb_64(
    uc: Uc,
    teb_addr: int,
    peb_addr: int,
    ldr_addr: int,
    img_base: int,
    stack_base: int,
    stack_top: int,
    tls_addr: int,
    heap_base: int = 0x6000_0000_0000,
) -> None:
    """Write 64-bit Windows TEB, TLS array, and PEB fields."""
    tls_slot_0 = tls_addr + 0x100
    uc.mem_write(tls_addr, struct.pack("<Q", tls_slot_0))
    uc.mem_write(tls_slot_0 + 0x18, struct.pack("<I", INIT_THREAD_EPOCH_DEFAULT))

    uc.mem_write(teb_addr + 0x08, struct.pack("<Q", stack_top))
    uc.mem_write(teb_addr + 0x10, struct.pack("<Q", stack_base))
    uc.mem_write(teb_addr + 0x30, struct.pack("<Q", teb_addr))
    uc.mem_write(teb_addr + 0x40, struct.pack("<Q", 0x1000))
    uc.mem_write(teb_addr + 0x48, struct.pack("<Q", 0x1004))
    uc.mem_write(teb_addr + 0x58, struct.pack("<Q", tls_addr))
    uc.mem_write(teb_addr + 0x60, struct.pack("<Q", peb_addr))

    heaps_array_addr = tls_addr + 0x200
    uc.mem_write(heaps_array_addr, struct.pack("<Q", heap_base))

    uc.mem_write(peb_addr + 0x02, b"\x00")  # BeingDebugged = 0
    uc.mem_write(peb_addr + 0x10, struct.pack("<Q", img_base))
    uc.mem_write(peb_addr + 0x18, struct.pack("<Q", ldr_addr))
    uc.mem_write(peb_addr + 0x30, struct.pack("<Q", heap_base))  # ProcessHeap
    uc.mem_write(peb_addr + 0x68, struct.pack("<I", 0))  # NtGlobalFlag = 0
    uc.mem_write(peb_addr + 0xBC, struct.pack("<I", 0))  # Win64 NtGlobalFlag = 0
    uc.mem_write(peb_addr + 0xE8, struct.pack("<I", 1))  # NumberOfHeaps = 1
    uc.mem_write(peb_addr + 0xEC, struct.pack("<I", 16))  # MaximumNumberOfHeaps = 16
    uc.mem_write(peb_addr + 0xF0, struct.pack("<Q", heaps_array_addr))  # ProcessHeaps


def _populate_ldr_64(
    uc: Uc, ldr_addr: int, str_cursor: int, module_specs: list[ModuleSpec]
) -> int:
    """Build 64-bit PEB_LDR_DATA and circular LDR_DATA_TABLE_ENTRY lists."""
    uc.mem_write(ldr_addr + 0x00, struct.pack("<II", 0x58, 1))
    entry_addrs: list[int] = []
    for idx, (base_name, full_name, dll_base, img_size) in enumerate(module_specs):
        entry_addr = ldr_addr + 0x100 + idx * 0x100
        entry_addrs.append(entry_addr)
        full_len, full_max, full_buf, str_cursor = _write_utf16_string(uc, str_cursor, full_name)
        base_len, base_max, base_buf, str_cursor = _write_utf16_string(uc, str_cursor, base_name)
        uc.mem_write(entry_addr + 0x30, struct.pack("<Q", dll_base))
        uc.mem_write(entry_addr + 0x38, struct.pack("<Q", dll_base + 0x1000))
        uc.mem_write(entry_addr + 0x40, struct.pack("<I", img_size))
        uc.mem_write(entry_addr + 0x48, struct.pack("<HHIQ", full_len, full_max, 0, full_buf))
        uc.mem_write(entry_addr + 0x58, struct.pack("<HHIQ", base_len, base_max, 0, base_buf))

    _link_circular_list(uc, ldr_addr + 0x10, [a + 0x00 for a in entry_addrs], "<Q")
    _link_circular_list(uc, ldr_addr + 0x20, [a + 0x10 for a in entry_addrs], "<Q")
    _link_circular_list(uc, ldr_addr + 0x30, [a + 0x20 for a in entry_addrs[1:]], "<Q")
    return str_cursor


def _populate_teb_peb_32(
    uc: Uc,
    teb_addr: int,
    peb_addr: int,
    ldr_addr: int,
    img_base: int,
    stack_base: int,
    stack_top: int,
    tls_addr: int,
) -> None:
    """Write 32-bit Windows TEB, TLS array, and PEB fields."""
    mask32 = 0xFFFF_FFFF
    tls_slot_0 = tls_addr + 0x100
    uc.mem_write(tls_addr, struct.pack("<I", tls_slot_0 & mask32))
    uc.mem_write(tls_slot_0 + 0x18, struct.pack("<I", INIT_THREAD_EPOCH_DEFAULT))

    uc.mem_write(teb_addr + 0x00, struct.pack("<I", mask32))
    uc.mem_write(teb_addr + 0x04, struct.pack("<I", stack_top & mask32))
    uc.mem_write(teb_addr + 0x08, struct.pack("<I", stack_base & mask32))
    uc.mem_write(teb_addr + 0x18, struct.pack("<I", teb_addr & mask32))
    uc.mem_write(teb_addr + 0x20, struct.pack("<I", 0x1000))
    uc.mem_write(teb_addr + 0x24, struct.pack("<I", 0x1004))
    uc.mem_write(teb_addr + 0x2C, struct.pack("<I", tls_addr & mask32))
    uc.mem_write(teb_addr + 0x30, struct.pack("<I", peb_addr & mask32))

    uc.mem_write(peb_addr + 0x02, b"\x00")  # BeingDebugged = 0
    uc.mem_write(peb_addr + 0x08, struct.pack("<I", img_base & mask32))
    uc.mem_write(peb_addr + 0x0C, struct.pack("<I", ldr_addr & mask32))
    uc.mem_write(peb_addr + 0x68, struct.pack("<I", 0))  # NtGlobalFlag = 0


def _populate_ldr_32(
    uc: Uc, ldr_addr: int, str_cursor: int, module_specs: list[ModuleSpec]
) -> int:
    """Build 32-bit PEB_LDR_DATA and circular LDR_DATA_TABLE_ENTRY lists."""
    mask32 = 0xFFFF_FFFF
    uc.mem_write(ldr_addr + 0x00, struct.pack("<II", 0x30, 1))
    entry_addrs: list[int] = []
    for idx, (base_name, full_name, dll_base, img_size) in enumerate(module_specs):
        entry_addr = ldr_addr + 0x100 + idx * 0x80
        entry_addrs.append(entry_addr)
        full_len, full_max, full_buf, str_cursor = _write_utf16_string(uc, str_cursor, full_name)
        base_len, base_max, base_buf, str_cursor = _write_utf16_string(uc, str_cursor, base_name)
        uc.mem_write(entry_addr + 0x18, struct.pack("<I", dll_base & mask32))
        uc.mem_write(entry_addr + 0x1C, struct.pack("<I", (dll_base + 0x1000) & mask32))
        uc.mem_write(entry_addr + 0x20, struct.pack("<I", img_size))
        uc.mem_write(entry_addr + 0x24, struct.pack("<HHI", full_len, full_max, full_buf & mask32))
        uc.mem_write(entry_addr + 0x2C, struct.pack("<HHI", base_len, base_max, base_buf & mask32))

    _link_circular_list(uc, ldr_addr + 0x0C, [a + 0x00 for a in entry_addrs], "<I")
    _link_circular_list(uc, ldr_addr + 0x14, [a + 0x08 for a in entry_addrs], "<I")
    _link_circular_list(uc, ldr_addr + 0x1C, [a + 0x10 for a in entry_addrs[1:]], "<I")
    return str_cursor


def _build_synthetic_dll_image(
    dll_name: str,
    dll_base: int,
    export_names: tuple[str, ...],
    *,
    is_64: bool,
    allocate_stub: Callable[[str], int | None] | None = None,
) -> bytes:
    """Build a minimal valid PE32+/PE32 image with IMAGE_EXPORT_DIRECTORY and trampolines."""
    img = bytearray(SYNTHETIC_DLL_IMAGE_SIZE)
    names = sorted(set(export_names))
    num = len(names)

    # 1. IMAGE_DOS_HEADER (MZ + e_lfanew = 0x80)
    e_lfanew = 0x80
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, e_lfanew)

    # 2. IMAGE_EXPORT_DIRECTORY + EAT + ENT + EOT + ASCII strings at SYNTHETIC_EXPORT_DIR_RVA
    eat_rva = SYNTHETIC_EXPORT_DIR_RVA + 0x28
    ent_rva = eat_rva + num * 4
    eot_rva = ent_rva + num * 4
    str_rva = (eot_rva + num * 2 + 3) & ~3

    dll_name_rva = str_rva
    dll_name_bytes = dll_name.encode("ascii") + b"\x00"
    img[str_rva : str_rva + len(dll_name_bytes)] = dll_name_bytes
    str_rva += len(dll_name_bytes)

    for idx, api_name in enumerate(names):
        tramp_rva = SYNTHETIC_TRAMPOLINE_RVA + idx * SYNTHETIC_TRAMPOLINE_STRIDE
        struct.pack_into("<I", img, eat_rva + idx * 4, tramp_rva)
        struct.pack_into("<I", img, ent_rva + idx * 4, str_rva)
        struct.pack_into("<H", img, eot_rva + idx * 2, idx)

        api_bytes = api_name.encode("ascii") + b"\x00"
        img[str_rva : str_rva + len(api_bytes)] = api_bytes
        str_rva += len(api_bytes)

        slot_addr = allocate_stub(api_name) if allocate_stub is not None else None
        if slot_addr is not None:
            if is_64:
                if dll_name.lower() == "ntdll.dll" and api_name.startswith(("Nt", "Zw")):
                    # Realistic Win10 x64 ntdll syscall prologue: mov r10, rcx; mov eax, <ssn>
                    # followed by movabs rax, <slot_addr>; jmp rax; NOP padding (zero 0xCC bytes).
                    ssn = 0x10 + idx
                    tramp = (
                        b"\x4c\x8b\xd1\xb8"
                        + struct.pack("<I", ssn)
                        + b"\x48\xb8"
                        + struct.pack("<Q", slot_addr)
                        + b"\xff\xe0"
                    )
                else:
                    # movabs rax, <slot_addr>; jmp rax; NOP padding (zero 0xCC bytes).
                    tramp = b"\x48\xb8" + struct.pack("<Q", slot_addr) + b"\xff\xe0"
                tramp = tramp.ljust(SYNTHETIC_TRAMPOLINE_STRIDE, b"\x90")
            else:
                tramp = (
                    b"\xb8" + struct.pack("<I", slot_addr & 0xFFFF_FFFF) + b"\xff\xe0"
                ).ljust(SYNTHETIC_TRAMPOLINE_STRIDE, b"\x90")
        else:
            tramp = b"\x31\xc0\xc3".ljust(SYNTHETIC_TRAMPOLINE_STRIDE, b"\x90")
        img[tramp_rva : tramp_rva + len(tramp)] = tramp

    export_dir_size = str_rva - SYNTHETIC_EXPORT_DIR_RVA
    struct.pack_into(
        "<IIHHIIIIIII",
        img,
        SYNTHETIC_EXPORT_DIR_RVA,
        0,  # Characteristics
        0,  # TimeDateStamp
        0,  # MajorVersion
        0,  # MinorVersion
        dll_name_rva,  # Name
        1,  # Base (ordinal base)
        num,  # NumberOfFunctions
        num,  # NumberOfNames
        eat_rva,  # AddressOfFunctions
        ent_rva,  # AddressOfNames
        eot_rva,  # AddressOfNameOrdinals
    )

    # 3. IMAGE_NT_HEADERS64 / IMAGE_NT_HEADERS32
    img[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    opt_size = 240 if is_64 else 224
    machine = 0x8664 if is_64 else 0x014C
    characteristics = 0x2022 if is_64 else 0x2102
    struct.pack_into(
        "<HHIIIHH",
        img,
        e_lfanew + 4,
        machine,
        2,  # NumberOfSections (.edata, .text)
        0,
        0,
        0,
        opt_size,
        characteristics,
    )

    opt_off = e_lfanew + 24
    code_size = SYNTHETIC_DLL_IMAGE_SIZE - SYNTHETIC_TRAMPOLINE_RVA
    if is_64:
        struct.pack_into("<H", img, opt_off + 0x00, 0x020B)  # PE32+
        struct.pack_into("<BB", img, opt_off + 0x02, 14, 0)
        struct.pack_into("<III", img, opt_off + 0x04, code_size, 0x1000, 0)
        struct.pack_into(
            "<II", img, opt_off + 0x10, SYNTHETIC_TRAMPOLINE_RVA, SYNTHETIC_TRAMPOLINE_RVA
        )
        struct.pack_into("<Q", img, opt_off + 0x18, dll_base)
        struct.pack_into("<II", img, opt_off + 0x20, 0x1000, 0x200)
        struct.pack_into("<HHHHHH", img, opt_off + 0x28, 6, 0, 0, 0, 6, 0)
        struct.pack_into("<III", img, opt_off + 0x38, SYNTHETIC_DLL_IMAGE_SIZE, 0x400, 0)
        struct.pack_into("<HH", img, opt_off + 0x44, 3, 0)
        struct.pack_into("<QQQQ", img, opt_off + 0x48, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<II", img, opt_off + 0x68, 0, 16)
        struct.pack_into("<II", img, opt_off + 0x70, SYNTHETIC_EXPORT_DIR_RVA, export_dir_size)
    else:
        struct.pack_into("<H", img, opt_off + 0x00, 0x010B)  # PE32
        struct.pack_into("<BB", img, opt_off + 0x02, 14, 0)
        struct.pack_into("<III", img, opt_off + 0x04, code_size, 0x1000, 0)
        struct.pack_into(
            "<III",
            img,
            opt_off + 0x10,
            SYNTHETIC_TRAMPOLINE_RVA,
            SYNTHETIC_TRAMPOLINE_RVA,
            SYNTHETIC_EXPORT_DIR_RVA,
        )
        struct.pack_into("<I", img, opt_off + 0x1C, dll_base & 0xFFFF_FFFF)
        struct.pack_into("<II", img, opt_off + 0x20, 0x1000, 0x200)
        struct.pack_into("<HHHHHH", img, opt_off + 0x28, 6, 0, 0, 0, 6, 0)
        struct.pack_into("<III", img, opt_off + 0x38, SYNTHETIC_DLL_IMAGE_SIZE, 0x400, 0)
        struct.pack_into("<HH", img, opt_off + 0x44, 3, 0)
        struct.pack_into("<IIII", img, opt_off + 0x48, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<II", img, opt_off + 0x58, 0, 16)
        struct.pack_into("<II", img, opt_off + 0x60, SYNTHETIC_EXPORT_DIR_RVA, export_dir_size)

    # 4. Section headers (.edata, .text)
    sec_off = opt_off + opt_size
    struct.pack_into(
        "<8sIIIIIIHHI",
        img,
        sec_off,
        b".edata\x00\x00",
        0x1000,
        SYNTHETIC_EXPORT_DIR_RVA,
        0x1000,
        SYNTHETIC_EXPORT_DIR_RVA,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    struct.pack_into(
        "<8sIIIIIIHHI",
        img,
        sec_off + 40,
        b".text\x00\x00\x00",
        code_size,
        SYNTHETIC_TRAMPOLINE_RVA,
        code_size,
        SYNTHETIC_TRAMPOLINE_RVA,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    return bytes(img)


def setup_windows_peb(
    uc: Uc,
    *,
    is_64: bool,
    map_range: Callable[[int, int], None],
    image_base: int | None = None,
    stack_base: int = 0,
    stack_top: int = 0,
    sample_name: str = "sample.exe",
    allocate_stub: Callable[[str], int | None] | None = None,
) -> WindowsPebLayout:
    """Map and populate Windows TEB, PEB, TLS, KUSER_SHARED_DATA, PEB_LDR_DATA, synthetic DLLs, and GDT."""
    region_base = PEB_BASE_64 if is_64 else PEB_BASE_32
    map_range(region_base, PEB_REGION_SIZE)
    uc.mem_write(region_base, b"\x00" * PEB_REGION_SIZE)

    teb_addr = region_base + 0x0000
    peb_addr = region_base + 0x1000
    ldr_addr = region_base + 0x2000
    str_cursor = region_base + 0x3000
    gdt_addr = region_base + 0x4000
    tls_addr = region_base + 0x5000

    if stack_base == 0 and stack_top == 0:
        eff_stack_base = DEFAULT_STACK_BASE_64 if is_64 else DEFAULT_STACK_BASE_32
        eff_stack_top = eff_stack_base + DEFAULT_STACK_SIZE
    elif stack_top == 0:
        eff_stack_base = stack_base
        eff_stack_top = stack_base + DEFAULT_STACK_SIZE
    elif stack_base == 0:
        eff_stack_top = stack_top
        eff_stack_base = max(0, stack_top - DEFAULT_STACK_SIZE)
    else:
        eff_stack_base = stack_base
        eff_stack_top = stack_top

    img_base = (
        image_base
        if image_base
        else (DEFAULT_IMAGE_BASE_64 if is_64 else DEFAULT_IMAGE_BASE_32)
    )
    ntdll_base = SYNTHETIC_NTDLL_BASE_64 if is_64 else SYNTHETIC_NTDLL_BASE_32
    kernel32_base = SYNTHETIC_KERNEL32_BASE_64 if is_64 else SYNTHETIC_KERNEL32_BASE_32
    bcrypt_base = SYNTHETIC_BCRYPT_BASE_64 if is_64 else SYNTHETIC_BCRYPT_BASE_32

    module_specs: list[ModuleSpec] = [
        (sample_name, f"C:\\{sample_name}", img_base, 0x10000),
        ("ntdll.dll", "C:\\Windows\\System32\\ntdll.dll", ntdll_base, SYNTHETIC_DLL_IMAGE_SIZE),
        (
            "kernel32.dll",
            "C:\\Windows\\System32\\kernel32.dll",
            kernel32_base,
            SYNTHETIC_DLL_IMAGE_SIZE,
        ),
        (
            "bcrypt.dll",
            "C:\\Windows\\System32\\bcrypt.dll",
            bcrypt_base,
            SYNTHETIC_DLL_IMAGE_SIZE,
        ),
    ]

    export_trampolines: dict[int, str] = {}
    for dll_name, dll_base, exports in (
        ("ntdll.dll", ntdll_base, NTDLL_EXPORTS),
        ("kernel32.dll", kernel32_base, KERNEL32_EXPORTS),
        ("bcrypt.dll", bcrypt_base, BCRYPT_EXPORTS),
    ):
        map_range(dll_base, SYNTHETIC_DLL_IMAGE_SIZE)
        dll_image = _build_synthetic_dll_image(
            dll_name,
            dll_base,
            exports,
            is_64=is_64,
            allocate_stub=allocate_stub,
        )
        uc.mem_write(dll_base, dll_image)
        for idx, api_name in enumerate(sorted(set(exports))):
            tramp_va = dll_base + SYNTHETIC_TRAMPOLINE_RVA + idx * SYNTHETIC_TRAMPOLINE_STRIDE
            export_trampolines[tramp_va] = f"{dll_name}!{api_name}"

    kuser_addr = _populate_kuser_shared_data(uc, map_range)

    if is_64:
        _populate_teb_peb_64(
            uc, teb_addr, peb_addr, ldr_addr, img_base, eff_stack_base, eff_stack_top, tls_addr
        )
        _populate_ldr_64(uc, ldr_addr, str_cursor, module_specs)
        _setup_gdt_segments_64(uc, gdt_addr, teb_addr)
    else:
        _populate_teb_peb_32(
            uc, teb_addr, peb_addr, ldr_addr, img_base, eff_stack_base, eff_stack_top, tls_addr
        )
        _populate_ldr_32(uc, ldr_addr, str_cursor, module_specs)
        _setup_gdt_segments_32(uc, gdt_addr, teb_addr)

    modules = {
        sample_name.lower(): img_base,
        "ntdll.dll": ntdll_base,
        "kernel32.dll": kernel32_base,
        "bcrypt.dll": bcrypt_base,
    }
    return WindowsPebLayout(
        is_64=is_64,
        teb_addr=teb_addr,
        peb_addr=peb_addr,
        ldr_addr=ldr_addr,
        image_base=img_base,
        modules=modules,
        tls_addr=tls_addr,
        kuser_shared_data_addr=kuser_addr,
        export_trampolines=export_trampolines,
    )


# ----------------------------------------------------------------------
# Windows PEB / loader / memory / anti-debug API stubs
# ----------------------------------------------------------------------


def _stub_lstrlen_a(eng: StubEngine, _uc: Uc) -> int:
    return len(eng.read_cstr(eng.read_arg(0)))


def _stub_lstrlen_w(eng: StubEngine, _uc: Uc) -> int:
    return eng.read_wstr_len(eng.read_arg(0))


def _stub_virtual_alloc(eng: StubEngine, _uc: Uc) -> int:
    _lp_addr = eng.read_arg(0)
    dw_size = eng.read_arg(1)
    aligned_size = ((max(1, dw_size) + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE
    return eng.alloc_heap(aligned_size, alignment=PAGE_SIZE, zero_fill=True)


def _stub_virtual_protect(eng: StubEngine, _uc: Uc) -> int:
    old_protect_ptr = eng.read_arg(3)
    if old_protect_ptr != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(old_protect_ptr, struct.pack("<I", 0x40))  # PAGE_EXECUTE_READWRITE
    return 1


def _stub_virtual_query(eng: StubEngine, _uc: Uc) -> int:
    lp_addr = eng.read_arg(0)
    lp_buf = eng.read_arg(1)
    dw_len = eng.read_arg(2)
    base_addr = lp_addr & ~(PAGE_SIZE - 1)
    alloc_base = (
        eng.peb_layout.image_base
        if eng.peb_layout is not None and base_addr >= eng.peb_layout.image_base
        else base_addr
    )
    mem_type = 0x1000000  # MEM_IMAGE
    if eng.is_64:
        mbi = struct.pack(
            "<QQIIQIIII",
            base_addr,
            alloc_base,
            0x40,  # AllocationProtect = PAGE_EXECUTE_READWRITE
            0,  # __alignment1
            0x10000,  # RegionSize
            0x1000,  # State = MEM_COMMIT
            0x40,  # Protect = PAGE_EXECUTE_READWRITE
            mem_type,  # Type = MEM_IMAGE
            0,  # __alignment2
        )
    else:
        mbi = struct.pack(
            "<IIIIIII",
            base_addr & 0xFFFFFFFF,
            alloc_base & 0xFFFFFFFF,
            0x40,
            0x10000,
            0x1000,
            0x40,
            mem_type,
        )
    if lp_buf != 0 and dw_len >= len(mbi):
        with contextlib.suppress(UcError):
            eng.write_mem(lp_buf, mbi)
        return len(mbi)
    return 0


def _stub_is_debugger_present(_eng: StubEngine, _uc: Uc) -> int:
    return 0


def _stub_check_remote_debugger_present(eng: StubEngine, _uc: Uc) -> int:
    out_ptr = eng.read_arg(1)
    if out_ptr != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(out_ptr, struct.pack("<I", 0))
    return 1


def _stub_load_library_a(eng: StubEngine, _uc: Uc) -> int:
    name_ptr = eng.read_arg(0)
    if name_ptr == 0:
        return 0
    name = eng.read_cstr(name_ptr).decode("utf-8", errors="replace")
    return eng.resolve_module_handle(name, default_ext=".dll", null_returns_image_base=False)


def _stub_load_library_w(eng: StubEngine, _uc: Uc) -> int:
    name_ptr = eng.read_arg(0)
    if name_ptr == 0:
        return 0
    name = eng.read_wstr(name_ptr)
    return eng.resolve_module_handle(name, default_ext=".dll", null_returns_image_base=False)


def _stub_get_module_handle_a(eng: StubEngine, _uc: Uc) -> int:
    name_ptr = eng.read_arg(0)
    if name_ptr == 0:
        return eng.resolve_module_handle(None, default_ext=".dll", null_returns_image_base=True)
    name = eng.read_cstr(name_ptr).decode("utf-8", errors="replace")
    return eng.resolve_module_handle(name, default_ext=".dll", null_returns_image_base=True)


def _stub_get_module_handle_w(eng: StubEngine, _uc: Uc) -> int:
    name_ptr = eng.read_arg(0)
    if name_ptr == 0:
        return eng.resolve_module_handle(None, default_ext=".dll", null_returns_image_base=True)
    name = eng.read_wstr(name_ptr)
    return eng.resolve_module_handle(name, default_ext=".dll", null_returns_image_base=True)


def _stub_get_proc_address(eng: StubEngine, _uc: Uc) -> int:
    _h_module = eng.read_arg(0)
    proc_arg = eng.read_arg(1)
    if proc_arg == 0:
        return 0
    if proc_arg < 0x10000:
        proc_name = f"ordinal_{proc_arg}"
    else:
        proc_name = eng.read_cstr(proc_arg).decode("utf-8", errors="replace").strip()
        if not proc_name:
            return 0
    slot = eng.allocate_dynamic_stub(proc_name)
    return slot if slot is not None else 0


def _stub_return_zero(_eng: StubEngine, _uc: Uc) -> int:
    return 0


def _stub_return_one(_eng: StubEngine, _uc: Uc) -> int:
    return 1


def _stub_get_current_process(eng: StubEngine, _uc: Uc) -> int:
    return 0xFFFF_FFFF_FFFF_FFFF if eng.is_64 else 0xFFFF_FFFF


def _stub_get_current_thread(eng: StubEngine, _uc: Uc) -> int:
    return 0xFFFF_FFFF_FFFF_FFFE if eng.is_64 else 0xFFFF_FFFE


def _stub_get_current_process_id(_eng: StubEngine, _uc: Uc) -> int:
    return 0x1337


def _stub_get_current_thread_id(_eng: StubEngine, _uc: Uc) -> int:
    return 0x1338


def _stub_get_thread_context(eng: StubEngine, _uc: Uc) -> int:
    lp_context = eng.read_arg(1)
    if lp_context != 0:
        if eng.is_64:
            # x64 CONTEXT: Dr0..Dr3, Dr6, Dr7 live at offsets 0x48..0x78 (48 bytes);
            # ContextFlags at 0x30 is left intact.
            with contextlib.suppress(UcError):
                eng.write_mem(lp_context + 0x48, b"\x00" * 0x30)
        else:
            # x86 CONTEXT: Dr0..Dr3, Dr6, Dr7 live at offsets 0x04..0x1C (24 bytes);
            # ContextFlags at 0x00 is left intact.
            with contextlib.suppress(UcError):
                eng.write_mem(lp_context + 0x04, b"\x00" * 0x18)
    return 1


def _stub_query_performance_counter(eng: StubEngine, _uc: Uc) -> int:
    out_ptr = eng.read_arg(0)
    counter = eng.next_qpc()
    if out_ptr != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(out_ptr, struct.pack("<Q", counter))
    return 1


def _stub_get_tick_count(eng: StubEngine, _uc: Uc) -> int:
    return eng.next_tick() & 0xFFFF_FFFF


def _stub_get_tick_count64(eng: StubEngine, _uc: Uc) -> int:
    return eng.next_tick()


def _stub_get_system_time_as_file_time(eng: StubEngine, _uc: Uc) -> int:
    out_ptr = eng.read_arg(0)
    if out_ptr != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(out_ptr, struct.pack("<Q", 133_800_000_000_000_000))
    return 0


STATUS_PORT_NOT_SET = 0xC0000353


def _stub_nt_query_information_process(eng: StubEngine, _uc: Uc) -> int:
    info_class = eng.read_arg(1) & 0xFFFFFFFF
    info_ptr = eng.read_arg(2)
    info_len = min(eng.read_arg(3), 0x10000)
    ret_len_ptr = eng.read_arg(4)

    # Anti-debug ProcessInformationClass semantics:
    # - 0x07 (ProcessDebugPort): 0 means no debugger attached, STATUS_SUCCESS.
    # - 0x1e (ProcessDebugObjectHandle): 0 + STATUS_PORT_NOT_SET (0xC0000353).
    # - 0x1f (ProcessDebugFlags): 1 means NoDebugInherit==FALSE (NOT debugged!), STATUS_SUCCESS.
    status = STATUS_SUCCESS
    if info_ptr != 0 and info_len > 0:
        with contextlib.suppress(UcError):
            eng.write_mem(info_ptr, b"\x00" * info_len)
            if info_class == 0x1F and info_len >= 4:
                eng.write_mem(info_ptr, struct.pack("<I", 1))
    if info_class == 0x1E:
        status = STATUS_PORT_NOT_SET
    if ret_len_ptr != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(ret_len_ptr, struct.pack("<I", info_len))
    return status


def _stub_create_thread(_eng: StubEngine, _uc: Uc) -> int:
    return 0x100


def _stub_get_process_heap(eng: StubEngine, _uc: Uc) -> int:
    return eng.heap_base


def _stub_heap_alloc(eng: StubEngine, _uc: Uc) -> int:
    dw_flags = eng.read_arg(1)
    dw_bytes = eng.read_arg(2)
    zero_fill = bool(dw_flags & 0x08)  # HEAP_ZERO_MEMORY
    return eng.alloc_heap(dw_bytes, alignment=16, zero_fill=zero_fill)


def _stub_exit_process(eng: StubEngine, uc: Uc) -> None:
    eng.stopped_by_stub = "ExitProcess"
    uc.emu_stop()
    return None


def _stub_rtl_zero_memory(eng: StubEngine, _uc: Uc) -> int:
    dst = eng.read_arg(0)
    length = min(eng.read_arg(1), 4 * 1024 * 1024)
    if dst != 0 and length > 0:
        with contextlib.suppress(UcError):
            eng.write_mem(dst, b"\x00" * length)
    return 0


def _stub_rtl_copy_memory(eng: StubEngine, uc: Uc) -> int:
    dst = eng.read_arg(0)
    src = eng.read_arg(1)
    length = min(eng.read_arg(2), 4 * 1024 * 1024)
    if dst != 0 and src != 0 and length > 0:
        with contextlib.suppress(UcError):
            eng.write_mem(dst, bytes(uc.mem_read(src, length)))
    return 0


# ----------------------------------------------------------------------
# Windows CNG BCrypt stubs backed by real Python hashlib / hmac state
# ----------------------------------------------------------------------


def _normalize_bcrypt_alg(raw_alg: str) -> str:
    return raw_alg.strip().upper().replace("-", "")


def _stub_bcrypt_open_algorithm_provider(eng: StubEngine, _uc: Uc) -> int:
    ph_alg = eng.read_arg(0)
    psz_alg_id = eng.read_arg(1)
    dw_flags = eng.read_arg(3) & 0xFFFF_FFFF
    alg_name = _normalize_bcrypt_alg(eng.read_wstr(psz_alg_id)) if psz_alg_id != 0 else "SHA256"
    if not alg_name:
        alg_name = "SHA256"
    handle = eng.alloc_bcrypt_alg_handle()
    eng.bcrypt_algs[handle] = {
        "alg": alg_name,
        "is_hmac": bool(dw_flags & BCRYPT_ALG_HANDLE_HMAC_FLAG),
    }
    if ph_alg != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(ph_alg, struct.pack(eng.ptr_fmt, handle))
    return STATUS_SUCCESS


def _stub_bcrypt_close_algorithm_provider(eng: StubEngine, _uc: Uc) -> int:
    h_alg = eng.read_arg(0)
    eng.bcrypt_algs.pop(h_alg, None)
    return STATUS_SUCCESS


def _stub_bcrypt_get_property(eng: StubEngine, _uc: Uc) -> int:
    h_obj = eng.read_arg(0)
    psz_prop = eng.read_arg(1)
    pb_output = eng.read_arg(2)
    cb_output = eng.read_arg(3) & 0xFFFF_FFFF
    pcb_result = eng.read_arg(4)

    obj = eng.bcrypt_algs.get(h_obj) or eng.bcrypt_hashes.get(h_obj)
    alg = str(obj["alg"]) if obj is not None else "SHA256"
    _, digest_len, block_len = _BCRYPT_HASH_ALGS.get(alg, ("sha256", 32, 64))
    prop = eng.read_wstr(psz_prop).strip() if psz_prop != 0 else ""

    if prop == "HashDigestLength":
        data = struct.pack("<I", digest_len)
    elif prop == "ObjectLength":
        data = struct.pack("<I", 0x200)
    elif prop == "BlockLength":
        data = struct.pack("<I", block_len)
    elif prop == "AlgorithmName":
        data = (alg + "\x00").encode("utf-16le")
    else:
        data = struct.pack("<I", 0)

    if pcb_result != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(pcb_result, struct.pack("<I", len(data)))

    if pb_output != 0:
        if cb_output < len(data):
            return STATUS_BUFFER_TOO_SMALL
        with contextlib.suppress(UcError):
            eng.write_mem(pb_output, data)

    return STATUS_SUCCESS


def _stub_bcrypt_set_property(_eng: StubEngine, _uc: Uc) -> int:
    return STATUS_SUCCESS


def _stub_bcrypt_create_hash(eng: StubEngine, uc: Uc) -> int:
    h_alg = eng.read_arg(0)
    ph_hash = eng.read_arg(1)

    alg_entry = eng.bcrypt_algs.get(h_alg)
    alg = str(alg_entry["alg"]) if alg_entry is not None else "SHA256"
    is_hmac = bool(alg_entry["is_hmac"]) if alg_entry is not None else False
    hashlib_name, digest_len, _ = _BCRYPT_HASH_ALGS.get(alg, ("sha256", 32, 64))

    hasher: object
    if is_hmac:
        pb_secret = 0
        cb_secret = 0
        with contextlib.suppress(UcError):
            pb_secret = eng.read_arg(4)
            cb_secret = eng.read_arg(5) & 0xFFFF_FFFF
        secret = b""
        if pb_secret != 0 and cb_secret > 0:
            with contextlib.suppress(UcError):
                secret = bytes(uc.mem_read(pb_secret, min(cb_secret, 0x10000)))
        hasher = hmac.new(secret, digestmod=hashlib_name)
    else:
        hasher = hashlib.new(hashlib_name)

    handle = eng.alloc_bcrypt_hash_handle()
    eng.bcrypt_hashes[handle] = {
        "alg": alg,
        "hashlib_name": hashlib_name,
        "digest_len": digest_len,
        "is_hmac": is_hmac,
        "hasher": hasher,
    }
    if ph_hash != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(ph_hash, struct.pack(eng.ptr_fmt, handle))
    return STATUS_SUCCESS


def _stub_bcrypt_hash_data(eng: StubEngine, uc: Uc) -> int:
    h_hash = eng.read_arg(0)
    pb_input = eng.read_arg(1)
    cb_input = eng.read_arg(2) & 0xFFFF_FFFF
    entry = eng.bcrypt_hashes.get(h_hash)
    if entry is None:
        return STATUS_INVALID_HANDLE
    if pb_input != 0 and cb_input > 0:
        chunk = bytes(uc.mem_read(pb_input, min(cb_input, 4 * 1024 * 1024)))
        entry["hasher"].update(chunk)
    return STATUS_SUCCESS


def _stub_bcrypt_finish_hash(eng: StubEngine, _uc: Uc) -> int:
    h_hash = eng.read_arg(0)
    pb_output = eng.read_arg(1)
    cb_output = eng.read_arg(2) & 0xFFFF_FFFF
    entry = eng.bcrypt_hashes.get(h_hash)
    if entry is None:
        return STATUS_INVALID_HANDLE
    digest: bytes = entry["hasher"].digest()
    if pb_output != 0 and cb_output > 0:
        eng.write_mem(pb_output, digest[:cb_output])
    return STATUS_SUCCESS


def _stub_bcrypt_destroy_hash(eng: StubEngine, _uc: Uc) -> int:
    h_hash = eng.read_arg(0)
    eng.bcrypt_hashes.pop(h_hash, None)
    return STATUS_SUCCESS


def _stub_bcrypt_gen_random(eng: StubEngine, _uc: Uc) -> int:
    pb_buffer = eng.read_arg(1)
    cb_buffer = eng.read_arg(2) & 0xFFFF_FFFF
    if pb_buffer != 0 and cb_buffer > 0:
        n = min(cb_buffer, 4 * 1024 * 1024)
        eng.write_mem(pb_buffer, eng.next_rng_bytes(n))
    return STATUS_SUCCESS


def _stub_nt_get_context_thread(eng: StubEngine, _uc: Uc) -> int:
    ctx_ptr = eng.read_arg(1)
    if ctx_ptr != 0:
        with contextlib.suppress(UcError):
            if eng.is_64:
                eng.write_mem(ctx_ptr + 0x48, b"\x00" * 0x30)  # DR0..DR7
            else:
                eng.write_mem(ctx_ptr + 0x04, b"\x00" * 0x18)
    return STATUS_SUCCESS


def _stub_rtl_pc_to_file_header(eng: StubEngine, _uc: Uc) -> int:
    base_out = eng.read_arg(1)
    img_base = eng.peb_layout.image_base if eng.peb_layout is not None else eng.image_base
    if base_out != 0:
        with contextlib.suppress(UcError):
            eng.write_mem(base_out, struct.pack(eng.ptr_fmt, img_base))
    return img_base


def _stub_fls_alloc(eng: StubEngine, _uc: Uc) -> int:
    idx = len(eng.fls_slots) + 1
    eng.fls_slots[idx] = 0
    return idx


def _stub_fls_get_value(eng: StubEngine, _uc: Uc) -> int:
    idx = eng.read_arg(0) & 0xFFFF_FFFF
    return eng.fls_slots.get(idx, 0)


def _stub_fls_set_value(eng: StubEngine, _uc: Uc) -> int:
    idx = eng.read_arg(0) & 0xFFFF_FFFF
    eng.fls_slots[idx] = eng.read_arg(1)
    return 1


def _stub_fls_free(eng: StubEngine, _uc: Uc) -> int:
    idx = eng.read_arg(0) & 0xFFFF_FFFF
    eng.fls_slots.pop(idx, None)
    return 1


def _stub_terminate(eng: StubEngine, uc: Uc) -> int:
    uc.emu_stop()
    return 0


WINAPI_STUBS: dict[str, StubHandler] = {
    "lstrlenA": _stub_lstrlen_a,
    "lstrlenW": _stub_lstrlen_w,
    "VirtualAlloc": _stub_virtual_alloc,
    "VirtualProtect": _stub_virtual_protect,
    "VirtualQuery": _stub_virtual_query,
    "VirtualFree": _stub_return_one,
    "IsDebuggerPresent": _stub_is_debugger_present,
    "CheckRemoteDebuggerPresent": _stub_check_remote_debugger_present,
    "GetCurrentProcess": _stub_get_current_process,
    "GetCurrentThread": _stub_get_current_thread,
    "GetCurrentProcessId": _stub_get_current_process_id,
    "GetCurrentThreadId": _stub_get_current_thread_id,
    "GetThreadContext": _stub_get_thread_context,
    "QueryPerformanceCounter": _stub_query_performance_counter,
    "GetTickCount": _stub_get_tick_count,
    "GetTickCount64": _stub_get_tick_count64,
    "GetSystemTimeAsFileTime": _stub_get_system_time_as_file_time,
    "SetUnhandledExceptionFilter": _stub_return_zero,
    "UnhandledExceptionFilter": _stub_return_zero,
    "GetLastError": _stub_return_zero,
    "SetLastError": _stub_return_zero,
    "Sleep": _stub_return_zero,
    "LoadLibraryA": _stub_load_library_a,
    "LoadLibraryW": _stub_load_library_w,
    "LoadLibraryExA": _stub_load_library_a,
    "LoadLibraryExW": _stub_load_library_w,
    "GetModuleHandleA": _stub_get_module_handle_a,
    "GetModuleHandleW": _stub_get_module_handle_w,
    "FreeLibrary": _stub_return_one,
    "CloseHandle": _stub_return_one,
    "GetProcAddress": _stub_get_proc_address,
    "NtSetInformationThread": _stub_return_zero,
    "NtQueryInformationProcess": _stub_nt_query_information_process,
    "NtGetContextThread": _stub_nt_get_context_thread,
    "NtContinue": _stub_return_zero,
    "NtClose": _stub_return_zero,
    "NtDelayExecution": _stub_return_zero,
    "RtlAddVectoredExceptionHandler": _stub_return_one,
    "RtlRemoveVectoredExceptionHandler": _stub_return_one,
    "RtlPcToFileHeader": _stub_rtl_pc_to_file_header,
    "RtlZeroMemory": _stub_rtl_zero_memory,
    "RtlCopyMemory": _stub_rtl_copy_memory,
    "CreateThread": _stub_create_thread,
    "GetProcessHeap": _stub_get_process_heap,
    "HeapAlloc": _stub_heap_alloc,
    "HeapFree": _stub_return_one,
    "FlsAlloc": _stub_fls_alloc,
    "FlsGetValue": _stub_fls_get_value,
    "FlsSetValue": _stub_fls_set_value,
    "FlsFree": _stub_fls_free,
    "RaiseException": _stub_terminate,
    "ExitProcess": _stub_exit_process,
    "TerminateProcess": _stub_terminate,
    "TerminateThread": _stub_return_one,
    # SRWLock / ConditionVariable synchronization no-ops
    "InitializeSRWLock": _stub_return_zero,
    "AcquireSRWLockExclusive": _stub_return_zero,
    "ReleaseSRWLockExclusive": _stub_return_zero,
    "AcquireSRWLockShared": _stub_return_zero,
    "ReleaseSRWLockShared": _stub_return_zero,
    "SleepConditionVariableSRW": _stub_return_one,
    "WakeAllConditionVariable": _stub_return_zero,
    "WakeConditionVariable": _stub_return_zero,
    # CNG BCrypt real Python hashlib / hmac stubs
    "BCryptOpenAlgorithmProvider": _stub_bcrypt_open_algorithm_provider,
    "BCryptCloseAlgorithmProvider": _stub_bcrypt_close_algorithm_provider,
    "BCryptGetProperty": _stub_bcrypt_get_property,
    "BCryptSetProperty": _stub_bcrypt_set_property,
    "BCryptCreateHash": _stub_bcrypt_create_hash,
    "BCryptHashData": _stub_bcrypt_hash_data,
    "BCryptFinishHash": _stub_bcrypt_finish_hash,
    "BCryptDestroyHash": _stub_bcrypt_destroy_hash,
    "BCryptGenRandom": _stub_bcrypt_gen_random,
}
