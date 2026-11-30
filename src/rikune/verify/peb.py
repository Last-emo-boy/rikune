"""Synthetic Windows TEB/PEB/LDR/GDT setup, module handle registry, and WinAPI stubs."""

from __future__ import annotations

import contextlib
import struct
from collections.abc import Callable
from dataclasses import dataclass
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
    UC_X86_REG_SS,
)

if TYPE_CHECKING:
    from rikune.verify.stubs import StubEngine, StubHandler

PAGE_SIZE = 0x1000

PEB_BASE_64 = 0x5FFD_0000_0000
PEB_BASE_32 = 0x5FD0_0000
PEB_REGION_SIZE = 0x5000  # TEB, PEB, PEB_LDR_DATA + entries, UTF-16LE strings, 32-bit GDT

DEFAULT_IMAGE_BASE_64 = 0x0000_0001_4000_0000
DEFAULT_IMAGE_BASE_32 = 0x0040_0000

SYNTHETIC_NTDLL_BASE_64 = 0x7FF0_0001_0000
SYNTHETIC_KERNEL32_BASE_64 = 0x7FF0_0002_0000
SYNTHETIC_DYNAMIC_MOD_BASE_64 = 0x7FF0_0003_0000

SYNTHETIC_NTDLL_BASE_32 = 0x7701_0000
SYNTHETIC_KERNEL32_BASE_32 = 0x7702_0000
SYNTHETIC_DYNAMIC_MOD_BASE_32 = 0x7703_0000
SYNTHETIC_MOD_STRIDE = 0x1_0000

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
        self.module_handles: dict[str, int] = {
            "sample.exe": self.image_base,
            "ntdll.dll": ntdll_base,
            "kernel32.dll": kernel32_base,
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


def _setup_gs_base_64(uc: Uc, teb_addr: int) -> None:
    """Point the x86_64 GS segment base register at the synthetic 64-bit TEB."""
    uc.reg_write(UC_X86_REG_GS_BASE, teb_addr)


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
) -> None:
    """Write 64-bit Windows TEB and PEB fields."""
    uc.mem_write(teb_addr + 0x08, struct.pack("<Q", stack_top))
    uc.mem_write(teb_addr + 0x10, struct.pack("<Q", stack_base))
    uc.mem_write(teb_addr + 0x30, struct.pack("<Q", teb_addr))
    uc.mem_write(teb_addr + 0x40, struct.pack("<Q", 0x1000))
    uc.mem_write(teb_addr + 0x48, struct.pack("<Q", 0x1004))
    uc.mem_write(teb_addr + 0x60, struct.pack("<Q", peb_addr))

    uc.mem_write(peb_addr + 0x02, b"\x00")  # BeingDebugged = 0
    uc.mem_write(peb_addr + 0x10, struct.pack("<Q", img_base))
    uc.mem_write(peb_addr + 0x18, struct.pack("<Q", ldr_addr))
    uc.mem_write(peb_addr + 0x68, struct.pack("<I", 0))  # NtGlobalFlag = 0
    uc.mem_write(peb_addr + 0xBC, struct.pack("<I", 0))  # Win64 NtGlobalFlag = 0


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
) -> None:
    """Write 32-bit Windows TEB and PEB fields."""
    mask32 = 0xFFFF_FFFF
    uc.mem_write(teb_addr + 0x00, struct.pack("<I", mask32))
    uc.mem_write(teb_addr + 0x04, struct.pack("<I", stack_top & mask32))
    uc.mem_write(teb_addr + 0x08, struct.pack("<I", stack_base & mask32))
    uc.mem_write(teb_addr + 0x18, struct.pack("<I", teb_addr & mask32))
    uc.mem_write(teb_addr + 0x20, struct.pack("<I", 0x1000))
    uc.mem_write(teb_addr + 0x24, struct.pack("<I", 0x1004))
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


def setup_windows_peb(
    uc: Uc,
    *,
    is_64: bool,
    map_range: Callable[[int, int], None],
    image_base: int | None = None,
    stack_base: int = 0,
    stack_top: int = 0,
    sample_name: str = "sample.exe",
) -> WindowsPebLayout:
    """Map and populate a minimal Windows TEB, PEB, PEB_LDR_DATA, and segment base."""
    region_base = PEB_BASE_64 if is_64 else PEB_BASE_32
    map_range(region_base, PEB_REGION_SIZE)
    uc.mem_write(region_base, b"\x00" * PEB_REGION_SIZE)

    teb_addr = region_base + 0x0000
    peb_addr = region_base + 0x1000
    ldr_addr = region_base + 0x2000
    str_cursor = region_base + 0x3000
    gdt_addr = region_base + 0x4000

    img_base = (
        image_base
        if image_base
        else (DEFAULT_IMAGE_BASE_64 if is_64 else DEFAULT_IMAGE_BASE_32)
    )
    ntdll_base = SYNTHETIC_NTDLL_BASE_64 if is_64 else SYNTHETIC_NTDLL_BASE_32
    kernel32_base = SYNTHETIC_KERNEL32_BASE_64 if is_64 else SYNTHETIC_KERNEL32_BASE_32

    module_specs: list[ModuleSpec] = [
        (sample_name, f"C:\\{sample_name}", img_base, 0x10000),
        ("ntdll.dll", "C:\\Windows\\System32\\ntdll.dll", ntdll_base, 0x200000),
        ("kernel32.dll", "C:\\Windows\\System32\\kernel32.dll", kernel32_base, 0x100000),
    ]

    if is_64:
        _populate_teb_peb_64(uc, teb_addr, peb_addr, ldr_addr, img_base, stack_base, stack_top)
        _populate_ldr_64(uc, ldr_addr, str_cursor, module_specs)
        _setup_gs_base_64(uc, teb_addr)
    else:
        _populate_teb_peb_32(uc, teb_addr, peb_addr, ldr_addr, img_base, stack_base, stack_top)
        _populate_ldr_32(uc, ldr_addr, str_cursor, module_specs)
        _setup_gdt_segments_32(uc, gdt_addr, teb_addr)

    modules = {
        sample_name.lower(): img_base,
        "ntdll.dll": ntdll_base,
        "kernel32.dll": kernel32_base,
    }
    return WindowsPebLayout(
        is_64=is_64,
        teb_addr=teb_addr,
        peb_addr=peb_addr,
        ldr_addr=ldr_addr,
        image_base=img_base,
        modules=modules,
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


def _stub_virtual_protect(eng: StubEngine, uc: Uc) -> int:
    old_protect_ptr = eng.read_arg(3)
    if old_protect_ptr != 0:
        with contextlib.suppress(UcError):
            uc.mem_write(old_protect_ptr, struct.pack("<I", 0x40))  # PAGE_EXECUTE_READWRITE
    return 1


def _stub_is_debugger_present(_eng: StubEngine, _uc: Uc) -> int:
    return 0


def _stub_check_remote_debugger_present(eng: StubEngine, uc: Uc) -> int:
    out_ptr = eng.read_arg(1)
    if out_ptr != 0:
        with contextlib.suppress(UcError):
            uc.mem_write(out_ptr, struct.pack("<I", 0))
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


def _stub_get_thread_context(eng: StubEngine, uc: Uc) -> int:
    lp_context = eng.read_arg(1)
    if lp_context != 0:
        if eng.is_64:
            # x64 CONTEXT: Dr0..Dr3, Dr6, Dr7 live at offsets 0x48..0x78 (48 bytes);
            # ContextFlags at 0x30 is left intact.
            with contextlib.suppress(UcError):
                uc.mem_write(lp_context + 0x48, b"\x00" * 0x30)
        else:
            # x86 CONTEXT: Dr0..Dr3, Dr6, Dr7 live at offsets 0x04..0x1C (24 bytes);
            # ContextFlags at 0x00 is left intact.
            with contextlib.suppress(UcError):
                uc.mem_write(lp_context + 0x04, b"\x00" * 0x18)
    return 1


def _stub_query_performance_counter(eng: StubEngine, uc: Uc) -> int:
    out_ptr = eng.read_arg(0)
    counter = eng.next_qpc()
    if out_ptr != 0:
        with contextlib.suppress(UcError):
            uc.mem_write(out_ptr, struct.pack("<Q", counter))
    return 1


def _stub_get_tick_count(eng: StubEngine, _uc: Uc) -> int:
    return eng.next_tick() & 0xFFFF_FFFF


def _stub_get_tick_count64(eng: StubEngine, _uc: Uc) -> int:
    return eng.next_tick()


def _stub_get_system_time_as_file_time(eng: StubEngine, uc: Uc) -> int:
    out_ptr = eng.read_arg(0)
    if out_ptr != 0:
        with contextlib.suppress(UcError):
            uc.mem_write(out_ptr, struct.pack("<Q", 133_800_000_000_000_000))
    return 0


WINAPI_STUBS: dict[str, StubHandler] = {
    "lstrlenA": _stub_lstrlen_a,
    "lstrlenW": _stub_lstrlen_w,
    "VirtualAlloc": _stub_virtual_alloc,
    "VirtualProtect": _stub_virtual_protect,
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
}
