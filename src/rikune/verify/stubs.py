"""Decoupled libc & WinAPI import stub engine for Unicorn micro-emulation."""

from __future__ import annotations

import hashlib
import re
import struct
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import lief
from unicorn import UC_HOOK_CODE, Uc, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_SP,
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

from rikune.core.models import BinaryMetadata
from rikune.verify.peb import (
    BCRYPT_EXPORTS,
    DEFAULT_IMAGE_BASE_32,
    DEFAULT_IMAGE_BASE_64,
    KERNEL32_EXPORTS,
    KUSER_SHARED_DATA_ADDR,
    NTDLL_EXPORTS,
    PAGE_SIZE,
    PEB_BASE_32,
    PEB_BASE_64,
    PEB_REGION_SIZE,
    SYNTHETIC_BCRYPT_BASE_32,
    SYNTHETIC_BCRYPT_BASE_64,
    SYNTHETIC_DLL_IMAGE_SIZE,
    SYNTHETIC_DYNAMIC_MOD_BASE_32,
    SYNTHETIC_DYNAMIC_MOD_BASE_64,
    SYNTHETIC_KERNEL32_BASE_32,
    SYNTHETIC_KERNEL32_BASE_64,
    SYNTHETIC_MOD_STRIDE,
    SYNTHETIC_NTDLL_BASE_32,
    SYNTHETIC_NTDLL_BASE_64,
    SYNTHETIC_TRAMPOLINE_RVA,
    SYNTHETIC_TRAMPOLINE_STRIDE,
    WINAPI_STUBS,
    SyntheticModuleRegistry,
    WindowsPebLayout,
    setup_windows_peb,
)

STUB_BASE_64 = 0x5FFE_0000_0000
STUB_BASE_32 = 0x5FE0_0000
STUB_SLOT_SIZE = 32
STUB_CODE_SIZE = 0x8000  # 1024 stub slots (32B each, NOP-padded, zero 0xCC)
STUB_DATA_SIZE = 0x1000  # Synthetic imported globals (canary, stdout/stderr/stdin)

MAX_STR_LEN = 65536
MAX_MEM_OP = 4 * 1024 * 1024

_STDCALL_SUFFIX_RE = re.compile(r"@\d+$")
_DOLLAR_SUFFIX_RE = re.compile(r"\$[A-Za-z0-9_]+$")
_ATOI_RE = re.compile(r"^[ \t\n\r\v\f]*([+-]?\d+)")

_SPECIAL_SYMBOL_ALIASES: dict[str, str] = {
    alias: canonical
    for canonical, aliases in (
        ("__stack_chk_fail", ("___stack_chk_fail", "__stack_chk_fail", "_stack_chk_fail", "stack_chk_fail")),
        ("__stack_chk_guard", ("___stack_chk_guard", "__stack_chk_guard", "_stack_chk_guard", "stack_chk_guard")),
        ("stdout", ("___stdoutp", "__stdoutp", "_stdout", "stdout")),
        ("stderr", ("___stderrp", "__stderrp", "_stderr", "stderr")),
        ("stdin", ("___stdinp", "__stdinp", "_stdin", "stdin")),
        ("memcpy", ("___memcpy_chk", "__memcpy_chk", "_memcpy_chk", "memcpy_chk")),
        ("memmove", ("___memmove_chk", "__memmove_chk", "_memmove_chk", "memmove_chk")),
        ("memset", ("___memset_chk", "__memset_chk", "_memset_chk", "memset_chk")),
        ("bzero", ("___bzero", "__bzero", "_bzero", "bzero")),
        ("strcpy", ("___strcpy_chk", "__strcpy_chk", "_strcpy_chk", "strcpy_chk")),
        ("strncpy", ("___strncpy_chk", "__strncpy_chk", "_strncpy_chk", "strncpy_chk")),
        ("strcat", ("___strcat_chk", "__strcat_chk", "_strcat_chk", "strcat_chk")),
        ("printf", ("__printf_chk", "___printf_chk", "printf")),
        ("fprintf", ("__fprintf_chk", "___fprintf_chk", "fprintf")),
        ("sprintf", ("__sprintf_chk", "___sprintf_chk", "sprintf")),
        ("snprintf", ("__snprintf_chk", "___snprintf_chk", "snprintf")),
        ("vprintf", ("__vprintf_chk", "vprintf")),
        ("vfprintf", ("__vfprintf_chk", "vfprintf")),
        (
            "operator new",
            (
                "_Znwm",
                "__Znwm",
                "_Znwj",
                "__Znwj",
                "_Znam",
                "__Znam",
                "_Znaj",
                "__Znaj",
                "??2@YAPEAX_K@Z",
                "??2@YAPAXI@Z",
                "??_U@YAPEAX_K@Z",
                "??_U@YAPAXI@Z",
                "operator new",
                "operator new[]",
            ),
        ),
        (
            "operator delete",
            (
                "_ZdlPv",
                "__ZdlPv",
                "_ZdlPvm",
                "__ZdlPvm",
                "_ZdaPv",
                "__ZdaPv",
                "_ZdaPvm",
                "__ZdaPvm",
                "??3@YAXPEAX@Z",
                "??3@YAXPEAX_K@Z",
                "??3@YAXPAX@Z",
                "??_V@YAXPEAX@Z",
                "??_V@YAXPEAX_K@Z",
                "??_V@YAXPAX@Z",
                "operator delete",
                "operator delete[]",
            ),
        ),
    )
    for alias in aliases
}

_DATA_SYMBOLS = frozenset({"__stack_chk_guard", "stdout", "stderr", "stdin"})

_WIN64_ARG_REGS = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
_SYSV64_ARG_REGS = (
    UC_X86_REG_RDI,
    UC_X86_REG_RSI,
    UC_X86_REG_RDX,
    UC_X86_REG_RCX,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
)
_ARM64_ARG_REGS = (
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
)

@dataclass(slots=True)
class StubContext:
    """Architecture-independent context passed to custom Unicorn API stub callbacks."""

    uc: Any
    arch: str
    symbol: str
    stub_engine: StubEngine

    def read_arg(self, index: int) -> int:
        return self.stub_engine.read_arg(index)

    def read_cstr(self, addr: int, max_len: int = 512) -> str:
        return self.stub_engine.read_cstr(addr, max_len=max_len).decode(
            "utf-8", errors="replace"
        )

    def read_bytes(self, addr: int, length: int) -> bytes:
        if addr == 0 or length <= 0:
            return b""
        return bytes(self.uc.mem_read(addr, min(length, MAX_MEM_OP)))

    def write_bytes(self, addr: int, data: bytes) -> None:
        if addr == 0 or not data:
            return
        self.stub_engine.write_mem(addr, data)

    def alloc_heap(self, size: int) -> int:
        return self.stub_engine.alloc_heap(size)


StubHandler = Callable[["StubEngine", Uc], int | None]
CustomStubHandler = Callable[[StubContext], int | None]


@dataclass(slots=True)
class StubSlot:
    address: int
    canonical_name: str
    raw_name: str
    handler: StubHandler
    implemented: bool = True


def _as_str(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")
    return value.rstrip("\x00")


def normalize_symbol_name(name: str) -> str:
    """Normalize ELF, PE, Mach-O, and disassembler import names to canonical stub keys."""
    s = name.strip().rstrip("\x00")
    if not s:
        return ""

    # Strip common disassembler / import thunk prefixes.
    for prefix in ("sym.imp.", "sym.", "imp.", "plt.", "j_", "__imp_", "_imp_"):
        if s.startswith(prefix):
            s = s[len(prefix) :]

    # MSVC C++ mangled names begin with '?' and embed '@' delimiters; do not strip '@'.
    if not s.startswith("?"):
        # Strip ELF symbol versioning (@@GLIBC_2.2.5 / @GLIBC_2.2.5) and @plt.
        if "@@" in s:
            s = s.split("@@", 1)[0]
        if s.endswith("@plt"):
            s = s[:-4]
        if "@" in s:
            s = _STDCALL_SUFFIX_RE.sub("", s) if _STDCALL_SUFFIX_RE.search(s) else s.split("@", 1)[0]

        # Strip Mach-O variant suffixes (e.g. _fwrite$UNIX2003).
        s = _DOLLAR_SUFFIX_RE.sub("", s)

    if s in _SPECIAL_SYMBOL_ALIASES:
        return _SPECIAL_SYMBOL_ALIASES[s]

    # Strip a single leading Mach-O / cdecl underscore for standard symbols.
    if s.startswith("_") and not s.startswith("__"):
        stripped = s[1:]
        if stripped in _SPECIAL_SYMBOL_ALIASES:
            return _SPECIAL_SYMBOL_ALIASES[stripped]
        return stripped

    return s


def _make_ret_slot(arch: str) -> bytes:
    a = arch.lower()
    if a in ("arm64", "aarch64"):
        # ret; nop; nop; nop
        return struct.pack("<IIII", 0xD65F03C0, 0xD503201F, 0xD503201F, 0xD503201F)
    # x86 / x86_64: ret; nop * 15
    return b"\xc3" + b"\x90" * (STUB_SLOT_SIZE - 1)


class StubEngine:
    """Manages stub trap pages, GOT/IAT patching, ABI argument decoding, and Python handlers."""

    def __init__(
        self,
        uc: Uc,
        *,
        arch: str,
        calling_convention: str,
        is_64: bool,
        heap_cursor: int,
        heap_end: int,
        map_range: Callable[[int, int], None],
        image_base: int | None = None,
        on_mem_write: Callable[[int, int], None] | None = None,
    ) -> None:
        self.uc = uc
        self.arch = arch.lower()
        self.calling_convention = calling_convention.lower()
        self.is_64 = is_64
        self.ptr_size = 8 if is_64 else 4
        self.ptr_fmt = "<Q" if is_64 else "<I"
        self.reg_mask = 0xFFFF_FFFF_FFFF_FFFF if is_64 else 0xFFFF_FFFF

        self.stub_base = STUB_BASE_64 if is_64 else STUB_BASE_32
        self.stub_code_end = self.stub_base + STUB_CODE_SIZE
        self.stub_data_base = self.stub_code_end
        self._map_range = map_range
        self.on_mem_write = on_mem_write

        self._modules = SyntheticModuleRegistry(is_64=is_64, image_base=image_base)
        self.image_base = self._modules.image_base
        self._module_handles = self._modules.module_handles
        self._handle_to_module = self._modules.handle_to_module
        self.peb_layout: WindowsPebLayout | None = None

        # Bump allocator lives inside the isolated Unicorn heap after caller-allocated args.
        self.heap_cursor = (heap_cursor + 0xF) & ~0xF
        self.heap_base = self.heap_cursor
        self.heap_end = heap_end

        self._handlers: dict[str, StubHandler] = dict(_BUILTIN_STUBS)
        self._custom_stubs: dict[str, CustomStubHandler] = {}
        self._slots_by_name: dict[str, StubSlot] = {}
        self._slots_by_addr: dict[int, StubSlot] = {}
        self._next_slot_index = 0
        self._data_addrs: dict[str, int] = {}
        self._hook_installed = False

        self.stdout = bytearray()
        self.calls: list[dict[str, Any]] = []
        self.total_calls = 0
        self._unimplemented_called: set[str] = set()
        self.patched_imports: dict[str, int] = {}
        self.resolved_procs: dict[str, int] = {}
        self.stopped_by_stub: str | None = None
        self.last_error: str | None = None
        self._qpc_counter = 1_000_000
        self._tick_counter = 10_000

        # Instance-scoped Windows CNG BCrypt state.
        self.bcrypt_algs: dict[int, dict[str, Any]] = {}
        self.bcrypt_hashes: dict[int, dict[str, Any]] = {}
        self.fls_slots: dict[int, int] = {}
        self._next_bcrypt_alg_handle = 0xBC01_0001
        self._next_bcrypt_hash_handle = 0xBC02_0001
        self._rng_counter = 0

        self._init_pages()

    def write_mem(self, addr: int, data: bytes) -> None:
        """Write bytes to Unicorn memory and invoke `on_mem_write` when configured."""
        if not data:
            return
        self.uc.mem_write(addr, data)
        if self.on_mem_write is not None:
            self.on_mem_write(addr, len(data))

    def alloc_bcrypt_alg_handle(self) -> int:
        handle = self._next_bcrypt_alg_handle
        self._next_bcrypt_alg_handle += 1
        return handle

    def alloc_bcrypt_hash_handle(self) -> int:
        handle = self._next_bcrypt_hash_handle
        self._next_bcrypt_hash_handle += 1
        return handle

    def next_rng_bytes(self, length: int) -> bytes:
        """Generate deterministic pseudo-random bytes for BCryptGenRandom."""
        out = bytearray()
        while len(out) < length:
            self._rng_counter += 1
            block = hashlib.sha256(
                b"rikune-bcrypt-rng:" + struct.pack("<Q", self._rng_counter)
            ).digest()
            out.extend(block)
        return bytes(out[:length])

    def summary_payload(self, max_calls: int = 200) -> dict[str, Any]:
        """Return a bounded JSON-safe summary of recorded stub calls and unimplemented symbols."""
        limit = max(0, max_calls)
        total = max(self.total_calls, len(self.calls))
        unimplemented = set(self._unimplemented_called)
        for entry in self.calls:
            if entry.get("implemented") is False:
                sym = entry.get("symbol")
                if isinstance(sym, str) and sym:
                    unimplemented.add(sym)
        return {
            "count": total,
            "calls": self.calls[:limit],
            "truncated": total > limit,
            "unimplemented_symbols": sorted(unimplemented),
        }

    def resolve_address_to_symbol(self, addr: int) -> str | None:
        """Map a stub slot address or synthetic DLL export trampoline back to its symbol name."""
        slot = self._slots_by_addr.get(addr)
        if slot is not None:
            return slot.canonical_name

        if self.stub_base <= addr < self.stub_code_end:
            aligned = self.stub_base + ((addr - self.stub_base) // STUB_SLOT_SIZE) * STUB_SLOT_SIZE
            aligned_slot = self._slots_by_addr.get(aligned)
            if aligned_slot is not None:
                return aligned_slot.canonical_name

        if self.peb_layout is not None:
            exact = self.peb_layout.export_trampolines.get(addr)
            if exact is not None:
                return exact

        dll_tables: tuple[tuple[str, int, tuple[str, ...]], ...] = (
            (
                "ntdll.dll",
                SYNTHETIC_NTDLL_BASE_64 if self.is_64 else SYNTHETIC_NTDLL_BASE_32,
                NTDLL_EXPORTS,
            ),
            (
                "kernel32.dll",
                SYNTHETIC_KERNEL32_BASE_64 if self.is_64 else SYNTHETIC_KERNEL32_BASE_32,
                KERNEL32_EXPORTS,
            ),
            (
                "bcrypt.dll",
                SYNTHETIC_BCRYPT_BASE_64 if self.is_64 else SYNTHETIC_BCRYPT_BASE_32,
                BCRYPT_EXPORTS,
            ),
        )
        for dll_name, dll_base, exports in dll_tables:
            tramp_start = dll_base + SYNTHETIC_TRAMPOLINE_RVA
            tramp_end = tramp_start + len(exports) * SYNTHETIC_TRAMPOLINE_STRIDE
            if tramp_start <= addr < tramp_end:
                idx = (addr - tramp_start) // SYNTHETIC_TRAMPOLINE_STRIDE
                return f"{dll_name}!{exports[idx]}"

        return None

    def next_qpc(self, step: int = 1000) -> int:
        """Return a monotonically increasing 64-bit performance counter value."""
        self._qpc_counter += step
        return self._qpc_counter

    def next_tick(self, step: int = 15) -> int:
        """Return a monotonically increasing millisecond tick count."""
        self._tick_counter += step
        return self._tick_counter

    def setup_peb(
        self,
        *,
        image_base: int | None = None,
        stack_base: int = 0,
        stack_top: int = 0,
        sample_name: str = "sample.exe",
    ) -> WindowsPebLayout | None:
        """Map synthetic Windows TEB/PEB structures for x86 / x86_64 and sync module handles."""
        if self.arch not in ("x86_64", "amd64", "x64", "x86", "i386", "ia32"):
            return None
        layout = setup_windows_peb(
            self.uc,
            is_64=self.is_64,
            map_range=self._map_range,
            image_base=image_base if image_base is not None else self.image_base,
            stack_base=stack_base,
            stack_top=stack_top,
            sample_name=sample_name,
            allocate_stub=self.allocate_dynamic_stub,
        )
        self.peb_layout = layout
        self._modules.sync_layout(layout)
        self.image_base = self._modules.image_base
        return layout

    def is_stub_address(self, addr: int) -> bool:
        """Return True if `addr` lies in the StubEngine trap region or a hooked import stub."""
        return addr in self._slots_by_addr or (self.stub_base <= addr < self.stub_code_end)

    def resolve_module_handle(
        self,
        raw_name: str | None,
        *,
        default_ext: str | None = ".dll",
        null_returns_image_base: bool = False,
    ) -> int:
        """Return a deterministic synthetic module handle matching PEB entries or a fresh slot."""
        return self._modules.resolve(
            raw_name,
            default_ext=default_ext,
            null_returns_image_base=null_returns_image_base,
        )

    def _commit_slot(
        self,
        canonical: str,
        raw_name: str,
        handler: StubHandler,
        *,
        implemented: bool = True,
    ) -> int | None:
        slot_addr = self.stub_base + self._next_slot_index * STUB_SLOT_SIZE
        if slot_addr + STUB_SLOT_SIZE > self.stub_code_end:
            return None
        self._next_slot_index += 1
        self.uc.mem_write(slot_addr, _make_ret_slot(self.arch))
        slot = StubSlot(
            address=slot_addr,
            canonical_name=canonical,
            raw_name=raw_name,
            handler=handler,
            implemented=implemented,
        )
        self._slots_by_name[canonical] = slot
        self._slots_by_addr[slot_addr] = slot
        self._ensure_hook()
        return slot_addr

    def allocate_dynamic_stub(self, raw_name: str, *, default_return: int = 0) -> int | None:
        """Allocate or reuse an executable stub slot, falling back to a safe logging stub."""
        known = self.allocate_stub_slot(raw_name)
        if known is not None:
            self.resolved_procs[normalize_symbol_name(raw_name) or raw_name] = known
            return known

        canonical = normalize_symbol_name(raw_name) or raw_name.strip()
        if not canonical:
            return None

        existing = self._slots_by_name.get(canonical)
        if existing is not None:
            self.resolved_procs[canonical] = existing.address
            return existing.address

        slot_addr = self._commit_slot(
            canonical,
            raw_name,
            lambda _eng, _uc: default_return,
            implemented=False,
        )
        if slot_addr is not None:
            self.resolved_procs[canonical] = slot_addr
        return slot_addr

    def _init_pages(self) -> None:
        self._map_range(self.stub_base, STUB_CODE_SIZE + STUB_DATA_SIZE)
        # Pre-populate synthetic imported data globals on the stub data page:
        #   +0x000: __stack_chk_guard variable (holds canary value)
        #   +0x010: stdout variable (holds FILE* pointer -> +0x100)
        #   +0x020: stderr variable (holds FILE* pointer -> +0x200)
        #   +0x030: stdin  variable (holds FILE* pointer -> +0x300)
        canary = 0xDEADBEEF_CAFEBABE if self.is_64 else 0xDEADBEEF
        guard_addr = self.stub_data_base + 0x000
        stdout_var = self.stub_data_base + 0x010
        stderr_var = self.stub_data_base + 0x020
        stdin_var = self.stub_data_base + 0x030

        self.uc.mem_write(guard_addr, struct.pack(self.ptr_fmt, canary))
        self.uc.mem_write(stdout_var, struct.pack(self.ptr_fmt, self.stub_data_base + 0x100))
        self.uc.mem_write(stderr_var, struct.pack(self.ptr_fmt, self.stub_data_base + 0x200))
        self.uc.mem_write(stdin_var, struct.pack(self.ptr_fmt, self.stub_data_base + 0x300))

        self._data_addrs = {
            "__stack_chk_guard": guard_addr,
            "stdout": stdout_var,
            "stderr": stderr_var,
            "stdin": stdin_var,
        }

    @property
    def call_log(self) -> list[dict[str, Any]]:
        """Alias for ``self.calls`` exposing recorded stub invocations."""
        return self.calls

    def register_stub(self, name: str, handler: StubHandler) -> None:
        """Register or override a Python stub handler by canonical symbol name."""
        canonical = normalize_symbol_name(name) or name
        self._handlers[canonical] = handler

    def register_custom_stub(self, symbol: str, handler: CustomStubHandler) -> None:
        """Register or override a custom API stub receiving a ``StubContext``."""
        canonical = normalize_symbol_name(symbol) or symbol.strip()
        if not canonical:
            raise ValueError("Custom stub symbol name must be non-empty")
        if not callable(handler):
            raise TypeError(f"Custom stub handler for '{symbol}' must be callable")
        self._custom_stubs[canonical] = handler
        existing = self._slots_by_name.get(canonical)
        if existing is not None:
            existing.implemented = True

    def register_custom_stubs(self, mapping: Mapping[str, Any]) -> int:
        """Register custom API stubs from a ``PluginRegistry.apply_stubs`` dict or flat mapping."""
        if not isinstance(mapping, Mapping):
            return 0
        count = 0
        api_stubs = mapping.get("api_stubs")
        if isinstance(api_stubs, Mapping):
            for sym, fn in api_stubs.items():
                if isinstance(sym, str) and callable(fn):
                    self.register_custom_stub(sym, fn)
                    count += 1
        for key, value in mapping.items():
            if key == "api_stubs":
                continue
            if isinstance(key, str) and callable(value):
                self.register_custom_stub(key, value)
                count += 1
        return count

    def allocate_stub_slot(self, raw_name: str) -> int | None:
        """Allocate (or reuse) a trap slot for a known or custom-registered stub symbol."""
        canonical = normalize_symbol_name(raw_name)
        if not canonical:
            return None
        has_custom = canonical in self._custom_stubs
        handler = self._handlers.get(canonical)
        if not has_custom and handler is None:
            return None
        existing = self._slots_by_name.get(canonical)
        if existing is not None:
            if has_custom:
                existing.implemented = True
            return existing.address
        effective_handler: StubHandler = handler if handler is not None else (lambda _eng, _uc: 0)
        return self._commit_slot(canonical, raw_name, effective_handler, implemented=True)

    def _ensure_hook(self) -> None:
        if self._hook_installed:
            return
        self.uc.hook_add(
            UC_HOOK_CODE,
            self._on_stub_code,
            begin=self.stub_base,
            end=self.stub_code_end - 1,
        )
        self._hook_installed = True

    def _patch_pointer_slot(
        self,
        slot_addr: int,
        raw_name: str,
        *,
        allow_fallback: bool = False,
    ) -> bool:
        canonical = normalize_symbol_name(raw_name)
        if not canonical or slot_addr <= 0:
            return False

        target_addr: int | None = None
        if canonical in _DATA_SYMBOLS:
            target_addr = self._data_addrs.get(canonical)
        else:
            target_addr = self.allocate_stub_slot(raw_name)
            if target_addr is None and allow_fallback:
                target_addr = self.allocate_dynamic_stub(raw_name, default_return=0)

        if target_addr is None:
            return False

        try:
            self.uc.mem_write(slot_addr, struct.pack(self.ptr_fmt, target_addr))
        except UcError:
            return False

        self.patched_imports[raw_name] = target_addr
        return True

    def install_binary_imports(self, parsed: Any, metadata: BinaryMetadata) -> int:
        """Resolve and patch GOT / IAT / Mach-O symbol pointers for a loaded binary."""
        patched_slots: set[int] = set()
        patched_symbols: set[str] = set()

        if isinstance(parsed, lief.MachO.Binary):
            self._install_macho(parsed, patched_slots, patched_symbols)
        elif isinstance(parsed, lief.ELF.Binary):
            self._install_elf(parsed, patched_slots, patched_symbols)
        elif isinstance(parsed, lief.PE.Binary):
            self._install_pe(parsed, patched_slots, patched_symbols)

        # Fallback: patch any import entries with explicit addresses in BinaryMetadata.
        is_pe = metadata.file_format == "pe" or isinstance(parsed, lief.PE.Binary)
        for imp in metadata.imports:
            if not imp.address:
                continue
            addr = int(imp.address)
            if is_pe and metadata.image_base and addr < metadata.image_base:
                addr = metadata.image_base + addr
            if addr not in patched_slots and self._patch_pointer_slot(
                addr, imp.name, allow_fallback=is_pe
            ):
                patched_slots.add(addr)
                patched_symbols.add(normalize_symbol_name(imp.name))

        return len(patched_slots)

    def _install_macho(
        self,
        binary: lief.MachO.Binary,
        patched_slots: set[int],
        patched_symbols: set[str],
    ) -> None:
        # 1. Primary: LIEF unified bindings (covers dyld_chained_fixups AND classic dyld_info).
        for bind in binary.bindings:
            sym = getattr(bind, "symbol", None)
            addr = int(getattr(bind, "address", 0) or 0)
            if sym is None or addr == 0:
                continue
            raw_name = _as_str(getattr(sym, "name", ""))
            if addr not in patched_slots and self._patch_pointer_slot(addr, raw_name):
                patched_slots.add(addr)
                patched_symbols.add(normalize_symbol_name(raw_name))

        # 2. Supplement: indirect symbol table entries for pointer sections (__got, __la_symbol_ptr, ...).
        if not binary.has_dynamic_symbol_command:
            return
        dsc = binary.dynamic_symbol_command
        if dsc is None:
            return
        indirect = list(dsc.indirect_symbols)
        if not indirect:
            return

        ptr_section_names = {"__got", "__la_symbol_ptr", "__nl_symbol_ptr", "__auth_got", "__auth_ptr"}
        ptr_types = {
            lief.MachO.Section.TYPE.NON_LAZY_SYMBOL_POINTERS,
            lief.MachO.Section.TYPE.LAZY_SYMBOL_POINTERS,
        }

        for sec in binary.sections:
            sec_name = _as_str(sec.name)
            if sec.type in ptr_types or sec_name in ptr_section_names:
                start_idx = int(sec.reserved1)
                count = int(sec.size) // self.ptr_size
                for i in range(count):
                    idx = start_idx + i
                    if idx >= len(indirect):
                        break
                    raw_name = _as_str(indirect[idx].name)
                    slot_addr = int(sec.virtual_address) + i * self.ptr_size
                    if slot_addr not in patched_slots and self._patch_pointer_slot(slot_addr, raw_name):
                        patched_slots.add(slot_addr)
                        patched_symbols.add(normalize_symbol_name(raw_name))

        # 3. Handle ARM64e __auth_stubs (PAC braa instructions not supported in plain ARM64 Unicorn)
        #    or __stubs entries that had no backing GOT/lazy pointer slot.
        for sec in binary.sections:
            sec_name = _as_str(sec.name)
            if sec.type != lief.MachO.Section.TYPE.SYMBOL_STUBS and sec_name not in ("__stubs", "__auth_stubs"):
                continue
            entry_size = int(sec.reserved2)
            if entry_size <= 0:
                continue
            is_auth_stub = sec_name == "__auth_stubs"
            start_idx = int(sec.reserved1)
            count = int(sec.size) // entry_size
            hooked_any = False
            for i in range(count):
                idx = start_idx + i
                if idx >= len(indirect):
                    break
                raw_name = _as_str(indirect[idx].name)
                canonical = normalize_symbol_name(raw_name)
                if not is_auth_stub and canonical in patched_symbols:
                    continue
                has_custom = canonical in self._custom_stubs
                handler = self._handlers.get(canonical)
                if not has_custom and handler is None:
                    continue
                effective_handler: StubHandler = (
                    handler if handler is not None else (lambda _eng, _uc: 0)
                )
                stub_addr = int(sec.virtual_address) + i * entry_size
                try:
                    self.uc.mem_write(stub_addr, _make_ret_slot(self.arch)[:entry_size])
                except UcError:
                    continue
                self._slots_by_addr[stub_addr] = StubSlot(
                    stub_addr, canonical, raw_name, effective_handler
                )
                self.patched_imports[raw_name] = stub_addr
                patched_slots.add(stub_addr)
                patched_symbols.add(canonical)
                hooked_any = True
            if hooked_any and sec.size > 0:
                sec_start = int(sec.virtual_address)
                self.uc.hook_add(UC_HOOK_CODE, self._on_stub_code, begin=sec_start, end=sec_start + int(sec.size) - 1)

    def _install_elf(
        self,
        binary: lief.ELF.Binary,
        patched_slots: set[int],
        patched_symbols: set[str],
    ) -> None:
        all_relocs = list(binary.pltgot_relocations) + list(binary.dynamic_relocations)
        for reloc in all_relocs:
            if not reloc.has_symbol or reloc.symbol is None:
                continue
            slot_addr = int(reloc.address)
            if slot_addr == 0 or slot_addr in patched_slots:
                continue
            raw_name = _as_str(reloc.symbol.name)
            if not raw_name:
                continue
            canonical = normalize_symbol_name(raw_name)
            reloc_type = str(reloc.type).upper()
            if "COPY" in reloc_type and canonical in _DATA_SYMBOLS:
                # COPY relocation: storage IS slot_addr itself; write fake FILE* / canary directly.
                fake_val = self._data_addrs[canonical]
                try:
                    raw_val = bytes(self.uc.mem_read(fake_val, self.ptr_size))
                    self.uc.mem_write(slot_addr, raw_val)
                    patched_slots.add(slot_addr)
                    patched_symbols.add(canonical)
                except UcError:
                    pass
                continue
            # For PLT/GOT function slots (not data COPY relocs), mount a safe zero-returning
            # fallback stub so unimplemented libc calls never jump through GOT 0x0 into ELF headers.
            is_func_reloc = "JUMP_SLOT" in reloc_type or "GLOB_DAT" in reloc_type
            if self._patch_pointer_slot(
                slot_addr,
                raw_name,
                allow_fallback=is_func_reloc and canonical not in _DATA_SYMBOLS,
            ):
                patched_slots.add(slot_addr)
                patched_symbols.add(canonical)

    def _install_pe(
        self,
        binary: lief.PE.Binary,
        patched_slots: set[int],
        patched_symbols: set[str],
    ) -> None:
        imagebase = int(binary.optional_header.imagebase)
        import_lists: list[Any] = list(binary.imports)
        if getattr(binary, "has_delay_imports", False):
            import_lists.extend(binary.delay_imports)

        for imp in import_lists:
            dll_name = _as_str(getattr(imp, "name", ""))
            delay_iat_base = int(getattr(imp, "iat", 0) or 0)
            for idx, entry in enumerate(imp.entries):
                raw_name = _as_str(getattr(entry, "name", ""))
                if not raw_name and getattr(entry, "is_ordinal", False):
                    ordinal = int(getattr(entry, "ordinal", 0) or 0)
                    if ordinal:
                        prefix = f"{dll_name}!" if dll_name else ""
                        raw_name = f"{prefix}ordinal_{ordinal}"
                if not raw_name:
                    continue
                iat_addr = int(getattr(entry, "iat_address", 0) or 0)
                if iat_addr == 0 and delay_iat_base != 0:
                    iat_addr = delay_iat_base + idx * self.ptr_size
                if iat_addr == 0:
                    continue
                slot_addr = iat_addr if iat_addr >= imagebase else imagebase + iat_addr
                if slot_addr not in patched_slots and self._patch_pointer_slot(
                    slot_addr, raw_name, allow_fallback=True
                ):
                    patched_slots.add(slot_addr)
                    patched_symbols.add(normalize_symbol_name(raw_name) or raw_name)

    # ------------------------------------------------------------------
    # ABI helpers
    # ------------------------------------------------------------------

    def read_arg(self, index: int) -> int:
        """Read the `index`-th integer/pointer argument according to the active ABI."""
        if self.arch in ("x86_64", "amd64", "x64"):
            regs = _WIN64_ARG_REGS if self.calling_convention == "win64" else _SYSV64_ARG_REGS
            if index < len(regs):
                return int(self.uc.reg_read(regs[index]))
            rsp = int(self.uc.reg_read(UC_X86_REG_RSP))
            base_off = 0x28 if self.calling_convention == "win64" else 8
            off = base_off + (index - len(regs)) * 8
            return int(struct.unpack("<Q", bytes(self.uc.mem_read(rsp + off, 8)))[0])

        if self.arch in ("arm64", "aarch64"):
            if index < len(_ARM64_ARG_REGS):
                return int(self.uc.reg_read(_ARM64_ARG_REGS[index]))
            sp = int(self.uc.reg_read(UC_ARM64_REG_SP))
            off = (index - len(_ARM64_ARG_REGS)) * 8
            return int(struct.unpack("<Q", bytes(self.uc.mem_read(sp + off, 8)))[0])

        if self.arch in ("x86", "i386", "ia32"):
            esp = int(self.uc.reg_read(UC_X86_REG_ESP))
            return int(struct.unpack("<I", bytes(self.uc.mem_read(esp + 4 + index * 4, 4)))[0])

        raise ValueError(f"Unsupported stub ABI architecture: {self.arch}")

    def write_return(self, value: int) -> None:
        masked = value & self.reg_mask
        if self.arch in ("x86_64", "amd64", "x64"):
            self.uc.reg_write(UC_X86_REG_RAX, masked)
        elif self.arch in ("x86", "i386", "ia32"):
            self.uc.reg_write(UC_X86_REG_EAX, masked)
        elif self.arch in ("arm64", "aarch64"):
            self.uc.reg_write(UC_ARM64_REG_X0, masked)

    # ------------------------------------------------------------------
    # Safe memory & heap helpers
    # ------------------------------------------------------------------

    def read_cstr(self, addr: int, max_len: int = MAX_STR_LEN) -> bytes:
        """Read a NUL-terminated C string safely without crossing into unmapped pages."""
        if addr == 0 or max_len <= 0:
            return b""
        out = bytearray()
        cur = addr
        limit = min(max_len, MAX_STR_LEN)
        while len(out) < limit:
            page_rem = PAGE_SIZE - (cur & (PAGE_SIZE - 1))
            chunk_sz = min(64, page_rem, limit - len(out))
            chunk = bytes(self.uc.mem_read(cur, chunk_sz))
            nul = chunk.find(b"\x00")
            if nul != -1:
                out.extend(chunk[:nul])
                break
            out.extend(chunk)
            cur += chunk_sz
        return bytes(out)

    def _read_wstr_bytes(self, addr: int, max_chars: int = MAX_STR_LEN) -> bytes:
        if addr == 0 or max_chars <= 0:
            return b""
        out = bytearray()
        cur = addr
        for _ in range(min(max_chars, MAX_STR_LEN)):
            raw = bytes(self.uc.mem_read(cur, 2))
            if raw == b"\x00\x00":
                break
            out.extend(raw)
            cur += 2
        return bytes(out)

    def read_wstr_len(self, addr: int, max_chars: int = MAX_STR_LEN) -> int:
        """Return the number of UTF-16LE code units before the NUL terminator."""
        return len(self._read_wstr_bytes(addr, max_chars)) // 2

    def read_wstr(self, addr: int, max_chars: int = MAX_STR_LEN) -> str:
        """Read a NUL-terminated UTF-16LE wide string safely from Unicorn memory."""
        return self._read_wstr_bytes(addr, max_chars).decode("utf-16le", errors="replace")

    def alloc_heap(self, size: int, *, alignment: int = 16, zero_fill: bool = False) -> int:
        """Bump-allocate inside the isolated Unicorn heap; returns 0 on exhaustion."""
        alloc_sz = max(1, min(size, MAX_MEM_OP))
        aligned_start = (self.heap_cursor + (alignment - 1)) & ~(alignment - 1)
        aligned_end = (aligned_start + alloc_sz + 15) & ~15
        if aligned_end > self.heap_end:
            return 0
        if zero_fill:
            self.uc.mem_write(aligned_start, b"\x00" * alloc_sz)
        self.heap_cursor = aligned_end
        return aligned_start

    # ------------------------------------------------------------------
    # Hook dispatcher
    # ------------------------------------------------------------------

    def _on_stub_code(self, emu: Uc, address: int, _size: int, _user: Any) -> None:
        slot = self._slots_by_addr.get(int(address))
        if slot is None:
            return
        try:
            custom_handler = self._custom_stubs.get(slot.canonical_name)
            if custom_handler is not None:
                ctx = StubContext(
                    uc=emu,
                    arch=self.arch,
                    symbol=slot.canonical_name,
                    stub_engine=self,
                )
                raw_ret = custom_handler(ctx)
                custom_ret = 0 if raw_ret is None else int(raw_ret)
                self.write_return(custom_ret)
                self.total_calls += 1
                if len(self.calls) < 512:
                    self.calls.append(
                        {
                            "symbol": slot.canonical_name,
                            "raw_symbol": slot.raw_name,
                            "address": int(address),
                            "return_value": custom_ret & self.reg_mask,
                            "implemented": True,
                            "custom_stub": True,
                        }
                    )
                return

            ret_val = slot.handler(self, emu)
            if ret_val is not None:
                self.write_return(ret_val)
            self.total_calls += 1
            if not slot.implemented:
                self._unimplemented_called.add(slot.canonical_name)
            if len(self.calls) < 512:
                self.calls.append(
                    {
                        "symbol": slot.canonical_name,
                        "raw_symbol": slot.raw_name,
                        "address": int(address),
                        "return_value": (ret_val & self.reg_mask) if ret_val is not None else None,
                        "implemented": slot.implemented,
                    }
                )
        except UcError as exc:
            self.last_error = f"Stub '{slot.canonical_name}' memory error: {exc}"
            emu.emu_stop()


# ----------------------------------------------------------------------
# Built-in libc & WinAPI stub implementations
# ----------------------------------------------------------------------


def _cmp_bytes(s1: bytes, s2: bytes) -> int:
    for b1, b2 in zip(s1, s2, strict=False):
        if b1 != b2:
            return b1 - b2
    if len(s1) == len(s2):
        return 0
    return s1[len(s2)] if len(s1) > len(s2) else -s2[len(s1)]


def _stub_strlen(eng: StubEngine, _uc: Uc) -> int:
    return len(eng.read_cstr(eng.read_arg(0)))


def _stub_strnlen(eng: StubEngine, _uc: Uc) -> int:
    return len(eng.read_cstr(eng.read_arg(0), max_len=eng.read_arg(1)))


def _stub_strcmp(eng: StubEngine, _uc: Uc) -> int:
    return _cmp_bytes(eng.read_cstr(eng.read_arg(0)), eng.read_cstr(eng.read_arg(1)))


def _stub_strncmp(eng: StubEngine, _uc: Uc) -> int:
    s1_ptr, s2_ptr, n = eng.read_arg(0), eng.read_arg(1), eng.read_arg(2)
    if n == 0:
        return 0
    return _cmp_bytes(eng.read_cstr(s1_ptr, max_len=n), eng.read_cstr(s2_ptr, max_len=n))


def _stub_memcpy(eng: StubEngine, uc: Uc) -> int:
    dst, src, n = eng.read_arg(0), eng.read_arg(1), min(eng.read_arg(2), MAX_MEM_OP)
    if n > 0:
        eng.write_mem(dst, bytes(uc.mem_read(src, n)))
    return dst


def _stub_memmove(eng: StubEngine, uc: Uc) -> int:
    return _stub_memcpy(eng, uc)


def _stub_memset(eng: StubEngine, _uc: Uc) -> int:
    dst, c, n = eng.read_arg(0), eng.read_arg(1) & 0xFF, min(eng.read_arg(2), MAX_MEM_OP)
    if n > 0:
        eng.write_mem(dst, bytes([c]) * n)
    return dst


def _stub_bzero(eng: StubEngine, _uc: Uc) -> int:
    dst, n = eng.read_arg(0), min(eng.read_arg(1), MAX_MEM_OP)
    if n > 0:
        eng.write_mem(dst, b"\x00" * n)
    return 0


def _stub_memcmp(eng: StubEngine, uc: Uc) -> int:
    s1_ptr, s2_ptr, n = eng.read_arg(0), eng.read_arg(1), min(eng.read_arg(2), MAX_MEM_OP)
    if n == 0:
        return 0
    return _cmp_bytes(bytes(uc.mem_read(s1_ptr, n)), bytes(uc.mem_read(s2_ptr, n)))


def _stub_memchr(eng: StubEngine, uc: Uc) -> int:
    s_ptr = eng.read_arg(0)
    target = eng.read_arg(1) & 0xFF
    n = min(eng.read_arg(2), MAX_MEM_OP)
    if s_ptr == 0 or n == 0:
        return 0
    buf = bytes(uc.mem_read(s_ptr, n))
    idx = buf.find(target)
    return (s_ptr + idx) if idx != -1 else 0


def _stub_strchr(eng: StubEngine, _uc: Uc) -> int:
    s_ptr = eng.read_arg(0)
    target = eng.read_arg(1) & 0xFF
    if s_ptr == 0:
        return 0
    data = eng.read_cstr(s_ptr)
    if target == 0:
        return s_ptr + len(data)
    idx = data.find(target)
    return (s_ptr + idx) if idx != -1 else 0


def _stub_strrchr(eng: StubEngine, _uc: Uc) -> int:
    s_ptr = eng.read_arg(0)
    target = eng.read_arg(1) & 0xFF
    if s_ptr == 0:
        return 0
    data = eng.read_cstr(s_ptr)
    if target == 0:
        return s_ptr + len(data)
    idx = data.rfind(target)
    return (s_ptr + idx) if idx != -1 else 0


def _stub_wcschr(eng: StubEngine, _uc: Uc) -> int:
    s_ptr = eng.read_arg(0)
    target = eng.read_arg(1) & 0xFFFF
    if s_ptr == 0:
        return 0
    raw = eng._read_wstr_bytes(s_ptr)
    if target == 0:
        return s_ptr + len(raw)
    for offset in range(0, len(raw), 2):
        if struct.unpack_from("<H", raw, offset)[0] == target:
            return s_ptr + offset
    return 0


def _stub_wcslen(eng: StubEngine, _uc: Uc) -> int:
    return eng.read_wstr_len(eng.read_arg(0))


def _stub_strcpy(eng: StubEngine, _uc: Uc) -> int:
    dst = eng.read_arg(0)
    src = eng.read_arg(1)
    if dst == 0 or src == 0:
        return dst
    data = eng.read_cstr(src)
    eng.write_mem(dst, data + b"\x00")
    return dst


def _stub_strncpy(eng: StubEngine, _uc: Uc) -> int:
    dst = eng.read_arg(0)
    src = eng.read_arg(1)
    n = min(eng.read_arg(2), MAX_MEM_OP)
    if dst == 0 or src == 0 or n == 0:
        return dst
    data = eng.read_cstr(src, max_len=n)
    out = data + b"\x00" * (n - len(data))
    eng.write_mem(dst, out)
    return dst


def _stub_strcat(eng: StubEngine, _uc: Uc) -> int:
    dst = eng.read_arg(0)
    src = eng.read_arg(1)
    if dst == 0 or src == 0:
        return dst
    dst_len = len(eng.read_cstr(dst))
    src_data = eng.read_cstr(src)
    eng.write_mem(dst + dst_len, src_data + b"\x00")
    return dst


def _stub_atoi(eng: StubEngine, _uc: Uc) -> int:
    s_ptr = eng.read_arg(0)
    if s_ptr == 0:
        return 0
    raw = eng.read_cstr(s_ptr, max_len=128).decode("ascii", errors="ignore")
    match = _ATOI_RE.match(raw)
    if not match:
        return 0
    try:
        return int(match.group(1), 10)
    except ValueError:
        return 0


def _stub_malloc(eng: StubEngine, _uc: Uc) -> int:
    return eng.alloc_heap(eng.read_arg(0), alignment=16, zero_fill=False)


def _stub_calloc(eng: StubEngine, _uc: Uc) -> int:
    total = eng.read_arg(0) * eng.read_arg(1)
    return 0 if total > MAX_MEM_OP else eng.alloc_heap(total, alignment=16, zero_fill=True)


def _stub_free(_eng: StubEngine, _uc: Uc) -> int:
    return 0


def _stub_fwrite(eng: StubEngine, uc: Uc) -> int:
    ptr, size, nmemb = eng.read_arg(0), eng.read_arg(1), eng.read_arg(2)
    total = size * nmemb
    if ptr == 0 or total == 0:
        return 0
    eng.stdout.extend(bytes(uc.mem_read(ptr, min(total, MAX_MEM_OP))))
    return nmemb


def _stub_fputc(eng: StubEngine, _uc: Uc) -> int:
    ch = eng.read_arg(0) & 0xFF
    eng.stdout.append(ch)
    return ch


def _stub_puts(eng: StubEngine, _uc: Uc) -> int:
    data = eng.read_cstr(eng.read_arg(0))
    eng.stdout.extend(data)
    eng.stdout.append(0x0A)
    return len(data) + 1


def _stub_fputs(eng: StubEngine, _uc: Uc) -> int:
    data = eng.read_cstr(eng.read_arg(0))
    eng.stdout.extend(data)
    return len(data)


def _stub_dlopen(eng: StubEngine, _uc: Uc) -> int:
    name_ptr = eng.read_arg(0)
    name = None if name_ptr == 0 else eng.read_cstr(name_ptr).decode("utf-8", errors="replace")
    return eng.resolve_module_handle(name, default_ext=None, null_returns_image_base=True)


def _stub_dlsym(eng: StubEngine, _uc: Uc) -> int:
    _handle, sym_ptr = eng.read_arg(0), eng.read_arg(1)
    if sym_ptr == 0:
        return 0
    proc_name = eng.read_cstr(sym_ptr).decode("utf-8", errors="replace").strip()
    if not proc_name:
        return 0
    return eng.allocate_dynamic_stub(proc_name) or 0


def _stub_stop(name: str) -> StubHandler:
    def _handler(eng: StubEngine, uc: Uc) -> None:
        eng.stopped_by_stub = name
        uc.emu_stop()

    return _handler


def _stub_printf_like(engine: StubEngine, _uc: Uc) -> int:
    """Capture format string for printf/__printf_chk/fprintf/__fprintf_chk without faulting."""
    # For __printf_chk(flag, fmt, ...): arg0 is small int flag (0/1/2), arg1 is fmt ptr.
    a0 = engine.read_arg(0)
    a1 = engine.read_arg(1)
    a2 = engine.read_arg(2)
    fmt_ptr = a0
    if a0 <= 4 and a1 > 0x100:
        fmt_ptr = a1
    elif a1 <= 4 and a2 > 0x100:
        fmt_ptr = a2
    if fmt_ptr > 0x100:
        raw = engine.read_cstr(fmt_ptr, max_len=256)
        if raw:
            engine.stdout.extend(raw)
            return len(raw)
    return 0


_BUILTIN_STUBS: dict[str, StubHandler] = {
    "strlen": _stub_strlen,
    "strnlen": _stub_strnlen,
    "strcmp": _stub_strcmp,
    "strncmp": _stub_strncmp,
    "memcpy": _stub_memcpy,
    "memmove": _stub_memmove,
    "memset": _stub_memset,
    "bzero": _stub_bzero,
    "memcmp": _stub_memcmp,
    "memchr": _stub_memchr,
    "strchr": _stub_strchr,
    "strrchr": _stub_strrchr,
    "wcschr": _stub_wcschr,
    "wcslen": _stub_wcslen,
    "strcpy": _stub_strcpy,
    "strncpy": _stub_strncpy,
    "strcat": _stub_strcat,
    "atoi": _stub_atoi,
    "malloc": _stub_malloc,
    "calloc": _stub_calloc,
    "free": _stub_free,
    "operator new": _stub_malloc,
    "operator delete": _stub_free,
    "fwrite": _stub_fwrite,
    "fputc": _stub_fputc,
    "putchar": _stub_fputc,
    "puts": _stub_puts,
    "fputs": _stub_fputs,
    "printf": _stub_printf_like,
    "fprintf": _stub_printf_like,
    "sprintf": _stub_printf_like,
    "snprintf": _stub_printf_like,
    "vprintf": _stub_printf_like,
    "vfprintf": _stub_printf_like,
    "dlopen": _stub_dlopen,
    "dlsym": _stub_dlsym,
    "__stack_chk_fail": _stub_stop("__stack_chk_fail"),
    "abort": _stub_stop("abort"),
    "exit": _stub_stop("exit"),
    "_exit": _stub_stop("_exit"),
    **WINAPI_STUBS,
}

__all__ = [
    "BCRYPT_EXPORTS",
    "DEFAULT_IMAGE_BASE_32",
    "DEFAULT_IMAGE_BASE_64",
    "KERNEL32_EXPORTS",
    "KUSER_SHARED_DATA_ADDR",
    "NTDLL_EXPORTS",
    "PAGE_SIZE",
    "PEB_BASE_32",
    "PEB_BASE_64",
    "PEB_REGION_SIZE",
    "STUB_BASE_32",
    "STUB_BASE_64",
    "STUB_CODE_SIZE",
    "STUB_DATA_SIZE",
    "STUB_SLOT_SIZE",
    "SYNTHETIC_BCRYPT_BASE_32",
    "SYNTHETIC_BCRYPT_BASE_64",
    "SYNTHETIC_DLL_IMAGE_SIZE",
    "SYNTHETIC_DYNAMIC_MOD_BASE_32",
    "SYNTHETIC_DYNAMIC_MOD_BASE_64",
    "SYNTHETIC_KERNEL32_BASE_32",
    "SYNTHETIC_KERNEL32_BASE_64",
    "SYNTHETIC_MOD_STRIDE",
    "SYNTHETIC_NTDLL_BASE_32",
    "SYNTHETIC_NTDLL_BASE_64",
    "CustomStubHandler",
    "StubContext",
    "StubEngine",
    "StubHandler",
    "StubSlot",
    "WindowsPebLayout",
    "normalize_symbol_name",
    "setup_windows_peb",
]
