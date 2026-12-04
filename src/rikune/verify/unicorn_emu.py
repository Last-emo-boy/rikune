"""Unicorn-powered function-level micro-emulation for verified decryption & logic testing."""

from __future__ import annotations

import contextlib
import re
import struct
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import lief
from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_ARCH_MIPS,
    CS_ARCH_X86,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    CS_MODE_BIG_ENDIAN,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_MIPS32,
    Cs,
)
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ARCH_MIPS,
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_HOOK_MEM_INVALID,
    UC_HOOK_MEM_WRITE,
    UC_MEM_FETCH_PROT,
    UC_MEM_FETCH_UNMAPPED,
    UC_MEM_READ_PROT,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_PROT,
    UC_MEM_WRITE_UNMAPPED,
    UC_MODE_32,
    UC_MODE_64,
    UC_MODE_ARM,
    UC_MODE_BIG_ENDIAN,
    UC_MODE_LITTLE_ENDIAN,
    UC_MODE_MIPS32,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_FP,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X9,
    UC_ARM64_REG_X10,
    UC_ARM64_REG_X11,
    UC_ARM64_REG_X12,
    UC_ARM64_REG_X13,
    UC_ARM64_REG_X14,
    UC_ARM64_REG_X15,
    UC_ARM64_REG_X16,
    UC_ARM64_REG_X17,
    UC_ARM64_REG_X18,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
    UC_ARM64_REG_X25,
    UC_ARM64_REG_X26,
    UC_ARM64_REG_X27,
    UC_ARM64_REG_X28,
    UC_ARM64_REG_X29,
)
from unicorn.arm_const import (
    UC_ARM_REG_FP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)
from unicorn.mips_const import (
    UC_MIPS_REG_A0,
    UC_MIPS_REG_A1,
    UC_MIPS_REG_A2,
    UC_MIPS_REG_A3,
    UC_MIPS_REG_FP,
    UC_MIPS_REG_GP,
    UC_MIPS_REG_PC,
    UC_MIPS_REG_RA,
    UC_MIPS_REG_S0,
    UC_MIPS_REG_S1,
    UC_MIPS_REG_SP,
    UC_MIPS_REG_T9,
    UC_MIPS_REG_V0,
    UC_MIPS_REG_V1,
)
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from rikune.core.models import BinaryMetadata, EmulationMemoryWrite, EmulationResult
from rikune.verify.peb import (
    INIT_THREAD_EPOCH_DEFAULT,
    PEB_BASE_32,
    SYNTHETIC_BCRYPT_BASE_32,
    SYNTHETIC_KERNEL32_BASE_32,
    SYNTHETIC_NTDLL_BASE_32,
    setup_windows_peb,
)
from rikune.verify.platform_stubs import (
    RISCV_ABI_ARG_REGS,
    RISCV_LINUX_SYSCALLS,
    RISCV_PC_REG,
    RISCV_RA_REG,
    RISCV_REG_MAP,
    RISCV_RET_REG,
    RISCV_SP_REG,
    ObjCMsgSendStub,
    WinApiStubRecorder,
    build_win32_peb_layout,
    get_riscv_arch_descriptor,
    is_riscv_available,
)
from rikune.verify.stubs import StubEngine, StubHandler
from rikune.verify.syscall import LinuxSyscallEngine

PAGE_SIZE = 0x1000
SMC_MAX_DUMP_SIZE = 65536
MAX_READ_MEMORY_SIZE = 1024 * 1024  # 1 MiB per read_memory label
MAX_RECOVERED_IAT_ENTRIES = 512
_REG_ADDR_EXPR_RE = re.compile(
    r"^@([A-Za-z][A-Za-z0-9_]*)\s*(?:([+-])\s*(0[xX][0-9a-fA-F]+|\d+))?$"
)
STACK_BASE = 0x7FFF_0000_0000
STACK_SIZE = 0x40_000  # 256 KiB
HEAP_BASE = 0x6000_0000_0000
HEAP_SIZE = 0x100_000  # 1 MiB
SENTINEL_BASE = 0x5FFF_0000_0000

STACK_BASE_32 = 0x7FF0_0000
HEAP_BASE_32 = 0x6000_0000
SENTINEL_BASE_32 = 0x5FF0_0000

_MEM_ACCESS_NAMES: dict[int, str] = {
    UC_MEM_READ_UNMAPPED: "READ_UNMAPPED",
    UC_MEM_WRITE_UNMAPPED: "WRITE_UNMAPPED",
    UC_MEM_FETCH_UNMAPPED: "FETCH_UNMAPPED",
    UC_MEM_READ_PROT: "READ_PROT",
    UC_MEM_WRITE_PROT: "WRITE_PROT",
    UC_MEM_FETCH_PROT: "FETCH_PROT",
}

X64_REG_MAP: dict[str, int] = {
    "rax": UC_X86_REG_RAX,
    "rbx": UC_X86_REG_RBX,
    "rcx": UC_X86_REG_RCX,
    "rdx": UC_X86_REG_RDX,
    "rsi": UC_X86_REG_RSI,
    "rdi": UC_X86_REG_RDI,
    "rbp": UC_X86_REG_RBP,
    "rsp": UC_X86_REG_RSP,
    "r8": UC_X86_REG_R8,
    "r9": UC_X86_REG_R9,
    "r10": UC_X86_REG_R10,
    "r11": UC_X86_REG_R11,
    "r12": UC_X86_REG_R12,
    "r13": UC_X86_REG_R13,
    "r14": UC_X86_REG_R14,
    "r15": UC_X86_REG_R15,
    "rip": UC_X86_REG_RIP,
}

X86_REG_MAP: dict[str, int] = {
    "eax": UC_X86_REG_EAX,
    "ebx": UC_X86_REG_EBX,
    "ecx": UC_X86_REG_ECX,
    "edx": UC_X86_REG_EDX,
    "esi": UC_X86_REG_ESI,
    "edi": UC_X86_REG_EDI,
    "ebp": UC_X86_REG_EBP,
    "esp": UC_X86_REG_ESP,
    "eip": UC_X86_REG_EIP,
}

ARM64_REG_MAP: dict[str, int] = {
    "x0": UC_ARM64_REG_X0,
    "x1": UC_ARM64_REG_X1,
    "x2": UC_ARM64_REG_X2,
    "x3": UC_ARM64_REG_X3,
    "x4": UC_ARM64_REG_X4,
    "x5": UC_ARM64_REG_X5,
    "x6": UC_ARM64_REG_X6,
    "x7": UC_ARM64_REG_X7,
    "sp": UC_ARM64_REG_SP,
    "lr": UC_ARM64_REG_LR,
    "pc": UC_ARM64_REG_PC,
}

_ARM64_FULL_REG_MAP: dict[str, int] = {
    **ARM64_REG_MAP,
    "x8": UC_ARM64_REG_X8,
    "x9": UC_ARM64_REG_X9,
    "x10": UC_ARM64_REG_X10,
    "x11": UC_ARM64_REG_X11,
    "x12": UC_ARM64_REG_X12,
    "x13": UC_ARM64_REG_X13,
    "x14": UC_ARM64_REG_X14,
    "x15": UC_ARM64_REG_X15,
    "x16": UC_ARM64_REG_X16,
    "x17": UC_ARM64_REG_X17,
    "x18": UC_ARM64_REG_X18,
    "x19": UC_ARM64_REG_X19,
    "x20": UC_ARM64_REG_X20,
    "x21": UC_ARM64_REG_X21,
    "x22": UC_ARM64_REG_X22,
    "x23": UC_ARM64_REG_X23,
    "x24": UC_ARM64_REG_X24,
    "x25": UC_ARM64_REG_X25,
    "x26": UC_ARM64_REG_X26,
    "x27": UC_ARM64_REG_X27,
    "x28": UC_ARM64_REG_X28,
    "x29": UC_ARM64_REG_X29,
    "fp": UC_ARM64_REG_FP,
}

ARM32_REG_MAP: dict[str, int] = {
    "r0": UC_ARM_REG_R0,
    "r1": UC_ARM_REG_R1,
    "r2": UC_ARM_REG_R2,
    "r3": UC_ARM_REG_R3,
    "r4": UC_ARM_REG_R4,
    "r5": UC_ARM_REG_R5,
    "r6": UC_ARM_REG_R6,
    "r7": UC_ARM_REG_R7,
    "fp": UC_ARM_REG_FP,
    "sp": UC_ARM_REG_SP,
    "lr": UC_ARM_REG_LR,
    "pc": UC_ARM_REG_PC,
}

MIPS32_REG_MAP: dict[str, int] = {
    "v0": UC_MIPS_REG_V0,
    "v1": UC_MIPS_REG_V1,
    "a0": UC_MIPS_REG_A0,
    "a1": UC_MIPS_REG_A1,
    "a2": UC_MIPS_REG_A2,
    "a3": UC_MIPS_REG_A3,
    "s0": UC_MIPS_REG_S0,
    "s1": UC_MIPS_REG_S1,
    "t9": UC_MIPS_REG_T9,
    "gp": UC_MIPS_REG_GP,
    "fp": UC_MIPS_REG_FP,
    "sp": UC_MIPS_REG_SP,
    "ra": UC_MIPS_REG_RA,
    "pc": UC_MIPS_REG_PC,
}

_RISCV_SNAPSHOT_REGS: tuple[str, ...] = (
    "ra",
    "sp",
    "gp",
    "tp",
    "t0",
    "t1",
    "t2",
    "s0",
    "s1",
    "a0",
    "a1",
    "a2",
    "a3",
    "a4",
    "a5",
    "a6",
    "a7",
    "pc",
)

_EXTENDED_WINAPI_STDCALL_ARGS: dict[str, int] = {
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
}

_OBJC_HEAP_BASE_64 = 0x6000_0100_0000
_OBJC_HEAP_SIZE = 0x4_0000
_WIN32_EXTRA_DLLS: tuple[tuple[str, int], ...] = (
    ("advapi32.dll", 0x7704_0000),
    ("wininet.dll", 0x7705_0000),
    ("crypt32.dll", 0x7706_0000),
)


def _riscv_bits(arch: str) -> int | None:
    a = arch.lower()
    if a in ("riscv64", "rv64", "riscv64gc"):
        return 64
    if a in ("riscv32", "rv32", "riscv32gc"):
        return 32
    return None


class _RiscvLinuxSyscallEngine:
    """Linux RISC-V 32/64 `ecall` syscall emulator backed by `RISCV_LINUX_SYSCALLS`."""

    def __init__(
        self,
        uc: Uc,
        *,
        bits: int,
        map_range: Callable[[int, int], None],
        brk_base: int,
        mmap_base: int,
    ) -> None:
        self.uc = uc
        self.bits = bits
        self.mask = (1 << bits) - 1
        self._desc = get_riscv_arch_descriptor(bits)
        self._map_range = map_range
        self.brk_cur = brk_base
        self.mmap_cur = mmap_base
        self.stdout = bytearray()
        self.calls: list[dict[str, Any]] = []
        self.exited: bool = False
        self.exit_code: int | None = None
        self._rng_counter = 0

    def install(self) -> None:
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)

    def _on_intr(self, emu: Uc, intno: int, _user: Any) -> None:
        # RISC-V ecall raises EXCP_U_ECALL (8), EXCP_S_ECALL (9), or EXCP_M_ECALL (11).
        if intno not in (8, 9, 11):
            return
        sysno = int(emu.reg_read(self._desc["syscall_num_reg"]))
        sys_args = [int(emu.reg_read(r)) for r in self._desc["syscall_arg_regs"]]
        sys_name = RISCV_LINUX_SYSCALLS.get(sysno, f"syscall_{sysno}")
        ret_val = 0

        if sysno == 64:  # write(fd, buf, count)
            fd, buf_ptr, count = sys_args[0], sys_args[1], min(sys_args[2], 65536)
            try:
                data = bytes(emu.mem_read(buf_ptr, count)) if count > 0 and buf_ptr > 0 else b""
                if fd in (1, 2):
                    self.stdout.extend(data)
                ret_val = len(data)
            except UcError:
                ret_val = (-14) & self.mask
        elif sysno in (93, 94):  # exit / exit_group
            self.exited = True
            self.exit_code = sys_args[0] & self.mask
            if len(self.calls) < 128:
                self.calls.append(
                    {"num": sysno, "name": sys_name, "args": sys_args[:1], "ret": self.exit_code}
                )
            emu.reg_write(self._desc["syscall_ret_reg"], self.exit_code)
            emu.emu_stop()
            return
        elif sysno == 214:  # brk(addr)
            req = sys_args[0]
            if req == 0 or req <= self.brk_cur:
                ret_val = self.brk_cur
            else:
                grow = min(req - self.brk_cur, 16 * 1024 * 1024)
                with contextlib.suppress(UcError):
                    self._map_range(self.brk_cur, grow)
                    self.brk_cur += grow
                ret_val = self.brk_cur
        elif sysno == 222:  # mmap(addr, length, ...)
            req_addr = sys_args[0]
            length = _align_up(max(PAGE_SIZE, min(sys_args[1] or PAGE_SIZE, 16 * 1024 * 1024)))
            target = (
                req_addr
                if (req_addr and req_addr >= 0x10000 and req_addr % PAGE_SIZE == 0)
                else self.mmap_cur
            )
            with contextlib.suppress(UcError):
                self._map_range(target, length)
                if target == self.mmap_cur:
                    self.mmap_cur += length + PAGE_SIZE
                ret_val = target
        elif sysno in (172, 178):  # getpid / gettid
            ret_val = 1337
        elif sysno in (174, 175, 176, 177):  # getuid / geteuid / getgid / getegid
            ret_val = 1000
        elif sysno == 160:  # uname
            if sys_args[0] > 0:
                arch_label = f"riscv{self.bits}".encode()
                fields = (b"Linux", b"rikune", b"6.1.0", b"#1 SMP", arch_label, b"")
                uts = b"".join(f.ljust(65, b"\x00")[:65] for f in fields)
                with contextlib.suppress(UcError):
                    emu.mem_write(sys_args[0], uts)
            ret_val = 0
        elif sysno == 113:  # clock_gettime
            if sys_args[1] > 0:
                fmt = "<QQ" if self.bits == 64 else "<II"
                with contextlib.suppress(UcError):
                    emu.mem_write(sys_args[1], struct.pack(fmt, 1700000000, 123456789))
            ret_val = 0
        elif sysno == 278:  # getrandom
            buf_ptr, count = sys_args[0], min(sys_args[1], 4096)
            if buf_ptr > 0 and count > 0:
                self._rng_counter += 1
                data = bytes(((self._rng_counter * 31 + i * 17) & 0xFF) for i in range(count))
                with contextlib.suppress(UcError):
                    emu.mem_write(buf_ptr, data)
                ret_val = count
        elif sysno in (57, 63, 215, 226):  # close, read (EOF), munmap, mprotect
            ret_val = 0
        else:
            ret_val = (-38) & self.mask  # -ENOSYS

        if len(self.calls) < 128:
            self.calls.append(
                {"num": sysno, "name": sys_name, "args": sys_args[:3], "ret": ret_val & self.mask}
            )
        emu.reg_write(self._desc["syscall_ret_reg"], ret_val & self.mask)


def _install_win32_peb(
    uc: Uc,
    mapped: list[tuple[int, int]],
    *,
    stub_engine: StubEngine | None,
    image_base: int,
    stack_base: int,
    stack_top: int,
) -> dict[str, int]:
    """Install 32-bit Win32 PEB/TEB via `build_win32_peb_layout` aligned with synthetic DLL bases."""
    modules: list[tuple[str, int]] = [
        ("sample.exe", image_base),
        ("ntdll.dll", SYNTHETIC_NTDLL_BASE_32),
        ("kernel32.dll", SYNTHETIC_KERNEL32_BASE_32),
        ("bcrypt.dll", SYNTHETIC_BCRYPT_BASE_32),
        *_WIN32_EXTRA_DLLS,
    ]
    layout = build_win32_peb_layout(
        uc,
        fs_base=PEB_BASE_32,
        image_base=image_base,
        modules=modules,
    )
    teb_addr = layout["teb_addr"]
    tls_addr = layout["tls_addr"]
    if not any(s <= teb_addr and teb_addr + 0x6000 <= e for s, e in mapped):
        mapped.append((teb_addr, teb_addr + 0x6000))
    # Keep TEB stack bounds and MSVC TLS init epoch aligned with Unicorn stack.
    mask32 = 0xFFFF_FFFF
    with contextlib.suppress(UcError):
        uc.mem_write(teb_addr + 0x04, struct.pack("<I", stack_top & mask32))
        uc.mem_write(teb_addr + 0x08, struct.pack("<I", stack_base & mask32))
        uc.mem_write(tls_addr + 0x100 + 0x18, struct.pack("<I", INIT_THREAD_EPOCH_DEFAULT))
    if stub_engine is not None and stub_engine.peb_layout is not None:
        for dll_name, dll_base in _WIN32_EXTRA_DLLS:
            stub_engine.peb_layout.modules[dll_name] = dll_base
        stub_engine._modules.sync_layout(stub_engine.peb_layout)
    return layout


def _attach_winapi_recorder(
    stub_engine: StubEngine,
    *,
    is_64: bool,
    is_stdcall: bool,
) -> WinApiStubRecorder:
    """Register extended WinINet/WinHTTP/Crypt32/Advapi32 stubs backed by `WinApiStubRecorder`."""
    recorder = WinApiStubRecorder(
        alloc_base=0x6000_0200_0000 if is_64 else 0x6400_0000,
    )

    def _make_handler(api_name: str, argc: int) -> StubHandler:
        def _handler(_eng: StubEngine, emu: Uc) -> int:
            ret = recorder.handle_call(emu, api_name, is_64=is_64)
            if not is_64 and is_stdcall and argc > 0:
                with contextlib.suppress(UcError):
                    esp = int(emu.reg_read(UC_X86_REG_ESP))
                    ret_bytes = bytes(emu.mem_read(esp, 4))
                    new_esp = (esp + argc * 4) & 0xFFFF_FFFF
                    emu.mem_write(new_esp, ret_bytes)
                    emu.reg_write(UC_X86_REG_ESP, new_esp)
            return ret

        return _handler

    for api_name, argc in _EXTENDED_WINAPI_STDCALL_ARGS.items():
        stub_engine.register_stub(api_name, _make_handler(api_name, argc))
    return recorder


def _attach_objc_msgsend_stub(
    uc: Uc,
    mapped: list[tuple[int, int]],
    stub_engine: StubEngine,
) -> ObjCMsgSendStub:
    """Wire `_objc_msgSend` / `objc_msgSend` on ARM64 `StubEngine` to `ObjCMsgSendStub`."""
    _map_range_safe(uc, mapped, _OBJC_HEAP_BASE_64, _OBJC_HEAP_SIZE)
    objc_stub = ObjCMsgSendStub(
        stub_addr=stub_engine.stub_base,
        heap_base=_OBJC_HEAP_BASE_64,
        heap_size=_OBJC_HEAP_SIZE,
    )

    def _objc_handler(eng: StubEngine, emu: Uc) -> int:
        ret = objc_stub.handle_call(emu)
        if objc_stub.calls:
            formatted = str(objc_stub.calls[-1].get("formatted", ""))
            if formatted:
                eng.stdout.extend((formatted + "\n").encode("utf-8"))
        return ret

    stub_engine.register_stub("objc_msgSend", _objc_handler)
    return objc_stub


def _enrich_stub_calls_with_objc(
    stub_calls_payload: dict[str, Any] | None,
    objc_stub: ObjCMsgSendStub | None,
) -> None:
    """Annotate `objc_msgSend` entries in `__stub_calls__` with selector/receiver metadata."""
    if stub_calls_payload is None or objc_stub is None or not objc_stub.calls:
        return
    raw_calls = stub_calls_payload.get("calls")
    if not isinstance(raw_calls, list):
        return
    objc_idx = 0
    for entry in raw_calls:
        if not isinstance(entry, dict) or entry.get("symbol") != "objc_msgSend":
            continue
        if objc_idx >= len(objc_stub.calls):
            break
        rec = objc_stub.calls[objc_idx]
        objc_idx += 1
        entry["selector"] = rec.get("selector")
        entry["self_addr"] = rec.get("self_addr")
        entry["args"] = rec.get("args")
        entry["formatted"] = rec.get("formatted")


def _align_down(addr: int) -> int:
    return addr & ~(PAGE_SIZE - 1)


def _align_up(size: int) -> int:
    return ((size + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE


def _printable_preview(data: bytes) -> str | None:
    stripped = data.split(b"\x00", 1)[0]
    if not stripped:
        return None
    printable = sum(1 for b in stripped if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if printable / len(stripped) >= 0.8:
        return stripped.decode("utf-8", errors="replace")
    return None


def _create_uc(arch: str, endianness: str = "little") -> tuple[Uc, bool]:
    a = arch.lower()
    endian = UC_MODE_BIG_ENDIAN if endianness == "big" else UC_MODE_LITTLE_ENDIAN
    if a in ("x86_64", "amd64", "x64"):
        return Uc(UC_ARCH_X86, UC_MODE_64), True
    if a in ("x86", "i386", "ia32"):
        return Uc(UC_ARCH_X86, UC_MODE_32), False
    if a in ("arm64", "aarch64"):
        return Uc(UC_ARCH_ARM64, UC_MODE_ARM | endian), True
    if a in ("arm", "arm32", "thumb"):
        return Uc(UC_ARCH_ARM, UC_MODE_ARM | endian), False
    if a in ("mips", "mips32", "mipsel", "mipsbe"):
        if a == "mipsbe":
            endian = UC_MODE_BIG_ENDIAN
        elif a == "mipsel":
            endian = UC_MODE_LITTLE_ENDIAN
        return Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | endian), False
    rv_bits = _riscv_bits(a)
    if rv_bits is not None:
        desc = get_riscv_arch_descriptor(rv_bits)
        return Uc(desc["uc_arch"], desc["uc_mode"]), rv_bits == 64
    raise ValueError(f"Unsupported micro-emulation architecture: {arch}")


def _map_range_safe(uc: Uc, mapped: list[tuple[int, int]], start: int, size: int) -> None:
    """Map [start, start+size) page-aligned without colliding with already mapped pages."""
    p_start = _align_down(start)
    p_end = _align_up(start + max(1, size))
    cur = p_start
    for m_start, m_end in sorted(mapped):
        if m_end <= cur:
            continue
        if m_start >= p_end:
            break
        if m_start > cur:
            uc.mem_map(cur, m_start - cur, UC_PROT_ALL)
            mapped.append((cur, m_start))
        cur = max(cur, m_end)
    if cur < p_end:
        uc.mem_map(cur, p_end - cur, UC_PROT_ALL)
        mapped.append((cur, p_end))


def _parse_binary_with_owner(path: Path, metadata: BinaryMetadata) -> tuple[Any, Any]:
    """Parse binary via LIEF, returning (owner, binary) so Mach-O FatBinary stays alive."""
    if metadata.file_format == "macho":
        fat = lief.MachO.parse(str(path))
        if fat and len(fat) > 0:
            for cand in fat:
                cpu = str(cand.header.cpu_type).lower()
                if metadata.arch == "arm64" and "arm64" in cpu:
                    return fat, cand
                if metadata.arch == "x86_64" and "x86_64" in cpu:
                    return fat, cand
            return fat, fat[0]
        return None, None
    parsed = lief.parse(str(path))
    return parsed, parsed


def _apply_internal_relocations(uc: Uc, parsed: Any, is_64: bool) -> None:
    """Apply internal rebase/RELATIVE fixups so static function/data pointer tables resolve."""
    ptr_fmt = "<Q" if is_64 else "<I"
    if isinstance(parsed, lief.MachO.Binary):
        for reloc in parsed.relocations:
            target = int(getattr(reloc, "target", 0) or 0)
            addr = int(getattr(reloc, "address", 0) or 0)
            if target and addr:
                with contextlib.suppress(UcError):
                    uc.mem_write(addr, struct.pack(ptr_fmt, target))
    elif isinstance(parsed, lief.ELF.Binary):
        base = int(parsed.imagebase)
        for elf_reloc in parsed.dynamic_relocations:
            if "RELATIVE" not in str(elf_reloc.type).upper():
                continue
            addr = int(getattr(elf_reloc, "address", 0) or 0)
            addend = int(getattr(elf_reloc, "addend", 0) or 0)
            if addr and addend:
                with contextlib.suppress(UcError):
                    uc.mem_write(addr, struct.pack(ptr_fmt, base + addend))


def _load_binary_segments(
    uc: Uc,
    path: Path,
    metadata: BinaryMetadata,
    *,
    parsed: Any | None = None,
    is_64: bool = True,
) -> list[tuple[int, int]]:
    """Map executable segments/sections from PE, ELF, or Mach-O into Unicorn memory."""
    mapped: list[tuple[int, int]] = []
    _owner: Any = None
    if parsed is None:
        _owner, parsed = _parse_binary_with_owner(path, metadata)

    raw = path.read_bytes()

    if isinstance(parsed, lief.ELF.Binary):
        for seg in parsed.segments:
            if seg.virtual_size == 0:
                continue
            vaddr = int(seg.virtual_address)
            vsize = int(max(seg.virtual_size, len(seg.content)))
            _map_range_safe(uc, mapped, vaddr, vsize)
            content = bytes(seg.content)
            if content:
                uc.mem_write(vaddr, content)
        _apply_internal_relocations(uc, parsed, is_64)
        return mapped

    if isinstance(parsed, lief.MachO.Binary):
        for m_seg in parsed.segments:
            if m_seg.name == "__PAGEZERO" or m_seg.virtual_size == 0:
                continue
            vaddr = int(m_seg.virtual_address)
            vsize = int(max(m_seg.virtual_size, len(m_seg.content)))
            _map_range_safe(uc, mapped, vaddr, vsize)
            content = bytes(m_seg.content)
            if content:
                uc.mem_write(vaddr, content)
        _apply_internal_relocations(uc, parsed, is_64)
        return mapped

    if isinstance(parsed, lief.PE.Binary):
        base = int(parsed.optional_header.imagebase)
        headers_sz = int(parsed.optional_header.sizeof_headers or PAGE_SIZE)
        _map_range_safe(uc, mapped, base, headers_sz)
        uc.mem_write(base, raw[:headers_sz])
        for sec in parsed.sections:
            vaddr = base + int(sec.virtual_address)
            vsize = int(max(sec.virtual_size, sec.size, 1))
            _map_range_safe(uc, mapped, vaddr, vsize)
            content = bytes(sec.content)
            if content:
                uc.mem_write(vaddr, content)
        return mapped

    # Fallback: map flat raw binary at image_base (or 0x10000).
    base = metadata.image_base or 0x10000
    _map_range_safe(uc, mapped, base, max(len(raw), PAGE_SIZE))
    uc.mem_write(base, raw)
    return mapped


def _prepare_args(
    uc: Uc,
    arch: str,
    calling_convention: str,
    args: list[Any],
    heap_cursor: int,
    stack_ptr: int,
) -> tuple[int, int, dict[str, int]]:
    """Allocate string/bytes/buffer args in isolated heap and load them per ABI."""
    allocated: dict[str, int] = {}
    resolved_vals: list[int] = []

    for idx, arg in enumerate(args):
        if isinstance(arg, int):
            resolved_vals.append(arg)
        elif isinstance(arg, str):
            if arg.startswith("hex:"):
                buf = bytes.fromhex(arg[4:].replace(" ", ""))
            elif arg.startswith("buf:"):
                buf = b"\x00" * int(arg[4:])
            else:
                buf = arg.encode("utf-8") + b"\x00"
            ptr = heap_cursor
            uc.mem_write(ptr, buf)
            heap_cursor = (heap_cursor + len(buf) + 16) & ~0xF
            allocated[f"arg{idx}"] = ptr
            resolved_vals.append(ptr)
        elif isinstance(arg, (bytes, bytearray)):
            ptr = heap_cursor
            uc.mem_write(ptr, bytes(arg))
            heap_cursor = (heap_cursor + len(arg) + 16) & ~0xF
            allocated[f"arg{idx}"] = ptr
            resolved_vals.append(ptr)
        else:
            raise TypeError(f"Unsupported emulation argument type for arg{idx}: {type(arg).__name__}")

    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        regs = (
            [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
            if calling_convention == "win64"
            else [UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9]
        )
        for reg, val in zip(regs, resolved_vals, strict=False):
            uc.reg_write(reg, val)
    elif a in ("arm64", "aarch64"):
        regs = [
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X1,
            UC_ARM64_REG_X2,
            UC_ARM64_REG_X3,
            UC_ARM64_REG_X4,
            UC_ARM64_REG_X5,
            UC_ARM64_REG_X6,
            UC_ARM64_REG_X7,
        ]
        for reg, val in zip(regs, resolved_vals, strict=False):
            uc.reg_write(reg, val)
    elif a in ("arm", "arm32", "thumb"):
        regs = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
        for reg, val in zip(regs, resolved_vals, strict=False):
            uc.reg_write(reg, val & 0xFFFFFFFF)
    elif a in ("mips", "mips32", "mipsel", "mipsbe"):
        regs = [UC_MIPS_REG_A0, UC_MIPS_REG_A1, UC_MIPS_REG_A2, UC_MIPS_REG_A3]
        for reg, val in zip(regs, resolved_vals, strict=False):
            uc.reg_write(reg, val & 0xFFFFFFFF)
    elif (rv_bits := _riscv_bits(a)) is not None:
        mask = (1 << rv_bits) - 1
        for reg, val in zip(RISCV_ABI_ARG_REGS, resolved_vals, strict=False):
            uc.reg_write(reg, int(val) & mask)
    elif a in ("x86", "i386", "ia32"):
        # cdecl: push args right-to-left above return address (caller pushes ret sentinel after).
        for val in reversed(resolved_vals):
            stack_ptr -= 4
            uc.mem_write(stack_ptr, struct.pack("<I", val & 0xFFFFFFFF))

    return heap_cursor, stack_ptr, allocated


def _snapshot_registers(uc: Uc, arch: str) -> tuple[dict[str, int], int | None]:
    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        regs = {name: int(uc.reg_read(rid)) for name, rid in X64_REG_MAP.items()}
        return regs, regs["rax"]
    if a in ("x86", "i386", "ia32"):
        regs = {name: int(uc.reg_read(rid)) for name, rid in X86_REG_MAP.items()}
        return regs, regs["eax"]
    if a in ("arm64", "aarch64"):
        regs = {name: int(uc.reg_read(rid)) for name, rid in ARM64_REG_MAP.items()}
        return regs, regs["x0"]
    if a in ("arm", "arm32", "thumb"):
        regs = {name: int(uc.reg_read(rid)) for name, rid in ARM32_REG_MAP.items()}
        return regs, regs["r0"]
    if a in ("mips", "mips32", "mipsel", "mipsbe"):
        regs = {name: int(uc.reg_read(rid)) for name, rid in MIPS32_REG_MAP.items()}
        return regs, regs["v0"]
    if _riscv_bits(a) is not None and is_riscv_available():
        regs = {
            name: int(uc.reg_read(RISCV_REG_MAP[name]))
            for name in _RISCV_SNAPSHOT_REGS
            if name in RISCV_REG_MAP
        }
        return regs, regs.get("a0")
    return {}, None


def _is_x86_family(arch: str) -> bool:
    return arch.lower() in ("x86_64", "amd64", "x64", "x86", "i386", "ia32")


def _reg_map_for_arch(arch: str) -> dict[str, int]:
    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        return X64_REG_MAP
    if a in ("x86", "i386", "ia32"):
        return X86_REG_MAP
    if a in ("arm", "arm32", "thumb"):
        return ARM32_REG_MAP
    if a in ("mips", "mips32", "mipsel", "mipsbe"):
        return MIPS32_REG_MAP
    if _riscv_bits(a) is not None:
        return RISCV_REG_MAP
    return _ARM64_FULL_REG_MAP


def _read_pc(uc: Uc, arch: str) -> int:
    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        return int(uc.reg_read(UC_X86_REG_RIP))
    if a in ("x86", "i386", "ia32"):
        return int(uc.reg_read(UC_X86_REG_EIP))
    if a in ("arm", "arm32", "thumb"):
        return int(uc.reg_read(UC_ARM_REG_PC))
    if a in ("mips", "mips32", "mipsel", "mipsbe"):
        return int(uc.reg_read(UC_MIPS_REG_PC))
    if _riscv_bits(a) is not None:
        return int(uc.reg_read(RISCV_PC_REG))
    return int(uc.reg_read(UC_ARM64_REG_PC))


def _disasm_one(uc: Uc, arch: str, pc: int, endianness: str = "little") -> str | None:
    """Disassemble a single instruction at `pc` using Capstone for fault diagnostics."""
    a = arch.lower()
    cs_end = CS_MODE_BIG_ENDIAN if endianness == "big" else CS_MODE_LITTLE_ENDIAN
    if a in ("x86_64", "amd64", "x64"):
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        read_len = 16
    elif a in ("x86", "i386", "ia32"):
        cs = Cs(CS_ARCH_X86, CS_MODE_32)
        read_len = 16
    elif a in ("arm64", "aarch64"):
        cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM | cs_end)
        read_len = 4
    elif a in ("arm", "arm32", "thumb"):
        cs = Cs(CS_ARCH_ARM, CS_MODE_ARM | cs_end)
        read_len = 4
    elif a in ("mips", "mips32", "mipsel", "mipsbe"):
        cs = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | cs_end)
        read_len = 4
    elif (rv_bits := _riscv_bits(a)) is not None and is_riscv_available():
        desc = get_riscv_arch_descriptor(rv_bits)
        cs = Cs(desc["cs_arch"], desc["cs_mode"])
        read_len = 4
    else:
        return None
    try:
        raw = bytes(uc.mem_read(pc, read_len))
    except UcError:
        return None
    insn = next(cs.disasm(raw, pc, count=1), None)
    if insn is None:
        return None
    op_str = str(insn.op_str).strip()
    return f"{insn.mnemonic} {op_str}".strip()


def _format_fault_diagnostic(
    uc: Uc,
    arch: str,
    exc: UcError,
    fault_record: dict[str, Any] | None,
) -> tuple[str, dict[str, Any]]:
    """Build detailed human-readable error message and structured `__fault__` payload."""
    fault_pc = _read_pc(uc, arch)
    if fault_record is not None:
        access_kind = str(fault_record["access"])
        fault_addr = int(fault_record["fault_address"])
        fault_size = int(fault_record["size"])
        pc = int(fault_record.get("pc", fault_pc))
        insn_text = _disasm_one(uc, arch, pc)
        info: dict[str, Any] = {
            "error": str(exc),
            "access": access_kind,
            "fault_address": fault_addr,
            "size": fault_size,
            "pc": pc,
            "instruction": insn_text,
        }
        insn_part = f" ({insn_text})" if insn_text else ""
        msg = (
            f"{exc} [{access_kind} at 0x{fault_addr:x}, size={fault_size}] "
            f"at pc=0x{pc:x}{insn_part}"
        )
        return msg, info

    insn_text = _disasm_one(uc, arch, fault_pc)
    info = {
        "error": str(exc),
        "pc": fault_pc,
        "instruction": insn_text,
    }
    insn_part = f" ({insn_text})" if insn_text else ""
    msg = f"{exc} at pc=0x{fault_pc:x}{insn_part}"
    return msg, info


def _apply_write_memory(
    uc: Uc,
    mapped: list[tuple[int, int]],
    write_memory: dict[int, bytes] | None,
) -> None:
    """Write arbitrary initial byte buffers into Unicorn memory, mapping pages as needed."""
    for m_addr, payload in (write_memory or {}).items():
        addr_i = int(m_addr)
        data = bytes(payload)
        _map_range_safe(uc, mapped, addr_i, max(len(data), 1))
        if data:
            uc.mem_write(addr_i, data)


def _apply_code_hook_override(
    emu: Uc,
    arch: str,
    address: int,
    hook_returns: dict[int, int] | None,
    hook_skips: dict[int, int] | None,
) -> int | None:
    """Apply non-invasive `hook_returns` or `hook_skips` PC redirection without touching `.text`."""
    if hook_returns is not None and address in hook_returns:
        ret_val = hook_returns[address]
        a = arch.lower()
        if a in ("x86_64", "amd64", "x64"):
            sp = int(emu.reg_read(UC_X86_REG_RSP))
            ret_addr = struct.unpack("<Q", bytes(emu.mem_read(sp, 8)))[0]
            emu.reg_write(UC_X86_REG_RAX, ret_val & 0xFFFF_FFFF_FFFF_FFFF)
            emu.reg_write(UC_X86_REG_RSP, sp + 8)
            emu.reg_write(UC_X86_REG_RIP, ret_addr)
            return ret_addr
        if a in ("x86", "i386", "ia32"):
            sp = int(emu.reg_read(UC_X86_REG_ESP))
            ret_addr = struct.unpack("<I", bytes(emu.mem_read(sp, 4)))[0]
            emu.reg_write(UC_X86_REG_EAX, ret_val & 0xFFFF_FFFF)
            emu.reg_write(UC_X86_REG_ESP, sp + 4)
            emu.reg_write(UC_X86_REG_EIP, ret_addr)
            return ret_addr
        if a in ("arm", "arm32", "thumb"):
            ret_addr = int(emu.reg_read(UC_ARM_REG_LR))
            emu.reg_write(UC_ARM_REG_R0, ret_val & 0xFFFF_FFFF)
            emu.reg_write(UC_ARM_REG_PC, ret_addr)
            return ret_addr
        if a in ("mips", "mips32", "mipsel", "mipsbe"):
            ret_addr = int(emu.reg_read(UC_MIPS_REG_RA))
            emu.reg_write(UC_MIPS_REG_V0, ret_val & 0xFFFF_FFFF)
            emu.reg_write(UC_MIPS_REG_PC, ret_addr)
            return ret_addr
        if (rv_bits := _riscv_bits(a)) is not None:
            mask = (1 << rv_bits) - 1
            ret_addr = int(emu.reg_read(RISCV_RA_REG))
            emu.reg_write(RISCV_RET_REG, ret_val & mask)
            emu.reg_write(RISCV_PC_REG, ret_addr)
            return ret_addr
        ret_addr = int(emu.reg_read(UC_ARM64_REG_LR))
        emu.reg_write(UC_ARM64_REG_X0, ret_val & 0xFFFF_FFFF_FFFF_FFFF)
        emu.reg_write(UC_ARM64_REG_PC, ret_addr)
        return ret_addr

    if hook_skips is not None and address in hook_skips:
        target = hook_skips[address]
        a = arch.lower()
        if a in ("x86_64", "amd64", "x64"):
            emu.reg_write(UC_X86_REG_RIP, target)
        elif a in ("x86", "i386", "ia32"):
            emu.reg_write(UC_X86_REG_EIP, target)
        elif a in ("arm", "arm32", "thumb"):
            emu.reg_write(UC_ARM_REG_PC, target)
        elif a in ("mips", "mips32", "mipsel", "mipsbe"):
            emu.reg_write(UC_MIPS_REG_PC, target)
        elif _riscv_bits(a) is not None:
            emu.reg_write(RISCV_PC_REG, target)
        else:
            emu.reg_write(UC_ARM64_REG_PC, target)
        return target

    return None


def _resolve_read_address(
    addr_spec: int | str,
    reg_snap: Mapping[str, int] | None,
) -> int:
    """Resolve an integer address or `@reg[+/-offset]` register-indirect expression."""
    if isinstance(addr_spec, int):
        return addr_spec
    text = addr_spec.strip()
    if text.startswith("@"):
        match = _REG_ADDR_EXPR_RE.match(text)
        if match is None:
            raise ValueError(f"Invalid register-indirect address expression: {addr_spec!r}")
        reg_name = match.group(1).lower()
        if reg_snap is None or reg_name not in reg_snap:
            raise ValueError(f"Unknown register {reg_name!r} in address expression {addr_spec!r}")
        base_val = int(reg_snap[reg_name])
        if match.group(3) is not None:
            offset = int(match.group(3), 0)
            if match.group(2) == "-":
                offset = -offset
            return base_val + offset
        return base_val
    return int(text, 0)


def _read_requested_memory(
    uc: Uc,
    read_memory: Mapping[str, tuple[int | str, int]] | None,
    reg_snap: Mapping[str, int] | None = None,
) -> dict[str, dict[str, Any]]:
    """Read caller-requested memory labels up to MAX_READ_MEMORY_SIZE with explicit truncation flags."""
    mem_reads: dict[str, dict[str, Any]] = {}
    for label, (m_addr_spec, m_len) in (read_memory or {}).items():
        try:
            m_addr = _resolve_read_address(m_addr_spec, reg_snap)
        except ValueError as exc:
            mem_reads[label] = {"address": m_addr_spec, "error": str(exc)}
            continue
        requested = int(m_len)
        truncated = requested > MAX_READ_MEMORY_SIZE
        clamped = max(1, min(requested, MAX_READ_MEMORY_SIZE))
        try:
            raw = bytes(uc.mem_read(m_addr, clamped))
            entry: dict[str, Any] = {
                "address": m_addr,
                "size": len(raw),
                "hex": raw.hex(),
                "ascii": _printable_preview(raw),
            }
            if truncated:
                entry["truncated"] = True
                entry["requested_size"] = requested
            mem_reads[label] = entry
        except (UcError, OverflowError) as exc:
            mem_reads[label] = {"address": m_addr, "error": str(exc)}
    return mem_reads


def _build_stub_symbol_resolver(stub_engine: Any) -> Callable[[int], str | None]:
    """Build an address-to-symbol lookup compatible across StubEngine versions."""
    resolve_fn = getattr(stub_engine, "resolve_address_to_symbol", None)
    fallback_map: dict[int, str] = {}

    for attr in ("_slots_by_addr", "_slots"):
        raw_slots = getattr(stub_engine, attr, None)
        if isinstance(raw_slots, dict):
            for addr, slot in raw_slots.items():
                if not isinstance(addr, int):
                    continue
                if isinstance(slot, str):
                    name = slot
                else:
                    name = (
                        getattr(slot, "canonical_name", None)
                        or getattr(slot, "raw_name", None)
                        or getattr(slot, "name", None)
                        or ""
                    )
                if name:
                    fallback_map.setdefault(addr, str(name))

    for attr in ("resolved_procs", "patched_imports"):
        raw_map = getattr(stub_engine, attr, None)
        if isinstance(raw_map, dict):
            for sym_name, addr in raw_map.items():
                if isinstance(addr, int) and isinstance(sym_name, str) and sym_name:
                    fallback_map.setdefault(addr, sym_name)

    stub_base = getattr(stub_engine, "stub_base", None)
    stub_end: int | None = None
    if isinstance(stub_base, int):
        raw_size = getattr(stub_engine, "stub_size", None)
        raw_end = getattr(stub_engine, "stub_code_end", None)
        if isinstance(raw_size, int) and raw_size > 0:
            stub_end = stub_base + raw_size
        elif isinstance(raw_end, int) and raw_end > stub_base:
            stub_end = raw_end

    def _resolve(ptr: int) -> str | None:
        if ptr <= 0:
            return None
        if callable(resolve_fn):
            sym = resolve_fn(ptr)
            if sym:
                return str(sym)
        found = fallback_map.get(ptr)
        if found is not None:
            return found
        if stub_base is not None and stub_end is not None and stub_base <= ptr < stub_end:
            return f"stub_0x{ptr:x}"
        return None

    return _resolve


def _scan_recovered_iat(
    uc: Uc,
    metadata: BinaryMetadata,
    written_ranges: list[tuple[int, int]],
    stub_engine: Any,
    *,
    is_64: bool,
    max_entries: int = MAX_RECOVERED_IAT_ENTRIES,
) -> tuple[dict[str, str], int]:
    """Scan pointer-aligned values in dirty mapped binary sections for resolved stub addresses."""
    ptr_size = 8 if is_64 else 4
    ptr_fmt = "<Q" if is_64 else "<I"
    resolve_sym = _build_stub_symbol_resolver(stub_engine)

    recovered: dict[str, str] = {}
    seen_slots: set[int] = set()
    total_count = 0

    for w_start, w_end in written_ranges:
        if w_end <= w_start:
            continue
        for sec in metadata.sections:
            sec_span = max(sec.virtual_size, sec.raw_size)
            if sec_span <= 0:
                continue
            sec_start = sec.virtual_address
            sec_end = sec_start + sec_span
            ov_start = max(w_start, sec_start)
            ov_end = min(w_end, sec_end)
            if ov_end - ov_start < ptr_size:
                continue

            scan_start = (ov_start + ptr_size - 1) & ~(ptr_size - 1)
            scan_end = ov_end & ~(ptr_size - 1)
            if scan_end <= scan_start:
                continue

            try:
                raw = bytes(uc.mem_read(scan_start, scan_end - scan_start))
            except UcError:
                continue

            for off in range(0, len(raw), ptr_size):
                slot_va = scan_start + off
                if slot_va in seen_slots:
                    continue
                ptr_val = struct.unpack_from(ptr_fmt, raw, off)[0]
                if ptr_val == 0:
                    continue
                sym_name = resolve_sym(ptr_val)
                if sym_name is None:
                    continue
                seen_slots.add(slot_va)
                total_count += 1
                if len(recovered) < max_entries:
                    recovered[hex(slot_va)] = sym_name

    return recovered, total_count


def _attach_stub_write_tracker(
    stub_engine: Any,
    callback: Callable[[int, int], None],
) -> None:
    """Attach memory-write tracking callback if StubEngine exposes `on_mem_write`."""
    if stub_engine is not None and hasattr(stub_engine, "on_mem_write"):
        stub_engine.on_mem_write = callback


def _build_stub_calls_payload(
    stub_engine: Any,
    *,
    max_calls: int = 200,
) -> dict[str, Any] | None:
    """Return a bounded `__stub_calls__` summary payload for EmulationResult."""
    summary_fn = getattr(stub_engine, "summary_payload", None)
    if callable(summary_fn):
        payload = summary_fn(max_calls=max_calls)
        if isinstance(payload, dict):
            count = payload.get("count")
            if count is None:
                count = payload.get("total_calls", len(payload.get("calls", ())))
            if count:
                return payload
        return None

    calls = getattr(stub_engine, "calls", None)
    if not calls:
        return None
    total = len(calls)
    return {
        "count": total,
        "calls": calls[:max_calls],
        "truncated": total > max_calls,
    }


def _patch_dirty_sections(
    uc: Uc,
    original_bytes: bytes,
    metadata: BinaryMetadata,
    written_ranges: list[tuple[int, int]],
    *,
    new_oep: int | None = None,
) -> tuple[bytes, int, list[str]]:
    """Overlay dirty Unicorn writes falling inside mapped binary sections onto `original_bytes`."""
    patched = bytearray(original_bytes)
    total_written = 0
    sections_modified: list[str] = []
    seen_sections: set[str] = set()

    for w_start, w_end in written_ranges:
        if w_end <= w_start:
            continue
        for sec in metadata.sections:
            if sec.raw_size <= 0:
                continue
            sec_start = sec.virtual_address
            sec_end = sec.virtual_address + sec.raw_size
            ov_start = max(w_start, sec_start)
            ov_end = min(w_end, sec_end)
            if ov_end <= ov_start:
                continue
            file_start = sec.raw_offset + (ov_start - sec_start)
            if file_start < 0 or file_start >= len(patched):
                continue
            copy_len = min(ov_end - ov_start, len(patched) - file_start)
            if copy_len <= 0:
                continue
            try:
                data = bytes(uc.mem_read(ov_start, copy_len))
            except UcError:
                continue
            patched[file_start : file_start + copy_len] = data
            total_written += copy_len
            if sec.name not in seen_sections:
                seen_sections.add(sec.name)
                sections_modified.append(sec.name)

    if (
        new_oep is not None
        and metadata.file_format == "pe"
        and len(patched) >= 0x40
        and patched[0:2] == b"MZ"
    ):
        e_lfanew = struct.unpack_from("<I", patched, 0x3C)[0]
        if e_lfanew + 0x2C <= len(patched) and patched[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            oep_rva = (
                new_oep - metadata.image_base
                if (metadata.image_base and new_oep >= metadata.image_base)
                else new_oep
            )
            if 0 <= oep_rva <= 0xFFFF_FFFF:
                struct.pack_into("<I", patched, e_lfanew + 0x28, oep_rva)

    return bytes(patched), total_written, sections_modified


def build_dirty_image_bytes(
    uc: Uc,
    original_bytes: bytes,
    metadata: BinaryMetadata,
    written_ranges: list[tuple[int, int]],
    *,
    new_oep: int | None = None,
) -> tuple[bytes, int]:
    """Return `(patched_image_bytes, dirty_bytes_written)` with section writes copied back to disk offsets."""
    patched, total_written, _sections = _patch_dirty_sections(
        uc, original_bytes, metadata, written_ranges, new_oep=new_oep
    )
    return patched, total_written


class _WrittenRangeTracker:
    """Lightweight tracker of non-stack written byte intervals and dirty pages for SMC/OEP detection."""

    __slots__ = ("_intervals", "_starts", "_written_pages")

    def __init__(self) -> None:
        self._intervals: list[tuple[int, int]] = []
        self._starts: list[int] = []
        self._written_pages: set[int] = set()

    def record(self, address: int, size: int) -> None:
        if size <= 0:
            return
        start = address
        end = address + size

        first_page = _align_down(start)
        last_page = _align_down(end - 1)
        for page in range(first_page, last_page + 1, PAGE_SIZE):
            self._written_pages.add(page)

        intervals = self._intervals
        starts = self._starts
        if not intervals:
            intervals.append((start, end))
            starts.append(start)
            return

        # Fast path for sequential writes extending or following the tail interval.
        last_s, last_e = intervals[-1]
        if last_s <= start <= last_e:
            if end > last_e:
                intervals[-1] = (last_s, end)
            return
        if start > last_e:
            intervals.append((start, end))
            starts.append(start)
            return

        idx = bisect_left(starts, start)
        if idx > 0 and intervals[idx - 1][1] >= start:
            idx -= 1

        merged_start = start
        merged_end = end
        merge_end_idx = idx
        n = len(intervals)
        while merge_end_idx < n and intervals[merge_end_idx][0] <= merged_end:
            iv_s, iv_e = intervals[merge_end_idx]
            if iv_s < merged_start:
                merged_start = iv_s
            if iv_e > merged_end:
                merged_end = iv_e
            merge_end_idx += 1

        intervals[idx:merge_end_idx] = [(merged_start, merged_end)]
        starts[idx:merge_end_idx] = [merged_start]

    @property
    def intervals(self) -> list[tuple[int, int]]:
        return list(self._intervals)

    def find_containing(self, address: int, size: int = 1) -> tuple[int, int] | None:
        if not self._written_pages:
            return None
        insn_size = max(1, size)
        first_page = _align_down(address)
        last_page = _align_down(address + insn_size - 1)
        if first_page not in self._written_pages and (
            last_page == first_page or last_page not in self._written_pages
        ):
            return None

        intervals = self._intervals
        starts = self._starts
        idx = bisect_right(starts, address) - 1
        if idx >= 0:
            iv_s, iv_e = intervals[idx]
            if iv_s <= address < iv_e:
                return (iv_s, iv_e)
        if insn_size > 1:
            next_idx = idx + 1
            if next_idx < len(intervals) and intervals[next_idx][0] < address + insn_size:
                return intervals[next_idx]
        return None


def _dump_smc_region(uc: Uc, oep_address: int, span: tuple[int, int]) -> dict[str, Any]:
    """Read up to 64 KiB of the contiguous written span containing `oep_address`."""
    span_start, span_end = span
    span_len = max(0, span_end - span_start)
    if span_len <= SMC_MAX_DUMP_SIZE:
        region_start = span_start
        dump_size = span_len
    elif oep_address - span_start < SMC_MAX_DUMP_SIZE:
        region_start = span_start
        dump_size = SMC_MAX_DUMP_SIZE
    else:
        region_start = oep_address
        dump_size = min(SMC_MAX_DUMP_SIZE, max(0, span_end - oep_address))

    dumped_bytes = b""
    if dump_size > 0:
        with contextlib.suppress(UcError):
            dumped_bytes = bytes(uc.mem_read(region_start, dump_size))

    return {
        "oep_address": oep_address,
        "region_start": region_start,
        "size": len(dumped_bytes),
        "hex": dumped_bytes.hex(),
        "ascii": _printable_preview(dumped_bytes),
    }


def _setup_call_frame(
    uc: Uc,
    *,
    arch: str,
    calling_convention: str,
    stack_base: int,
    sentinel: int,
    args: list[Any] | None,
    registers: dict[str, int] | None,
    heap_cursor: int,
) -> tuple[int, dict[str, int]]:
    """Reset SP/return sentinel, allocate and load ABI arguments, and apply register overrides."""
    arch_l = arch.lower()
    sp = stack_base + STACK_SIZE - 0x1000
    heap_cursor, sp, allocated_ptrs = _prepare_args(
        uc, arch, calling_convention, args or [], heap_cursor, sp
    )

    if arch_l in ("x86_64", "amd64", "x64"):
        sp -= 8
        uc.mem_write(sp, struct.pack("<Q", sentinel))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RBP, sp)
    elif arch_l in ("x86", "i386", "ia32"):
        sp -= 4
        uc.mem_write(sp, struct.pack("<I", sentinel))
        uc.reg_write(UC_X86_REG_ESP, sp)
        uc.reg_write(UC_X86_REG_EBP, sp)
    elif arch_l in ("arm64", "aarch64"):
        uc.reg_write(UC_ARM64_REG_SP, sp)
        uc.reg_write(UC_ARM64_REG_LR, sentinel)
    elif arch_l in ("arm", "arm32", "thumb"):
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_LR, sentinel)
    elif arch_l in ("mips", "mips32", "mipsel", "mipsbe"):
        uc.reg_write(UC_MIPS_REG_SP, sp)
        uc.reg_write(UC_MIPS_REG_RA, sentinel)
    elif (rv_bits := _riscv_bits(arch_l)) is not None:
        mask = (1 << rv_bits) - 1
        uc.reg_write(RISCV_SP_REG, sp & mask)
        uc.reg_write(RISCV_RA_REG, sentinel & mask)

    reg_table = _reg_map_for_arch(arch)
    for rname, rval in (registers or {}).items():
        rid = reg_table.get(rname.lower())
        if rid is not None:
            uc.reg_write(rid, int(rval))

    return heap_cursor, allocated_ptrs


def emulate_function(
    sample_path: Path,
    metadata: BinaryMetadata,
    *,
    start_address: int,
    end_address: int | None = None,
    args: list[Any] | None = None,
    registers: dict[str, int] | None = None,
    read_memory: Mapping[str, tuple[int | str, int]] | None = None,
    write_memory: dict[int, bytes] | None = None,
    manual_iat_map: dict[int, str] | None = None,
    dump_dirty_sections: bool = False,
    set_oep: int | None = None,
    max_instructions: int = 10000,
    calling_convention: str | None = None,
    arch_override: str | None = None,
    enable_stubs: bool = True,
    setup_peb: bool = True,
    stop_on_smc: bool = False,
    smc_cross_section: bool = False,
    pre_calls: list[dict[str, Any]] | None = None,
    hook_returns: dict[int, int] | None = None,
    hook_skips: dict[int, int] | None = None,
    custom_stubs: dict[str, Any] | None = None,
) -> EmulationResult:
    """Micro-emulate a function inside an isolated Unicorn CPU context mapped from the real binary."""
    arch = arch_override or metadata.arch
    arch_l = arch.lower()
    # Keep LIEF owner (e.g. MachO.FatBinary) alive across segment loading & stub installation.
    _lief_owner, parsed_bin = _parse_binary_with_owner(sample_path, metadata)
    if (
        arch_override is None
        and arch_l in ("riscv", "riscv32")
        and isinstance(parsed_bin, lief.ELF.Binary)
        and parsed_bin.header.identity_class == lief.ELF.Header.CLASS.ELF64
    ):
        arch = "riscv64"
        arch_l = "riscv64"
    cc = calling_convention or (
        "win64"
        if metadata.file_format == "pe" and arch_l in ("x86_64", "amd64", "x64")
        else "cdecl"
        if arch_l in ("x86", "i386", "ia32")
        else "sysv"
    )
    uc, is_64 = _create_uc(arch, metadata.endianness)
    mapped = _load_binary_segments(uc, sample_path, metadata, parsed=parsed_bin, is_64=is_64)

    stack_base = STACK_BASE if is_64 else STACK_BASE_32
    heap_base = HEAP_BASE if is_64 else HEAP_BASE_32
    sentinel = SENTINEL_BASE if is_64 else SENTINEL_BASE_32

    _map_range_safe(uc, mapped, stack_base, STACK_SIZE)
    _map_range_safe(uc, mapped, heap_base, HEAP_SIZE)
    _map_range_safe(uc, mapped, sentinel, PAGE_SIZE)

    heap_cursor = heap_base
    img_base = metadata.image_base or (0x0000_0001_4000_0000 if is_64 else 0x0040_0000)

    syscall_engine: LinuxSyscallEngine | _RiscvLinuxSyscallEngine | None = None
    rv_bits = _riscv_bits(arch_l)
    if metadata.file_format in ("elf", "raw"):
        brk_base = heap_base + HEAP_SIZE + 0x10_000
        mmap_base = brk_base + 0x100_0000
        if rv_bits is not None:
            syscall_engine = _RiscvLinuxSyscallEngine(
                uc,
                bits=rv_bits,
                map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
                brk_base=brk_base,
                mmap_base=mmap_base,
            )
            syscall_engine.install()
        else:
            syscall_engine = LinuxSyscallEngine(
                uc,
                arch=arch,
                is_64=is_64,
                endianness=metadata.endianness,
                map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
                brk_base=brk_base,
                mmap_base=mmap_base,
            )
            syscall_engine.install()

    is_win32_x86 = arch_l in ("x86", "i386", "ia32")
    want_peb = setup_peb or (metadata.file_format == "pe" and is_win32_x86 and enable_stubs)

    stub_engine: StubEngine | None = None
    winapi_recorder: WinApiStubRecorder | None = None
    objc_stub: ObjCMsgSendStub | None = None
    if enable_stubs and arch_l in ("x86_64", "amd64", "x64", "x86", "i386", "ia32", "arm64", "aarch64"):
        stub_engine = StubEngine(
            uc,
            arch=arch,
            calling_convention=cc,
            is_64=is_64,
            heap_cursor=heap_base + PAGE_SIZE,
            heap_end=heap_base + HEAP_SIZE,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            image_base=img_base,
        )
        if _is_x86_family(arch):
            winapi_recorder = _attach_winapi_recorder(
                stub_engine,
                is_64=is_64,
                is_stdcall=is_win32_x86,
            )
        if arch_l in ("arm64", "aarch64"):
            objc_stub = _attach_objc_msgsend_stub(uc, mapped, stub_engine)
        if custom_stubs:
            stub_engine.register_custom_stubs(custom_stubs)
        if want_peb and _is_x86_family(arch):
            stub_engine.setup_peb(
                image_base=img_base,
                stack_base=stack_base,
                stack_top=stack_base + STACK_SIZE,
            )
            if is_win32_x86:
                _install_win32_peb(
                    uc,
                    mapped,
                    stub_engine=stub_engine,
                    image_base=img_base,
                    stack_base=stack_base,
                    stack_top=stack_base + STACK_SIZE,
                )
        stub_engine.install_binary_imports(parsed_bin, metadata)
        if manual_iat_map:
            ptr_fmt = "<Q" if is_64 else "<I"
            ptr_sz = 8 if is_64 else 4
            for slot_va, api_name in manual_iat_map.items():
                slot_target = stub_engine.allocate_dynamic_stub(api_name)
                if slot_target is not None:
                    slot_addr_i = int(slot_va)
                    _map_range_safe(uc, mapped, slot_addr_i, ptr_sz)
                    uc.mem_write(slot_addr_i, struct.pack(ptr_fmt, slot_target))
                    stub_engine.patched_imports[api_name] = slot_target
    elif want_peb and _is_x86_family(arch):
        setup_windows_peb(
            uc,
            is_64=is_64,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            image_base=img_base,
            stack_base=stack_base,
            stack_top=stack_base + STACK_SIZE,
        )
        if is_win32_x86:
            _install_win32_peb(
                uc,
                mapped,
                stub_engine=None,
                image_base=img_base,
                stack_base=stack_base,
                stack_top=stack_base + STACK_SIZE,
            )

    _apply_write_memory(uc, mapped, write_memory)

    stop_addr = end_address if end_address is not None else sentinel
    total_insn_count = 0
    phase_insn_count = 0
    phase_max_instructions = max_instructions
    stop_reason = "completed"
    in_pre_call = False
    write_tracker = _WrittenRangeTracker()
    smc_tracker = (
        write_tracker
        if stop_on_smc and not pre_calls
        else (_WrittenRangeTracker() if stop_on_smc else None)
    )
    smc_oep_entry: dict[str, Any] | None = None
    last_mem_fault: dict[str, Any] | None = None
    fault_entry: dict[str, Any] | None = None
    norm_hook_returns = {int(k): int(v) for k, v in hook_returns.items()} if hook_returns else None
    norm_hook_skips = {int(k): int(v) for k, v in hook_skips.items()} if hook_skips else None
    has_code_hooks = bool(norm_hook_returns or norm_hook_skips)

    def _record_non_stack_write(address: int, size: int) -> None:
        if stack_base <= address < stack_base + STACK_SIZE:
            return
        addr_i = int(address)
        size_i = int(size)
        write_tracker.record(addr_i, size_i)
        if smc_tracker is not None and smc_tracker is not write_tracker and not in_pre_call:
            smc_tracker.record(addr_i, size_i)

    _attach_stub_write_tracker(stub_engine, _record_non_stack_write)

    start_section_bounds: tuple[int, int] | None = None
    if smc_cross_section and metadata.sections:
        for sec in metadata.sections:
            sec_end = sec.virtual_address + max(sec.virtual_size, sec.raw_size)
            if sec.virtual_address <= start_address < sec_end:
                start_section_bounds = (sec.virtual_address, sec_end)
                break

    def _on_code(emu: Uc, address: int, size: int, _user: Any) -> None:
        nonlocal total_insn_count, phase_insn_count, stop_reason, smc_oep_entry
        if smc_oep_entry is not None:
            return
        addr = int(address)
        if (
            not in_pre_call
            and smc_tracker is not None
            and (
                start_section_bounds is None
                or not (start_section_bounds[0] <= addr < start_section_bounds[1])
            )
        ):
            span = smc_tracker.find_containing(addr, int(size))
            if span is not None:
                stop_reason = "smc_oep_reached"
                smc_oep_entry = _dump_smc_region(emu, addr, span)
                emu.emu_stop()
                return
        total_insn_count += 1
        phase_insn_count += 1
        if has_code_hooks and (
            _apply_code_hook_override(emu, arch, addr, norm_hook_returns, norm_hook_skips)
            is not None
        ):
            if phase_insn_count >= phase_max_instructions:
                if not in_pre_call:
                    stop_reason = "max_instructions_reached"
                emu.emu_stop()
            return
        if phase_insn_count >= phase_max_instructions:
            if not in_pre_call:
                stop_reason = "max_instructions_reached"
            emu.emu_stop()

    def _on_write(_emu: Uc, _access: int, address: int, size: int, _value: int, _user: Any) -> None:
        # Ignore high-frequency stack frames; capture coalesced heap/.data/.bss writes.
        _record_non_stack_write(address, size)

    def _on_mem_invalid(
        emu: Uc, access: int, address: int, size: int, _value: int, _user: Any
    ) -> bool:
        nonlocal last_mem_fault
        last_mem_fault = {
            "access": _MEM_ACCESS_NAMES.get(int(access), f"INVALID({access})"),
            "fault_address": int(address),
            "size": int(size),
            "pc": _read_pc(emu, arch),
        }
        return False

    uc.hook_add(UC_HOOK_CODE, _on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, _on_write)
    uc.hook_add(UC_HOOK_MEM_INVALID, _on_mem_invalid)

    error_msg: str | None = None
    ok = True
    allocated_ptrs: dict[str, int] = {}

    if pre_calls:
        in_pre_call = True
        for idx, pre in enumerate(pre_calls):
            pre_addr = int(pre["address"])
            pre_end = pre.get("end_address")
            pre_stop = int(pre_end) if pre_end is not None else sentinel
            pre_max = int(pre.get("max_instructions") or max_instructions)
            pre_args = pre.get("args")
            pre_regs = pre.get("registers")

            heap_cursor, _pre_alloc = _setup_call_frame(
                uc,
                arch=arch,
                calling_convention=cc,
                stack_base=stack_base,
                sentinel=sentinel,
                args=pre_args,
                registers=pre_regs,
                heap_cursor=heap_cursor,
            )
            prev_stub_cursor = stub_engine.heap_cursor if stub_engine is not None else 0
            if stub_engine is not None:
                stub_engine.heap_cursor = max(
                    stub_engine.heap_cursor, (heap_cursor + 0xF) & ~0xF
                )
                prev_stub_cursor = stub_engine.heap_cursor

            phase_insn_count = 0
            phase_max_instructions = pre_max
            last_mem_fault = None
            try:
                uc.emu_start(pre_addr, pre_stop, count=pre_max)
            except UcError as exc:
                ok = False
                stop_reason = "pre_call_error"
                diag_msg, fault_entry = _format_fault_diagnostic(uc, arch, exc, last_mem_fault)
                error_msg = f"pre_call[{idx}] at 0x{pre_addr:x} failed: {diag_msg}"
                break

            if stub_engine is not None:
                if stub_engine.last_error is not None:
                    ok = False
                    stop_reason = "pre_call_error"
                    error_msg = (
                        f"pre_call[{idx}] at 0x{pre_addr:x} failed: {stub_engine.last_error}"
                    )
                    break
                if stub_engine.stopped_by_stub is not None:
                    ok = False
                    stop_reason = "pre_call_error"
                    error_msg = (
                        f"pre_call[{idx}] at 0x{pre_addr:x} stopped by stub "
                        f"{stub_engine.stopped_by_stub}"
                    )
                    break
                if stub_engine.heap_cursor != prev_stub_cursor:
                    heap_cursor = max(heap_cursor, stub_engine.heap_cursor)
        in_pre_call = False

    initial_arg_snap: dict[str, int] = {}
    if ok:
        heap_cursor, allocated_ptrs = _setup_call_frame(
            uc,
            arch=arch,
            calling_convention=cc,
            stack_base=stack_base,
            sentinel=sentinel,
            args=args,
            registers=registers,
            heap_cursor=heap_cursor,
        )
        # Snapshot initial ABI argument registers so `--read-mem out:@arg0:16` survives caller-saved clobbering.
        pre_regs, _ = _snapshot_registers(uc, arch)
        arch_l = arch.lower()
        arg_names: tuple[str, ...]
        if arch_l in ("x86_64", "amd64", "x64"):
            arg_names = ("rcx", "rdx", "r8", "r9") if cc == "win64" else ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
        elif arch_l in ("arm64", "aarch64"):
            arg_names = ("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7")
        elif _riscv_bits(arch_l) is not None:
            arg_names = ("a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7")
        else:
            arg_names = ()
        for i, rname in enumerate(arg_names):
            if rname in pre_regs:
                initial_arg_snap[f"arg{i}"] = pre_regs[rname]
        for label, ptr in allocated_ptrs.items():
            initial_arg_snap.setdefault(label.lower(), ptr)
        if stub_engine is not None:
            stub_engine.heap_cursor = max(
                stub_engine.heap_cursor, (heap_cursor + 0xF) & ~0xF
            )
        phase_insn_count = 0
        phase_max_instructions = max_instructions
        last_mem_fault = None
        try:
            uc.emu_start(start_address, stop_addr, count=max_instructions)
        except UcError as exc:
            ok = False
            stop_reason = "uc_error"
            error_msg, fault_entry = _format_fault_diagnostic(uc, arch, exc, last_mem_fault)

        if syscall_engine is not None and syscall_engine.exited and ok:
            stop_reason = f"syscall_exit:{syscall_engine.exit_code}"

        if stub_engine is not None:
            if stub_engine.last_error is not None:
                ok = False
                stop_reason = "uc_error"
                error_msg = stub_engine.last_error
            elif stub_engine.stopped_by_stub is not None and ok:
                stop_reason = f"stub_stop:{stub_engine.stopped_by_stub}"

    reg_snap, ret_val = _snapshot_registers(uc, arch)
    end_pc = reg_snap.get("rip") or reg_snap.get("pc") or reg_snap.get("eip") or start_address

    merged_writes = _collect_memory_writes(uc, write_tracker)

    # Read requested memory ranges plus any auto-allocated buffer arguments (e.g. buf:64).
    combined_reg_snap = {**initial_arg_snap, **reg_snap}
    mem_reads = _read_requested_memory(uc, read_memory, combined_reg_snap)

    for label, ptr in allocated_ptrs.items():
        if label not in mem_reads:
            try:
                raw = bytes(uc.mem_read(ptr, 128))
                mem_reads[label] = {
                    "address": ptr,
                    "size": len(raw),
                    "hex": raw.rstrip(b"\x00").hex(),
                    "ascii": _printable_preview(raw),
                }
            except UcError:
                pass

    if syscall_engine is not None:
        if syscall_engine.stdout:
            sc_out = bytes(syscall_engine.stdout)
            mem_reads["__syscall_stdout__"] = {
                "size": len(sc_out),
                "hex": sc_out.hex(),
                "ascii": sc_out.decode("utf-8", errors="replace"),
            }
        if syscall_engine.calls:
            mem_reads["__syscalls__"] = {
                "total": len(syscall_engine.calls),
                "exit_code": syscall_engine.exit_code,
                "calls": syscall_engine.calls,
            }

    if stub_engine is not None:
        if stub_engine.stdout:
            stdout_bytes = bytes(stub_engine.stdout)
            mem_reads["__stub_stdout__"] = {
                "size": len(stdout_bytes),
                "hex": stdout_bytes.hex(),
                "ascii": stdout_bytes.decode("utf-8", errors="replace"),
            }
        stub_calls_payload = _build_stub_calls_payload(stub_engine, max_calls=200)
        if stub_calls_payload is not None:
            _enrich_stub_calls_with_objc(stub_calls_payload, objc_stub)
            mem_reads["__stub_calls__"] = stub_calls_payload

    if winapi_recorder is not None and winapi_recorder.calls:
        mem_reads["__winapi_stubs__"] = {
            **winapi_recorder.summary(),
            "calls": list(winapi_recorder.calls[:200]),
        }

    if objc_stub is not None and objc_stub.calls:
        mem_reads["__objc_calls__"] = {
            "count": len(objc_stub.calls),
            "calls": list(objc_stub.calls[:200]),
        }

    if smc_oep_entry is not None:
        mem_reads["__smc_oep__"] = smc_oep_entry

    if fault_entry is not None:
        mem_reads["__fault__"] = fault_entry

    if dump_dirty_sections:
        effective_oep = set_oep
        if (
            effective_oep is None
            and stop_reason == "smc_oep_reached"
            and smc_oep_entry is not None
        ):
            effective_oep = int(smc_oep_entry["oep_address"])
        dirty_intervals = write_tracker.intervals
        patched_bytes, dirty_written, modified_sections = _patch_dirty_sections(
            uc,
            sample_path.read_bytes(),
            metadata,
            dirty_intervals,
            new_oep=effective_oep,
        )
        dirty_entry: dict[str, Any] = {
            "dirty_bytes_written": dirty_written,
            "sections_modified": modified_sections,
            "hex": patched_bytes.hex(),
        }
        if effective_oep is not None:
            dirty_entry["oep_address"] = effective_oep
        if stub_engine is not None:
            recovered_iat, recovered_iat_count = _scan_recovered_iat(
                uc,
                metadata,
                dirty_intervals,
                stub_engine,
                is_64=is_64,
            )
            dirty_entry["recovered_iat"] = recovered_iat
            dirty_entry["recovered_iat_count"] = recovered_iat_count
        mem_reads["__dirty_image__"] = dirty_entry

    return EmulationResult(
        ok=ok,
        arch=arch,
        start_address=start_address,
        end_address=end_pc,
        instructions_executed=total_insn_count,
        stop_reason=stop_reason,
        return_value=ret_val,
        registers=reg_snap,
        memory_reads=mem_reads,
        memory_writes=merged_writes,
        error=error_msg,
    )


def emulate_bytes(
    code: bytes,
    *,
    arch: str = "x86_64",
    endianness: str = "little",
    base_address: int = 0x100000,
    args: list[Any] | None = None,
    registers: dict[str, int] | None = None,
    read_memory: Mapping[str, tuple[int | str, int]] | None = None,
    write_memory: dict[int, bytes] | None = None,
    max_instructions: int = 10000,
    calling_convention: str | None = None,
    enable_stubs: bool = True,
    setup_peb: bool = True,
    stub_registers: dict[str, str] | None = None,
    stub_imports: dict[int, str] | None = None,
    stop_on_smc: bool = False,
    hook_returns: dict[int, int] | None = None,
    hook_skips: dict[int, int] | None = None,
    custom_stubs: dict[str, Any] | None = None,
) -> EmulationResult:
    """Micro-emulate standalone raw machine code (shellcode or extracted function bytes)."""
    arch_l = arch.lower()
    cc = calling_convention or (
        "cdecl" if arch_l in ("x86", "i386", "ia32") else "sysv"
    )
    uc, is_64 = _create_uc(arch, endianness)
    mapped: list[tuple[int, int]] = []
    _map_range_safe(uc, mapped, base_address, max(len(code), PAGE_SIZE))
    uc.mem_write(base_address, code)

    stack_base = STACK_BASE if is_64 else STACK_BASE_32
    heap_base = HEAP_BASE if is_64 else HEAP_BASE_32
    sentinel = SENTINEL_BASE if is_64 else SENTINEL_BASE_32
    _map_range_safe(uc, mapped, stack_base, STACK_SIZE)
    _map_range_safe(uc, mapped, heap_base, HEAP_SIZE)
    _map_range_safe(uc, mapped, sentinel, PAGE_SIZE)

    sp = stack_base + STACK_SIZE - 0x1000
    heap_cursor, sp, allocated_ptrs = _prepare_args(uc, arch, cc, args or [], heap_base, sp)

    brk_base = heap_base + HEAP_SIZE + 0x10_000
    rv_bits = _riscv_bits(arch_l)
    syscall_engine: LinuxSyscallEngine | _RiscvLinuxSyscallEngine
    if rv_bits is not None:
        syscall_engine = _RiscvLinuxSyscallEngine(
            uc,
            bits=rv_bits,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            brk_base=brk_base,
            mmap_base=brk_base + 0x100_0000,
        )
    else:
        syscall_engine = LinuxSyscallEngine(
            uc,
            arch=arch,
            is_64=is_64,
            endianness=endianness,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            brk_base=brk_base,
            mmap_base=brk_base + 0x100_0000,
        )
    syscall_engine.install()

    is_win32_x86 = arch_l in ("x86", "i386", "ia32")
    stub_engine: StubEngine | None = None
    winapi_recorder: WinApiStubRecorder | None = None
    objc_stub: ObjCMsgSendStub | None = None
    if enable_stubs and arch_l in ("x86_64", "amd64", "x64", "x86", "i386", "ia32", "arm64", "aarch64"):
        stub_engine = StubEngine(
            uc,
            arch=arch,
            calling_convention=cc,
            is_64=is_64,
            heap_cursor=max(heap_cursor, heap_base + PAGE_SIZE),
            heap_end=heap_base + HEAP_SIZE,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            image_base=base_address,
        )
        if _is_x86_family(arch):
            winapi_recorder = _attach_winapi_recorder(
                stub_engine,
                is_64=is_64,
                is_stdcall=is_win32_x86,
            )
        if arch_l in ("arm64", "aarch64"):
            objc_stub = _attach_objc_msgsend_stub(uc, mapped, stub_engine)
        if custom_stubs:
            stub_engine.register_custom_stubs(custom_stubs)
        if setup_peb and _is_x86_family(arch):
            stub_engine.setup_peb(
                image_base=base_address,
                stack_base=stack_base,
                stack_top=stack_base + STACK_SIZE,
            )
            if is_win32_x86:
                _install_win32_peb(
                    uc,
                    mapped,
                    stub_engine=stub_engine,
                    image_base=base_address,
                    stack_base=stack_base,
                    stack_top=stack_base + STACK_SIZE,
                )
        ptr_fmt = "<Q" if is_64 else "<I"
        ptr_sz = 8 if is_64 else 4
        for slot_addr, sym_name in (stub_imports or {}).items():
            stub_target = stub_engine.allocate_dynamic_stub(sym_name)
            if stub_target is not None:
                _map_range_safe(uc, mapped, slot_addr, ptr_sz)
                uc.mem_write(slot_addr, struct.pack(ptr_fmt, stub_target))
    elif setup_peb and _is_x86_family(arch):
        setup_windows_peb(
            uc,
            is_64=is_64,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            image_base=base_address,
            stack_base=stack_base,
            stack_top=stack_base + STACK_SIZE,
        )
        if is_win32_x86:
            _install_win32_peb(
                uc,
                mapped,
                stub_engine=None,
                image_base=base_address,
                stack_base=stack_base,
                stack_top=stack_base + STACK_SIZE,
            )

    _apply_write_memory(uc, mapped, write_memory)

    if arch_l in ("x86_64", "amd64", "x64"):
        sp -= 8
        uc.mem_write(sp, struct.pack("<Q", sentinel))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RBP, sp)
    elif arch_l in ("x86", "i386", "ia32"):
        sp -= 4
        uc.mem_write(sp, struct.pack("<I", sentinel))
        uc.reg_write(UC_X86_REG_ESP, sp)
        uc.reg_write(UC_X86_REG_EBP, sp)
    elif arch_l in ("arm64", "aarch64"):
        uc.reg_write(UC_ARM64_REG_SP, sp)
        uc.reg_write(UC_ARM64_REG_LR, sentinel)
    elif arch_l in ("arm", "arm32", "thumb"):
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_LR, sentinel)
    elif arch_l in ("mips", "mips32", "mipsel", "mipsbe"):
        uc.reg_write(UC_MIPS_REG_SP, sp)
        uc.reg_write(UC_MIPS_REG_RA, sentinel)
    elif rv_bits is not None:
        mask = (1 << rv_bits) - 1
        uc.reg_write(RISCV_SP_REG, sp & mask)
        uc.reg_write(RISCV_RA_REG, sentinel & mask)

    reg_table = _reg_map_for_arch(arch)
    if stub_engine is not None and stub_registers:
        for rname, sym_name in stub_registers.items():
            rid = reg_table.get(rname.lower())
            if rid is None:
                continue
            reg_slot = stub_engine.allocate_dynamic_stub(sym_name)
            if reg_slot is not None:
                uc.reg_write(rid, reg_slot)

    for rname, rval in (registers or {}).items():
        rid = reg_table.get(rname.lower())
        if rid is not None:
            uc.reg_write(rid, int(rval))

    count = 0
    stop_reason = "completed"
    write_tracker = _WrittenRangeTracker()
    smc_tracker = write_tracker if stop_on_smc else None
    smc_oep_entry: dict[str, Any] | None = None
    last_mem_fault: dict[str, Any] | None = None
    fault_entry: dict[str, Any] | None = None
    norm_hook_returns = {int(k): int(v) for k, v in hook_returns.items()} if hook_returns else None
    norm_hook_skips = {int(k): int(v) for k, v in hook_skips.items()} if hook_skips else None
    has_code_hooks = bool(norm_hook_returns or norm_hook_skips)

    def _record_non_stack_write(address: int, size: int) -> None:
        if stack_base <= address < stack_base + STACK_SIZE:
            return
        write_tracker.record(int(address), int(size))

    _attach_stub_write_tracker(stub_engine, _record_non_stack_write)

    def _on_code(emu: Uc, address: int, size: int, _user: Any) -> None:
        nonlocal count, stop_reason, smc_oep_entry
        if smc_oep_entry is not None:
            return
        addr = int(address)
        if smc_tracker is not None:
            span = smc_tracker.find_containing(addr, int(size))
            if span is not None:
                stop_reason = "smc_oep_reached"
                smc_oep_entry = _dump_smc_region(emu, addr, span)
                emu.emu_stop()
                return
        count += 1
        if has_code_hooks and (
            _apply_code_hook_override(emu, arch, addr, norm_hook_returns, norm_hook_skips)
            is not None
        ):
            if count >= max_instructions:
                stop_reason = "max_instructions_reached"
                emu.emu_stop()
            return
        if count >= max_instructions:
            stop_reason = "max_instructions_reached"
            emu.emu_stop()

    def _on_write(_emu: Uc, _access: int, address: int, size: int, _value: int, _user: Any) -> None:
        _record_non_stack_write(address, size)

    def _on_mem_invalid(
        emu: Uc, access: int, address: int, size: int, _value: int, _user: Any
    ) -> bool:
        nonlocal last_mem_fault
        last_mem_fault = {
            "access": _MEM_ACCESS_NAMES.get(int(access), f"INVALID({access})"),
            "fault_address": int(address),
            "size": int(size),
            "pc": _read_pc(emu, arch),
        }
        return False

    uc.hook_add(UC_HOOK_CODE, _on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, _on_write)
    uc.hook_add(UC_HOOK_MEM_INVALID, _on_mem_invalid)
    error_msg: str | None = None
    ok = True
    try:
        uc.emu_start(base_address, sentinel, count=max_instructions)
    except UcError as exc:
        ok = False
        stop_reason = "uc_error"
        error_msg, fault_entry = _format_fault_diagnostic(uc, arch, exc, last_mem_fault)

    if syscall_engine.exited and ok:
        stop_reason = f"syscall_exit:{syscall_engine.exit_code}"

    if stub_engine is not None:
        if stub_engine.last_error is not None:
            ok = False
            stop_reason = "uc_error"
            error_msg = stub_engine.last_error
        elif stub_engine.stopped_by_stub is not None and ok:
            stop_reason = f"stub_stop:{stub_engine.stopped_by_stub}"

    regs, ret_val = _snapshot_registers(uc, arch)
    end_pc = regs.get("rip") or regs.get("pc") or regs.get("eip") or base_address
    merged_writes = _collect_memory_writes(uc, write_tracker)

    mem_reads = _read_requested_memory(uc, read_memory, regs)

    for label, ptr in allocated_ptrs.items():
        if label not in mem_reads:
            try:
                raw = bytes(uc.mem_read(ptr, 128))
                mem_reads[label] = {
                    "address": ptr,
                    "size": len(raw),
                    "hex": raw.rstrip(b"\x00").hex(),
                    "ascii": _printable_preview(raw),
                }
            except UcError:
                pass

    if syscall_engine.stdout:
        sc_out = bytes(syscall_engine.stdout)
        mem_reads["__syscall_stdout__"] = {
            "size": len(sc_out),
            "hex": sc_out.hex(),
            "ascii": sc_out.decode("utf-8", errors="replace"),
        }
    if syscall_engine.calls:
        mem_reads["__syscalls__"] = {
            "total": len(syscall_engine.calls),
            "exit_code": syscall_engine.exit_code,
            "calls": syscall_engine.calls,
        }

    if stub_engine is not None:
        if stub_engine.stdout:
            stdout_bytes = bytes(stub_engine.stdout)
            mem_reads["__stub_stdout__"] = {
                "size": len(stdout_bytes),
                "hex": stdout_bytes.hex(),
                "ascii": stdout_bytes.decode("utf-8", errors="replace"),
            }
        stub_calls_payload = _build_stub_calls_payload(stub_engine, max_calls=200)
        if stub_calls_payload is not None:
            _enrich_stub_calls_with_objc(stub_calls_payload, objc_stub)
            mem_reads["__stub_calls__"] = stub_calls_payload

    if winapi_recorder is not None and winapi_recorder.calls:
        mem_reads["__winapi_stubs__"] = {
            **winapi_recorder.summary(),
            "calls": list(winapi_recorder.calls[:200]),
        }

    if objc_stub is not None and objc_stub.calls:
        mem_reads["__objc_calls__"] = {
            "count": len(objc_stub.calls),
            "calls": list(objc_stub.calls[:200]),
        }

    if smc_oep_entry is not None:
        mem_reads["__smc_oep__"] = smc_oep_entry

    if fault_entry is not None:
        mem_reads["__fault__"] = fault_entry

    return EmulationResult(
        ok=ok,
        arch=arch,
        start_address=base_address,
        end_address=end_pc,
        instructions_executed=count,
        stop_reason=stop_reason,
        return_value=ret_val,
        registers=regs,
        memory_reads=mem_reads,
        memory_writes=merged_writes,
        error=error_msg,
    )


def _collect_memory_writes(
    uc: Uc,
    tracker: _WrittenRangeTracker,
    *,
    max_regions: int = 32,
    max_read_size: int = 4096,
) -> list[EmulationMemoryWrite]:
    """Read final bytes from up to `max_regions` coalesced non-stack written intervals."""
    out: list[EmulationMemoryWrite] = []
    for start, end in tracker.intervals[:max_regions]:
        span_size = end - start
        if span_size <= 0:
            continue
        read_len = min(span_size, max_read_size)
        try:
            raw = bytes(uc.mem_read(start, read_len))
        except UcError:
            continue
        out.append(
            EmulationMemoryWrite(
                address=start,
                size=span_size,
                hex_preview=raw.hex(),
                ascii_preview=_printable_preview(raw[:128]),
            )
        )
    return out
