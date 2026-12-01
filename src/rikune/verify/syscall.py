"""Cross-architecture Linux user-mode syscall emulation hooks for Unicorn."""

from __future__ import annotations

import contextlib
import struct
from collections.abc import Callable
from typing import Any

from unicorn import UC_HOOK_INSN, UC_HOOK_INTR, Uc, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)
from unicorn.arm_const import (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R7,
)
from unicorn.mips_const import (
    UC_MIPS_REG_A0,
    UC_MIPS_REG_A1,
    UC_MIPS_REG_A2,
    UC_MIPS_REG_A3,
    UC_MIPS_REG_V0,
)
from unicorn.x86_const import (
    UC_X86_INS_SYSCALL,
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_ESI,
    UC_X86_REG_FS_BASE,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_RAX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
)

# Canonical syscall numbers mapped per architecture.
_SYSCALL_TABLES: dict[str, dict[int, str]] = {
    "x86_64": {
        0: "read",
        1: "write",
        3: "close",
        9: "mmap",
        10: "mprotect",
        11: "munmap",
        12: "brk",
        20: "writev",
        39: "getpid",
        60: "exit",
        63: "uname",
        96: "gettimeofday",
        102: "getuid",
        104: "getgid",
        107: "geteuid",
        108: "getegid",
        158: "arch_prctl",
        186: "gettid",
        228: "clock_gettime",
        231: "exit_group",
        318: "getrandom",
    },
    "x86": {
        1: "exit",
        3: "read",
        4: "write",
        6: "close",
        20: "getpid",
        24: "getuid",
        45: "brk",
        47: "getgid",
        49: "geteuid",
        50: "getegid",
        90: "mmap",
        91: "munmap",
        122: "uname",
        125: "mprotect",
        192: "mmap",
        224: "gettid",
        252: "exit_group",
        265: "clock_gettime",
        355: "getrandom",
    },
    "arm64": {
        57: "close",
        63: "read",
        64: "write",
        93: "exit",
        94: "exit_group",
        113: "clock_gettime",
        160: "uname",
        169: "gettimeofday",
        172: "getpid",
        174: "getuid",
        175: "geteuid",
        176: "getgid",
        177: "getegid",
        178: "gettid",
        214: "brk",
        215: "munmap",
        222: "mmap",
        226: "mprotect",
        278: "getrandom",
    },
    "arm": {
        1: "exit",
        3: "read",
        4: "write",
        6: "close",
        20: "getpid",
        24: "getuid",
        45: "brk",
        47: "getgid",
        49: "geteuid",
        50: "getegid",
        91: "munmap",
        122: "uname",
        125: "mprotect",
        192: "mmap",
        224: "gettid",
        248: "exit_group",
        263: "clock_gettime",
        384: "getrandom",
    },
    "mips": {
        4001: "exit",
        4003: "read",
        4004: "write",
        4006: "close",
        4020: "getpid",
        4024: "getuid",
        4045: "brk",
        4047: "getgid",
        4049: "geteuid",
        4050: "getegid",
        4090: "mmap",
        4091: "munmap",
        4122: "uname",
        4125: "mprotect",
        4210: "mmap",
        4222: "gettid",
        4246: "exit_group",
        4263: "clock_gettime",
        4353: "getrandom",
    },
}

_PAGE_SIZE = 0x1000
_MAX_SYSCALL_LOG = 128
_MAX_WRITE_CAPTURE = 65536


def _normalize_arch_key(arch: str) -> str:
    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if a in ("x86", "i386", "ia32"):
        return "x86"
    if a in ("arm64", "aarch64"):
        return "arm64"
    if a in ("arm", "arm32", "thumb"):
        return "arm"
    if a in ("mips", "mips32", "mipsel", "mipsbe"):
        return "mips"
    return a


class LinuxSyscallEngine:
    """Lightweight Linux user-mode syscall emulator attached to a Unicorn instance."""

    def __init__(
        self,
        uc: Uc,
        *,
        arch: str,
        is_64: bool,
        endianness: str,
        map_range: Callable[[int, int], None],
        brk_base: int,
        mmap_base: int,
    ) -> None:
        self.uc = uc
        self.arch_key = _normalize_arch_key(arch)
        self.is_64 = is_64
        self.endianness = endianness
        self.reg_mask = 0xFFFF_FFFF_FFFF_FFFF if is_64 else 0xFFFF_FFFF
        self._map_range = map_range

        self.brk_cur = brk_base
        self.mmap_cur = mmap_base
        self.stdout = bytearray()
        self.calls: list[dict[str, Any]] = []
        self.exited: bool = False
        self.exit_code: int | None = None
        self._rng_counter = 0

    def install(self) -> None:
        if self.arch_key == "x86_64":
            self.uc.hook_add(UC_HOOK_INSN, self._on_x64_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
        elif self.arch_key in ("x86", "arm64", "arm", "mips"):
            self.uc.hook_add(UC_HOOK_INTR, self._on_intr)

    def _on_x64_syscall(self, emu: Uc, _user: Any) -> None:
        nr = int(emu.reg_read(UC_X86_REG_RAX))
        args = (
            int(emu.reg_read(UC_X86_REG_RDI)),
            int(emu.reg_read(UC_X86_REG_RSI)),
            int(emu.reg_read(UC_X86_REG_RDX)),
            int(emu.reg_read(UC_X86_REG_R10)),
            int(emu.reg_read(UC_X86_REG_R8)),
            int(emu.reg_read(UC_X86_REG_R9)),
        )
        ret = self._dispatch(emu, nr, args)
        emu.reg_write(UC_X86_REG_RAX, ret & self.reg_mask)

    def _on_intr(self, emu: Uc, intno: int, _user: Any) -> None:
        if self.arch_key == "x86":
            if intno != 0x80:
                return
            nr = int(emu.reg_read(UC_X86_REG_EAX))
            args = (
                int(emu.reg_read(UC_X86_REG_EBX)),
                int(emu.reg_read(UC_X86_REG_ECX)),
                int(emu.reg_read(UC_X86_REG_EDX)),
                int(emu.reg_read(UC_X86_REG_ESI)),
                int(emu.reg_read(UC_X86_REG_EDI)),
                int(emu.reg_read(UC_X86_REG_EBP)),
            )
            ret = self._dispatch(emu, nr, args)
            emu.reg_write(UC_X86_REG_EAX, ret & self.reg_mask)
        elif self.arch_key == "arm64":
            # Unicorn fires intno == 2 (EXCP_SWI) on AArch64 SVC
            if intno != 2:
                return
            nr = int(emu.reg_read(UC_ARM64_REG_X8))
            args = (
                int(emu.reg_read(UC_ARM64_REG_X0)),
                int(emu.reg_read(UC_ARM64_REG_X1)),
                int(emu.reg_read(UC_ARM64_REG_X2)),
                int(emu.reg_read(UC_ARM64_REG_X3)),
                int(emu.reg_read(UC_ARM64_REG_X4)),
                int(emu.reg_read(UC_ARM64_REG_X5)),
            )
            ret = self._dispatch(emu, nr, args)
            emu.reg_write(UC_ARM64_REG_X0, ret & self.reg_mask)
        elif self.arch_key == "arm":
            if intno != 2:
                return
            nr = int(emu.reg_read(UC_ARM_REG_R7))
            args = (
                int(emu.reg_read(UC_ARM_REG_R0)),
                int(emu.reg_read(UC_ARM_REG_R1)),
                int(emu.reg_read(UC_ARM_REG_R2)),
                int(emu.reg_read(UC_ARM_REG_R3)),
                int(emu.reg_read(UC_ARM_REG_R4)),
                int(emu.reg_read(UC_ARM_REG_R5)),
            )
            ret = self._dispatch(emu, nr, args)
            emu.reg_write(UC_ARM_REG_R0, ret & self.reg_mask)
        elif self.arch_key == "mips":
            # Unicorn fires intno == 17 (EXCP_SYSCALL) on MIPS SYSCALL
            if intno != 17:
                return
            nr = int(emu.reg_read(UC_MIPS_REG_V0))
            args = (
                int(emu.reg_read(UC_MIPS_REG_A0)),
                int(emu.reg_read(UC_MIPS_REG_A1)),
                int(emu.reg_read(UC_MIPS_REG_A2)),
                int(emu.reg_read(UC_MIPS_REG_A3)),
                0,
                0,
            )
            ret = self._dispatch(emu, nr, args)
            if ret < 0:
                emu.reg_write(UC_MIPS_REG_V0, (-ret) & self.reg_mask)
                emu.reg_write(UC_MIPS_REG_A3, 1)
            else:
                emu.reg_write(UC_MIPS_REG_V0, ret & self.reg_mask)
                emu.reg_write(UC_MIPS_REG_A3, 0)

    def _dispatch(self, emu: Uc, nr: int, args: tuple[int, int, int, int, int, int]) -> int:
        table = _SYSCALL_TABLES.get(self.arch_key, {})
        name = table.get(nr, f"sys_{nr}")
        a0, a1, a2, a3, _a4, _a5 = args
        ret = 0

        if name == "write":
            fd, buf_ptr, count = a0, a1, min(a2, _MAX_WRITE_CAPTURE)
            if count > 0 and buf_ptr > 0:
                with contextlib.suppress(UcError):
                    chunk = bytes(emu.mem_read(buf_ptr, count))
                    if fd in (1, 2):
                        self.stdout.extend(chunk)
                    ret = len(chunk)
        elif name in ("read", "close"):
            ret = 0
        elif name == "brk":
            if a0 == 0 or a0 <= self.brk_cur:
                ret = self.brk_cur
            else:
                grow = min(a0 - self.brk_cur, 16 * 1024 * 1024)
                with contextlib.suppress(UcError):
                    self._map_range(self.brk_cur, grow)
                    self.brk_cur += grow
                ret = self.brk_cur
        elif name == "mmap":
            req_addr = a0
            req_len = max(_PAGE_SIZE, min(a1 or _PAGE_SIZE, 16 * 1024 * 1024))
            aligned_len = ((req_len + _PAGE_SIZE - 1) // _PAGE_SIZE) * _PAGE_SIZE
            target = req_addr if (req_addr and req_addr >= 0x10000 and req_addr % _PAGE_SIZE == 0) else self.mmap_cur
            with contextlib.suppress(UcError):
                self._map_range(target, aligned_len)
                if target == self.mmap_cur:
                    self.mmap_cur += aligned_len + _PAGE_SIZE
                ret = target
        elif name in ("munmap", "mprotect"):
            ret = 0
        elif name in ("getpid", "gettid"):
            ret = 1337
        elif name in ("getuid", "geteuid", "getgid", "getegid"):
            ret = 1000
        elif name == "uname":
            if a0 > 0:
                fields = (b"Linux", b"rikune", b"6.1.0", b"#1 SMP", self.arch_key.encode(), b"")
                uts = b"".join(f.ljust(65, b"\x00")[:65] for f in fields)
                with contextlib.suppress(UcError):
                    emu.mem_write(a0, uts)
            ret = 0
        elif name == "clock_gettime":
            if a1 > 0:
                fmt = (">" if self.endianness == "big" else "<") + ("QQ" if self.is_64 else "II")
                with contextlib.suppress(UcError):
                    emu.mem_write(a1, struct.pack(fmt, 1700000000, 123456789))
            ret = 0
        elif name == "gettimeofday":
            if a0 > 0:
                fmt = (">" if self.endianness == "big" else "<") + ("QQ" if self.is_64 else "II")
                with contextlib.suppress(UcError):
                    emu.mem_write(a0, struct.pack(fmt, 1700000000, 123456))
            ret = 0
        elif name == "getrandom":
            count = min(a1, 4096)
            if a0 > 0 and count > 0:
                self._rng_counter += 1
                raw = bytes(((i * 37 + self._rng_counter * 13) & 0xFF) for i in range(count))
                with contextlib.suppress(UcError):
                    emu.mem_write(a0, raw)
                ret = count
        elif name == "arch_prctl" and self.arch_key == "x86_64":
            # ARCH_SET_FS = 0x1002
            if a0 == 0x1002:
                with contextlib.suppress(UcError):
                    emu.reg_write(UC_X86_REG_FS_BASE, a1)
            ret = 0
        elif name in ("exit", "exit_group"):
            self.exited = True
            self.exit_code = a0 & 0xFF
            if len(self.calls) < _MAX_SYSCALL_LOG:
                self.calls.append({"nr": nr, "name": name, "args": [a0], "ret": 0})
            emu.emu_stop()
            return 0
        else:
            ret = 0

        if len(self.calls) < _MAX_SYSCALL_LOG:
            self.calls.append({"nr": nr, "name": name, "args": [a0, a1, a2, a3], "ret": ret})
        return ret
