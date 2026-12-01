"""Static multi-algorithm API hash lookup and Unicorn dynamic custom-hash resolution."""

from __future__ import annotations

import struct
import uuid
import zlib
from collections.abc import Callable
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Literal

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_ARCH_MIPS,
    CS_ARCH_RISCV,
    CS_ARCH_X86,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    CS_MODE_BIG_ENDIAN,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_MIPS32,
    CS_MODE_RISCV32,
    CS_MODE_RISCV64,
    Cs,
)
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from pydantic import BaseModel, Field

from rikune.core.models import AnnotationRecord, BinaryMetadata
from rikune.core.store import SQLiteStore
from rikune.static.disasm import vaddr_to_file_offset
from rikune.verify.unicorn_emu import emulate_function

# ---------------------------------------------------------------------------
# Curated Win32 + POSIX API Dictionary (loaded from data/api_names.txt)
# ---------------------------------------------------------------------------

_API_NAMES_PATH = Path(__file__).resolve().parent / "data" / "api_names.txt"


def _load_common_api_names() -> tuple[str, ...]:
    """Load deduplicated Win32/POSIX API names from the bundled data file."""
    if _API_NAMES_PATH.is_file():
        raw_text = _API_NAMES_PATH.read_text(encoding="utf-8")
    else:
        raw_text = (
            resources.files("rikune.verify")
            .joinpath("data", "api_names.txt")
            .read_text(encoding="utf-8")
        )
    names = [
        stripped
        for line in raw_text.splitlines()
        if (stripped := line.strip()) and not stripped.startswith("#")
    ]
    return tuple(dict.fromkeys(names))


# Deduplicated canonical API name tuple preserving priority order.
COMMON_API_NAMES: tuple[str, ...] = _load_common_api_names()

# Common Windows DLL module names for PEB BaseDllName hashing (ASCII and UTF-16LE).
COMMON_MODULE_NAMES: tuple[str, ...] = (
    "kernel32.dll",
    "ntdll.dll",
    "user32.dll",
    "advapi32.dll",
    "bcrypt.dll",
    "ws2_32.dll",
    "wininet.dll",
    "winhttp.dll",
    "crypt32.dll",
    "shell32.dll",
    "ole32.dll",
    "urlmon.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "shlwapi.dll",
    "gdi32.dll",
    "psapi.dll",
    "dbghelp.dll",
    "secur32.dll",
    "iphlpapi.dll",
)

_DEFAULT_LOOKUP_NAMES: tuple[str, ...] = tuple(
    dict.fromkeys((*COMMON_API_NAMES, *COMMON_MODULE_NAMES))
)

# ---------------------------------------------------------------------------
# 32-bit API Hash Algorithms
# ---------------------------------------------------------------------------

HashFunc = Callable[..., int]


def _ror32(val: int, bits: int) -> int:
    val &= 0xFFFFFFFF
    return ((val >> bits) | (val << (32 - bits))) & 0xFFFFFFFF


def _hash_ror13(name: str, seed: int | None = None) -> int:
    h = (0 if seed is None else seed) & 0xFFFFFFFF
    for b in name.encode("utf-8"):
        h = (_ror32(h, 13) + b) & 0xFFFFFFFF
    return h


def _hash_ror13_ascii_ci(name: str, seed: int | None = None) -> int:
    h = (0 if seed is None else seed) & 0xFFFFFFFF
    for b in name.upper().encode("utf-8"):
        h = (_ror32(h, 13) + b) & 0xFFFFFFFF
    return h


def _hash_ror7(name: str, seed: int | None = None) -> int:
    h = (0 if seed is None else seed) & 0xFFFFFFFF
    for b in name.encode("utf-8"):
        h = (_ror32(h, 7) + b) & 0xFFFFFFFF
    return h


def _hash_djb2(name: str, seed: int | None = None) -> int:
    h = (5381 if seed is None else seed) & 0xFFFFFFFF
    for b in name.encode("utf-8"):
        h = ((h << 5) + h + b) & 0xFFFFFFFF
    return h


def _hash_sdbm(name: str, seed: int | None = None) -> int:
    h = (0 if seed is None else seed) & 0xFFFFFFFF
    for b in name.encode("utf-8"):
        h = (b + (h << 6) + (h << 16) - h) & 0xFFFFFFFF
    return h


def _hash_fnv1a_32(name: str, seed: int | None = None) -> int:
    h = (0x811C9DC5 if seed is None else seed) & 0xFFFFFFFF
    for b in name.encode("utf-8"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def _hash_crc32(name: str, seed: int | None = None) -> int:
    if seed is None:
        return zlib.crc32(name.encode("utf-8")) & 0xFFFFFFFF
    return zlib.crc32(name.encode("utf-8"), seed & 0xFFFFFFFF) & 0xFFFFFFFF


def _hash_ror13_utf16le(name: str, seed: int | None = None) -> int:
    h = (0 if seed is None else seed) & 0xFFFFFFFF
    for b in name.encode("utf-16le"):
        h = (_ror32(h, 13) + b) & 0xFFFFFFFF
    return h


def _hash_ror13_utf16le_ci(name: str, seed: int | None = None) -> int:
    h = (0 if seed is None else seed) & 0xFFFFFFFF
    for b in name.upper().encode("utf-16le"):
        h = (_ror32(h, 13) + b) & 0xFFFFFFFF
    return h


def _hash_ror13_utf16le_ci_nul(name: str, seed: int | None = None) -> int:
    h = (0 if seed is None else seed) & 0xFFFFFFFF
    for b in name.upper().encode("utf-16le") + b"\x00\x00":
        h = (_ror32(h, 13) + b) & 0xFFFFFFFF
    return h


def _hash_djb2_utf16le(name: str, seed: int | None = None) -> int:
    h = (5381 if seed is None else seed) & 0xFFFFFFFF
    for b in name.encode("utf-16le"):
        h = ((h << 5) + h + b) & 0xFFFFFFFF
    return h


def _hash_fnv1a_32_utf16le(name: str, seed: int | None = None) -> int:
    h = (0x811C9DC5 if seed is None else seed) & 0xFFFFFFFF
    for b in name.encode("utf-16le"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


HASH_ALGORITHMS: dict[str, HashFunc] = {
    "ror13": _hash_ror13,
    "ror13_ascii_ci": _hash_ror13_ascii_ci,
    "ror7": _hash_ror7,
    "djb2": _hash_djb2,
    "sdbm": _hash_sdbm,
    "fnv1a_32": _hash_fnv1a_32,
    "crc32": _hash_crc32,
    "ror13_utf16le": _hash_ror13_utf16le,
    "ror13_utf16le_ci": _hash_ror13_utf16le_ci,
    "ror13_utf16le_ci_nul": _hash_ror13_utf16le_ci_nul,
    "djb2_utf16le": _hash_djb2_utf16le,
    "fnv1a_32_utf16le": _hash_fnv1a_32_utf16le,
}


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class ApiHashMatch(BaseModel):
    hash_value: int
    hash_hex: str
    api_name: str
    algorithm: str
    address: int | None = None
    verified_by: Literal["static_table", "unicorn_dynamic"] = "static_table"


class ApiHashReport(BaseModel):
    sample_sha256: str | None = None
    algorithms_checked: list[str] = Field(default_factory=list)
    hashes_queried: int = 0
    matches: list[ApiHashMatch] = Field(default_factory=list)
    annotations_written: int = 0


# ---------------------------------------------------------------------------
# Static Hash Computation & Lookup
# ---------------------------------------------------------------------------


def _validate_algorithms(algorithms: list[str] | None) -> list[str]:
    if algorithms is None:
        return list(HASH_ALGORITHMS.keys())
    selected: list[str] = []
    for algo in algorithms:
        if algo not in HASH_ALGORITHMS:
            valid = ", ".join(HASH_ALGORITHMS.keys())
            raise ValueError(f"Unknown API hash algorithm {algo!r}. Supported: {valid}")
        if algo not in selected:
            selected.append(algo)
    return selected


def compute_api_hash(name: str, algorithm: str, *, seed: int | None = None) -> int:
    """Compute a 32-bit API hash for ``name`` using a built-in algorithm."""
    fn = HASH_ALGORITHMS.get(algorithm)
    if fn is None:
        valid = ", ".join(HASH_ALGORITHMS.keys())
        raise ValueError(f"Unknown API hash algorithm {algorithm!r}. Supported: {valid}")
    return fn(name, seed) & 0xFFFFFFFF


@lru_cache(maxsize=len(HASH_ALGORITHMS))
def _default_hash_table(algorithm: str) -> dict[int, list[str]]:
    fn = HASH_ALGORITHMS[algorithm]
    table: dict[int, list[str]] = {}
    for name in _DEFAULT_LOOKUP_NAMES:
        hv = fn(name, None) & 0xFFFFFFFF
        table.setdefault(hv, []).append(name)
    return table


def lookup_api_hashes(
    hashes: list[int],
    *,
    algorithms: list[str] | None = None,
    extra_names: list[str] | None = None,
    seed: int | None = None,
) -> list[ApiHashMatch]:
    """Resolve 32-bit API and DLL module hashes against built-in algorithms and dictionaries."""
    selected_algos = _validate_algorithms(algorithms)
    if not hashes or not selected_algos:
        return []

    ordered_targets = list(dict.fromkeys(h & 0xFFFFFFFF for h in hashes))
    target_set = set(ordered_targets)
    extra_unique: list[str] = []
    if extra_names:
        base_set = set(_DEFAULT_LOOKUP_NAMES)
        extra_unique = list(dict.fromkeys(n for n in extra_names if n and n not in base_set))

    # Map hash_value -> list of (api_name, algorithm) preserving query order.
    hits_by_hash: dict[int, list[tuple[str, str]]] = {h: [] for h in ordered_targets}

    for algo in selected_algos:
        fn = HASH_ALGORITHMS[algo]
        if seed is None:
            base_table = _default_hash_table(algo)
            for hv in ordered_targets:
                for api_name in base_table.get(hv, ()):
                    hits_by_hash[hv].append((api_name, algo))
            for api_name in extra_unique:
                hv = fn(api_name, None) & 0xFFFFFFFF
                if hv in target_set:
                    hits_by_hash[hv].append((api_name, algo))
        else:
            all_names = list(_DEFAULT_LOOKUP_NAMES) + extra_unique
            for api_name in all_names:
                hv = fn(api_name, seed) & 0xFFFFFFFF
                if hv in target_set:
                    hits_by_hash[hv].append((api_name, algo))

    matches: list[ApiHashMatch] = []
    for hv in ordered_targets:
        seen_pairs: set[tuple[str, str]] = set()
        for api_name, algo in hits_by_hash[hv]:
            pair = (api_name, algo)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            matches.append(
                ApiHashMatch(
                    hash_value=hv,
                    hash_hex=f"0x{hv:08x}",
                    api_name=api_name,
                    algorithm=algo,
                    address=None,
                    verified_by="static_table",
                )
            )
    return matches


# ---------------------------------------------------------------------------
# Capstone Function Immediate Extraction (x86/x64, ARM64 mov/movk/ldr, etc.)
# ---------------------------------------------------------------------------

_X86_CONTROL_MNEMS = frozenset(
    {
        "call",
        "callq",
        "lcall",
        "jmp",
        "ljmp",
        "ret",
        "retq",
        "retn",
        "retf",
        "loop",
        "loope",
        "loopne",
        "loopz",
        "loopnz",
        "int",
        "int3",
        "enter",
    }
)

_ARM64_BRANCH_MNEMS = frozenset(
    {
        "b",
        "bl",
        "br",
        "blr",
        "cbz",
        "cbnz",
        "tbz",
        "tbnz",
        "ret",
        "svc",
        "hvc",
        "smc",
        "brk",
        "hlt",
    }
)


def _capstone_detailed(arch: str, bits: int = 64, endianness: str = "little") -> Cs:
    a = arch.lower()
    endian = CS_MODE_BIG_ENDIAN if endianness == "big" else CS_MODE_LITTLE_ENDIAN
    if a in ("x86_64", "amd64", "x64"):
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
    elif a in ("x86", "i386", "ia32"):
        cs = Cs(CS_ARCH_X86, CS_MODE_32)
    elif a in ("arm64", "aarch64"):
        cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM | endian)
    elif a == "arm":
        cs = Cs(CS_ARCH_ARM, CS_MODE_ARM | endian)
    elif a == "mips":
        cs = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | endian)
    elif a == "riscv64":
        cs = Cs(CS_ARCH_RISCV, CS_MODE_RISCV64)
    elif a == "riscv32":
        cs = Cs(CS_ARCH_RISCV, CS_MODE_RISCV32)
    else:
        cs = Cs(CS_ARCH_X86, CS_MODE_64 if bits >= 64 else CS_MODE_32)
    cs.detail = True
    return cs


def _is_plausible_api_hash(val: int, metadata: BinaryMetadata) -> bool:
    """Filter out tiny constants, masks, powers of two, and mapped section addresses."""
    u32 = val & 0xFFFFFFFF
    if u32 < 0x10000 or u32 >= 0xFFFF0000:
        return False
    # Reject powers of two (e.g. 0x00010000, 0x10000000, 0x80000000)
    if (u32 & (u32 - 1)) == 0:
        return False
    # Reject contiguous low bitmasks (e.g. 0x000fffff, 0x00ffffff, 0x7fffffff)
    if (u32 & (u32 + 1)) == 0:
        return False
    # Reject contiguous high bitmasks (e.g. 0xfff00000, 0xff000000)
    inv = (~u32) & 0xFFFFFFFF
    if (inv & (inv + 1)) == 0:
        return False
    # Reject repeated-byte sentinels (e.g. 0x55555555, 0xaaaaaaaa, 0xcccccccc)
    if len(set(u32.to_bytes(4, "big"))) == 1:
        return False
    # Reject virtual addresses pointing inside mapped 32-bit binary sections
    for sec in metadata.sections:
        if sec.virtual_address >= 0x10000:
            sec_end = sec.virtual_address + max(sec.virtual_size, sec.raw_size)
            if sec.virtual_address <= u32 < sec_end:
                return False
    return True


def _read_u32_at_vaddr(data: bytes, metadata: BinaryMetadata, vaddr: int) -> int | None:
    off = vaddr_to_file_offset(vaddr, metadata)
    if off is None or off < 0 or off + 4 > len(data):
        return None
    fmt = ">I" if metadata.endianness == "big" else "<I"
    return int(struct.unpack(fmt, data[off : off + 4])[0])


def _arm64_canon_reg(reg_name: str) -> str | None:
    r = reg_name.lower()
    if r in ("wzr", "xzr", "sp", "wsp"):
        return None
    if len(r) >= 2 and r[0] in ("w", "x") and r[1:].isdigit():
        return f"r{r[1:]}"
    return None


def _extract_x86_immediates(
    insns: list[Any],
    data: bytes,
    metadata: BinaryMetadata,
) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for insn in insns:
        mnem = insn.mnemonic.lower()
        if mnem in _X86_CONTROL_MNEMS or mnem.startswith("j"):
            continue
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                raw_imm = int(op.imm)
                # Accept 32-bit unsigned or sign-extended 32-bit immediates; skip 64-bit pointers.
                if not (-0x80000000 <= raw_imm <= 0xFFFFFFFF):
                    continue
                if -0x10000 <= raw_imm < 0:
                    continue
                u32 = raw_imm & 0xFFFFFFFF
                if _is_plausible_api_hash(u32, metadata):
                    out.append((int(insn.address), u32))
            elif (
                op.type == X86_OP_MEM
                and op.size == 4
                and op.mem.base == X86_REG_RIP
                and mnem in ("mov", "cmp", "xor", "add", "sub", "test", "push")
            ):
                target_va = int(insn.address) + int(insn.size) + int(op.mem.disp)
                u32_mem = _read_u32_at_vaddr(data, metadata, target_va)
                if u32_mem is not None and _is_plausible_api_hash(u32_mem, metadata):
                    out.append((int(insn.address), u32_mem))
    return out


def _extract_arm64_immediates(
    insns: list[Any],
    data: bytes,
    metadata: BinaryMetadata,
) -> list[tuple[int, int]]:
    """Extract 32-bit constants synthesized via mov/movz/movn+movk or loaded from literal pools."""
    out: list[tuple[int, int]] = []
    # pending[canon_reg] = (insn_addr, current_val, is_64bit_const)
    pending: dict[str, tuple[int, int, bool]] = {}
    # addr_regs[canon_reg] = base virtual address tracked from adrp / add
    addr_regs: dict[str, int] = {}

    def _flush_reg(canon: str) -> None:
        entry = pending.pop(canon, None)
        if entry is None:
            return
        addr, val, is_64 = entry
        if not is_64 and _is_plausible_api_hash(val, metadata):
            out.append((addr, val & 0xFFFFFFFF))

    for insn in insns:
        mnem = insn.mnemonic.lower()
        ops = insn.operands
        if mnem in _ARM64_BRANCH_MNEMS or mnem.startswith("b."):
            # Flush pending constants before calls/branches (e.g. arg setup for bl resolve_api).
            for reg_key in list(pending.keys()):
                _flush_reg(reg_key)
            if mnem in ("bl", "blr"):
                addr_regs.clear()
            continue

        if not ops:
            continue

        dst_canon: str | None = None
        dst_name: str = ""
        if ops[0].type == ARM64_OP_REG:
            dst_name = insn.reg_name(ops[0].reg).lower()
            dst_canon = _arm64_canon_reg(dst_name)

        # 1. mov / movz / movn immediate start of a 32-bit constant
        if mnem in ("mov", "movz", "movn") and len(ops) == 2 and dst_canon and ops[1].type == ARM64_OP_IMM:
            _flush_reg(dst_canon)
            addr_regs.pop(dst_canon, None)
            raw_imm = int(ops[1].imm)
            shift = int(ops[1].shift.value) if ops[1].shift.value else 0
            if mnem == "movn":
                val = (~((raw_imm & 0xFFFF) << shift)) & 0xFFFFFFFF
            else:
                val = (raw_imm << shift) & 0xFFFFFFFF
            is_64 = shift >= 32 or (raw_imm > 0xFFFFFFFF or raw_imm < -0x80000000)
            pending[dst_canon] = (int(insn.address), val, is_64)
            continue

        # 2. movk merges the upper/lower 16-bit halfword into an existing register constant
        if mnem == "movk" and len(ops) == 2 and dst_canon and ops[1].type == ARM64_OP_IMM:
            addr_regs.pop(dst_canon, None)
            imm16 = int(ops[1].imm) & 0xFFFF
            shift = int(ops[1].shift.value) if ops[1].shift.value else 0
            prev = pending.get(dst_canon)
            if shift >= 32:
                if prev is not None:
                    pending[dst_canon] = (int(insn.address), prev[1], True)
            elif prev is not None and not prev[2]:
                mask = ~(0xFFFF << shift) & 0xFFFFFFFF
                combined = (prev[1] & mask) | (imm16 << shift)
                pending[dst_canon] = (int(insn.address), combined & 0xFFFFFFFF, False)
            continue

        # 3. adrp xDst, #page (track PC-relative constant pool addressing)
        if mnem == "adrp" and len(ops) == 2 and dst_canon and ops[1].type == ARM64_OP_IMM:
            _flush_reg(dst_canon)
            addr_regs[dst_canon] = int(ops[1].imm)
            continue

        # 4. add xDst, xSrc, #off
        if (
            mnem == "add"
            and len(ops) == 3
            and dst_canon
            and ops[1].type == ARM64_OP_REG
            and ops[2].type == ARM64_OP_IMM
        ):
            src_canon = _arm64_canon_reg(insn.reg_name(ops[1].reg))
            if src_canon and src_canon in addr_regs:
                _flush_reg(dst_canon)
                addr_regs[dst_canon] = addr_regs[src_canon] + int(ops[2].imm)
                continue

        # 5. ldr wDst, #literal_addr  OR  ldr wDst, [xBase, #disp]
        if mnem in ("ldr", "ldur") and len(ops) == 2 and dst_canon and dst_name.startswith("w"):
            _flush_reg(dst_canon)
            addr_regs.pop(dst_canon, None)
            if ops[1].type == ARM64_OP_IMM:
                u32_lit = _read_u32_at_vaddr(data, metadata, int(ops[1].imm))
                if u32_lit is not None and _is_plausible_api_hash(u32_lit, metadata):
                    out.append((int(insn.address), u32_lit))
                continue
            if ops[1].type == ARM64_OP_MEM and ops[1].mem.base != 0 and ops[1].mem.index == 0:
                base_canon = _arm64_canon_reg(insn.reg_name(ops[1].mem.base))
                if base_canon and base_canon in addr_regs:
                    ea = addr_regs[base_canon] + int(ops[1].mem.disp)
                    u32_pool = _read_u32_at_vaddr(data, metadata, ea)
                    if u32_pool is not None and _is_plausible_api_hash(u32_pool, metadata):
                        out.append((int(insn.address), u32_pool))
                continue

        # 6. Any other instruction reading a pending register flushes it; writing invalidates it.
        for idx, op in enumerate(ops):
            if op.type == ARM64_OP_REG:
                rc = _arm64_canon_reg(insn.reg_name(op.reg))
                if rc and rc in pending:
                    _flush_reg(rc)
                if idx == 0 and rc and mnem not in ("cmp", "cmn", "tst", "str", "stur", "stp"):
                    addr_regs.pop(rc, None)
            elif op.type == ARM64_OP_IMM:
                raw_imm = int(op.imm)
                if -0x80000000 <= raw_imm <= 0xFFFFFFFF and not (-0x10000 <= raw_imm < 0):
                    u32 = raw_imm & 0xFFFFFFFF
                    if _is_plausible_api_hash(u32, metadata):
                        out.append((int(insn.address), u32))

    for reg_key in list(pending.keys()):
        _flush_reg(reg_key)

    return out


def _extract_generic_immediates(
    insns: list[Any],
    metadata: BinaryMetadata,
) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for insn in insns:
        for op in getattr(insn, "operands", ()):
            imm = getattr(op, "imm", None)
            if imm is None:
                continue
            raw_imm = int(imm)
            if not (-0x80000000 <= raw_imm <= 0xFFFFFFFF) or (-0x10000 <= raw_imm < 0):
                continue
            u32 = raw_imm & 0xFFFFFFFF
            if _is_plausible_api_hash(u32, metadata):
                out.append((int(insn.address), u32))
    return out


def extract_candidate_hashes_from_function(
    sample_path: Path,
    metadata: BinaryMetadata,
    function_address: int,
    function_size: int = 512,
) -> list[tuple[int, int]]:
    """Disassemble a function with Capstone and extract ``(insn_address, imm32)`` hash candidates."""
    data = sample_path.read_bytes()
    mapped = vaddr_to_file_offset(function_address, metadata)
    raw_off = mapped if mapped is not None else max(0, function_address)
    if raw_off < 0 or raw_off >= len(data):
        raise ValueError(
            f"Function address 0x{function_address:x} (offset 0x{raw_off:x}) is outside sample bounds"
        )

    chunk = data[raw_off : raw_off + max(1, function_size)]
    arch = metadata.arch.lower()
    cs = _capstone_detailed(arch, bits=metadata.bits or 64, endianness=metadata.endianness)
    insns = list(cs.disasm(chunk, function_address))

    if arch in ("x86_64", "amd64", "x64", "x86", "i386", "ia32"):
        raw_pairs = _extract_x86_immediates(insns, data, metadata)
    elif arch in ("arm64", "aarch64"):
        raw_pairs = _extract_arm64_immediates(insns, data, metadata)
    else:
        raw_pairs = _extract_generic_immediates(insns, metadata)

    return list(dict.fromkeys(raw_pairs))


# ---------------------------------------------------------------------------
# Unicorn Dynamic Custom-Hash Resolution
# ---------------------------------------------------------------------------


def resolve_custom_hash_with_unicorn(
    sample_path: Path,
    metadata: BinaryMetadata,
    *,
    hash_function_address: int,
    target_hashes: list[int],
    candidate_names: list[str] | None = None,
    max_instructions: int = 4000,
    bits: int | None = None,
) -> list[ApiHashMatch]:
    """Dynamically resolve 32-bit or 64-bit custom API hashes by emulating the binary's hash function."""
    if not target_hashes:
        return []

    use_64 = bits == 64 or (bits is None and any(h > 0xFFFFFFFF for h in target_hashes))
    mask = 0xFFFFFFFFFFFFFFFF if use_64 else 0xFFFFFFFF
    hex_width = 16 if use_64 else 8

    ordered_targets = list(dict.fromkeys(h & mask for h in target_hashes))
    target_set = set(ordered_targets)
    names = (
        list(dict.fromkeys(candidate_names))
        if candidate_names is not None
        else list(_DEFAULT_LOOKUP_NAMES)
    )
    algo_label = f"custom@0x{hash_function_address:x}"

    hits_by_hash: dict[int, list[str]] = {h: [] for h in ordered_targets}
    matched_hashes: set[int] = set()
    consecutive_zero_insn_errors = 0

    for name in names:
        if not name:
            continue
        res = emulate_function(
            sample_path,
            metadata,
            start_address=hash_function_address,
            args=[name],
            max_instructions=max_instructions,
            enable_stubs=True,
        )
        if not res.ok:
            if res.instructions_executed == 0:
                consecutive_zero_insn_errors += 1
                if consecutive_zero_insn_errors >= 3:
                    break
            continue

        consecutive_zero_insn_errors = 0
        if res.return_value is None:
            continue
        hv = res.return_value & mask
        if hv in target_set:
            if name not in hits_by_hash[hv]:
                hits_by_hash[hv].append(name)
            matched_hashes.add(hv)
            if len(matched_hashes) == len(target_set):
                break

    matches: list[ApiHashMatch] = []
    for hv in ordered_targets:
        for api_name in hits_by_hash[hv]:
            matches.append(
                ApiHashMatch(
                    hash_value=hv,
                    hash_hex=f"0x{hv:0{hex_width}x}",
                    api_name=api_name,
                    algorithm=algo_label,
                    address=None,
                    verified_by="unicorn_dynamic",
                )
            )
    return matches


# ---------------------------------------------------------------------------
# Unified Sample Resolution & SQLite Annotation Persistence
# ---------------------------------------------------------------------------


def resolve_sample_api_hashes(
    sample_path: Path,
    sample_sha256: str,
    metadata: BinaryMetadata,
    *,
    hashes: list[int] | None = None,
    scan_function_address: int | None = None,
    scan_function_size: int = 1024,
    hash_function_address: int | None = None,
    algorithms: list[str] | None = None,
    extra_names: list[str] | None = None,
    seed: int | None = None,
    bits: int | None = None,
    max_instructions: int = 4000,
    store: SQLiteStore | None = None,
    persist_annotations: bool = True,
) -> ApiHashReport:
    """Resolve API hashes statically (32-bit) and/or dynamically via Unicorn (32-bit or 64-bit)."""
    selected_algos = _validate_algorithms(algorithms)
    algorithms_checked = list(selected_algos)

    raw_hashes = list(hashes or ())
    use_64 = bits == 64 or (bits is None and any(h > 0xFFFFFFFF for h in raw_hashes))
    hash_mask = 0xFFFFFFFFFFFFFFFF if use_64 else 0xFFFFFFFF

    ordered_hashes: list[int] = []
    seen_hashes: set[int] = set()
    hash_to_addrs: dict[int, list[int]] = {}

    for h in raw_hashes:
        hv = h & hash_mask
        if hv not in seen_hashes:
            seen_hashes.add(hv)
            ordered_hashes.append(hv)

    if scan_function_address is not None:
        extracted = extract_candidate_hashes_from_function(
            sample_path,
            metadata,
            scan_function_address,
            function_size=scan_function_size,
        )
        for insn_addr, imm32 in extracted:
            addrs = hash_to_addrs.setdefault(imm32, [])
            if insn_addr not in addrs:
                addrs.append(insn_addr)
            if imm32 not in seen_hashes:
                seen_hashes.add(imm32)
                ordered_hashes.append(imm32)

    all_matches: list[ApiHashMatch] = []
    statically_resolved: set[int] = set()

    static_query_hashes = [h for h in ordered_hashes if h <= 0xFFFFFFFF]
    if static_query_hashes and selected_algos:
        static_hits = lookup_api_hashes(
            static_query_hashes,
            algorithms=selected_algos,
            extra_names=extra_names,
            seed=seed,
        )
        for hit in static_hits:
            statically_resolved.add(hit.hash_value)
            hit_addrs = hash_to_addrs.get(hit.hash_value)
            if hit_addrs:
                for addr in hit_addrs:
                    all_matches.append(hit.model_copy(update={"address": addr}))
            else:
                all_matches.append(hit)

    if hash_function_address is not None:
        algo_label = f"custom@0x{hash_function_address:x}"
        algorithms_checked.append(algo_label)
        unresolved = [h for h in ordered_hashes if h not in statically_resolved]
        if unresolved:
            candidates = list(_DEFAULT_LOOKUP_NAMES)
            if extra_names:
                base_set = set(_DEFAULT_LOOKUP_NAMES)
                candidates.extend(n for n in dict.fromkeys(extra_names) if n and n not in base_set)
            dynamic_hits = resolve_custom_hash_with_unicorn(
                sample_path,
                metadata,
                hash_function_address=hash_function_address,
                target_hashes=unresolved,
                candidate_names=candidates,
                max_instructions=max_instructions,
                bits=64 if use_64 else 32,
            )
            for hit in dynamic_hits:
                dyn_addrs = hash_to_addrs.get(hit.hash_value)
                if dyn_addrs:
                    for addr in dyn_addrs:
                        all_matches.append(hit.model_copy(update={"address": addr}))
                else:
                    all_matches.append(hit)

    annotations_written = 0
    if store is not None and persist_annotations and all_matches:
        for match in all_matches:
            if match.address is not None:
                ann_addr = match.address
            elif scan_function_address is not None:
                ann_addr = scan_function_address
            elif hash_function_address is not None:
                ann_addr = hash_function_address
            else:
                ann_addr = 0
            store.add_annotation(
                AnnotationRecord(
                    id=f"ann_{uuid.uuid4().hex[:10]}",
                    sample_sha256=sample_sha256,
                    address=ann_addr,
                    kind="decoded_value",
                    value=f"{match.api_name} ({match.algorithm} {match.hash_hex})",
                    verified=True,
                    source="api_hash",
                )
            )
            annotations_written += 1

    return ApiHashReport(
        sample_sha256=sample_sha256,
        algorithms_checked=algorithms_checked,
        hashes_queried=len(ordered_hashes),
        matches=all_matches,
        annotations_written=annotations_written,
    )
