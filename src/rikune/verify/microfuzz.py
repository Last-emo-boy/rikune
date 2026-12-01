"""Coverage-guided Unicorn function micro-fuzzer."""

from __future__ import annotations

import contextlib
import random
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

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
from capstone.arm import ARM_OP_IMM
from capstone.arm64 import ARM64_OP_IMM
from capstone.mips import MIPS_OP_IMM
from capstone.x86 import X86_OP_IMM
from pydantic import BaseModel, Field
from unicorn import (
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_MEM_INVALID,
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
from unicorn.arm_const import (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
)
from unicorn.mips_const import (
    UC_MIPS_REG_A0,
    UC_MIPS_REG_A1,
    UC_MIPS_REG_A2,
    UC_MIPS_REG_A3,
    UC_MIPS_REG_V0,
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
from rikune.static.formats import parse_binary_metadata
from rikune.verify.peb import setup_windows_peb
from rikune.verify.stubs import STUB_BASE_32, STUB_BASE_64, STUB_CODE_SIZE, StubEngine
from rikune.verify.syscall import LinuxSyscallEngine
from rikune.verify.unicorn_emu import (
    _MEM_ACCESS_NAMES,
    HEAP_BASE,
    HEAP_BASE_32,
    HEAP_SIZE,
    PAGE_SIZE,
    SENTINEL_BASE,
    SENTINEL_BASE_32,
    STACK_BASE,
    STACK_BASE_32,
    STACK_SIZE,
    _align_up,
    _create_uc,
    _format_fault_diagnostic,
    _is_x86_family,
    _load_binary_segments,
    _map_range_safe,
    _parse_binary_with_owner,
    _printable_preview,
    _read_pc,
    _setup_call_frame,
)

INPUT_BASE_64 = 0x5FD0_0000_0000
INPUT_BASE_32 = 0x5FD0_0000

_MAX_CORPUS_SIZE = 256
_MAX_INTERESTING_FINDINGS = 64
_MAX_AUTO_DICT_TOKENS = 48
_MAX_SNAPSHOT_SECTION_SIZE = 64 * 1024
_MAX_TOTAL_SNAPSHOT_BYTES = 128 * 1024

_MAGIC_U8: tuple[int, ...] = (0x00, 0x01, 0x7F, 0x80, 0xFF)
_MAGIC_U16: tuple[int, ...] = (0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFF)
_MAGIC_U32: tuple[int, ...] = (0x00000000, 0x00000001, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
_PRINTABLE_MIN = 0x20
_PRINTABLE_MAX = 0x7E
_PRINTABLE_MAGIC: tuple[int, ...] = (
    ord(" "),
    ord("!"),
    ord("-"),
    ord("0"),
    ord("9"),
    ord("A"),
    ord("Z"),
    ord("_"),
    ord("a"),
    ord("z"),
    ord("~"),
)

_PRIORITY_IMM_MNEMS = frozenset(
    {"cmp", "cmn", "sub", "subs", "xor", "eor", "test", "tst", "and", "ands"}
)
_SECONDARY_IMM_MNEMS = frozenset({"mov", "movz", "movk", "add", "adds", "or", "orr"})


class FuzzFinding(BaseModel):
    """Single notable discovery produced by coverage-guided micro-fuzzing."""

    kind: Literal["target_hit", "return_match", "crash", "new_coverage"]
    iteration: int
    input_hex: str
    input_ascii: str | None = None
    return_value: int | None = None
    crash_pc: int | None = None
    crash_error: str | None = None
    coverage_edges: int = 0


class MicroFuzzResult(BaseModel):
    """Aggregate result of coverage-guided Unicorn function micro-fuzzing."""

    ok: bool
    arch: str
    start_address: int
    iterations_run: int
    elapsed_ms: float
    unique_pcs: int
    corpus_size: int
    target_hit: FuzzFinding | None = None
    return_match: FuzzFinding | None = None
    crashes: list[FuzzFinding] = Field(default_factory=list)
    interesting_inputs: list[FuzzFinding] = Field(default_factory=list)
    error: str | None = None


@dataclass(slots=True)
class _CorpusEntry:
    data: bytes
    edge_count: int
    depth: int = 0
    fuzz_count: int = 0


def _is_printable_bytes(data: bytes) -> bool:
    return bool(data) and all(_PRINTABLE_MIN <= b <= _PRINTABLE_MAX for b in data)


def _clamp_printable_byte(val: int) -> int:
    span = _PRINTABLE_MAX - _PRINTABLE_MIN + 1
    return _PRINTABLE_MIN + ((val - _PRINTABLE_MIN) % span)


def _random_byte(rng: random.Random, printable_only: bool) -> int:
    if printable_only:
        return rng.randint(_PRINTABLE_MIN, _PRINTABLE_MAX)
    return rng.randint(0, 255)


def _arg_regs_for_abi(arch: str, calling_convention: str) -> tuple[int, ...]:
    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        if calling_convention == "win64":
            return (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
        return (
            UC_X86_REG_RDI,
            UC_X86_REG_RSI,
            UC_X86_REG_RDX,
            UC_X86_REG_RCX,
            UC_X86_REG_R8,
            UC_X86_REG_R9,
        )
    if a in ("arm64", "aarch64"):
        return (
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X1,
            UC_ARM64_REG_X2,
            UC_ARM64_REG_X3,
            UC_ARM64_REG_X4,
            UC_ARM64_REG_X5,
            UC_ARM64_REG_X6,
            UC_ARM64_REG_X7,
        )
    if a in ("arm", "arm32", "thumb"):
        return (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
    if a in ("mips", "mips32", "mipsel", "mipsbe"):
        return (UC_MIPS_REG_A0, UC_MIPS_REG_A1, UC_MIPS_REG_A2, UC_MIPS_REG_A3)
    return ()


def _read_return_value(uc: Uc, arch: str) -> int:
    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        return int(uc.reg_read(UC_X86_REG_RAX))
    if a in ("x86", "i386", "ia32"):
        return int(uc.reg_read(UC_X86_REG_EAX))
    if a in ("arm64", "aarch64"):
        return int(uc.reg_read(UC_ARM64_REG_X0))
    if a in ("arm", "arm32", "thumb"):
        return int(uc.reg_read(UC_ARM_REG_R0))
    if a in ("mips", "mips32", "mipsel", "mipsbe"):
        return int(uc.reg_read(UC_MIPS_REG_V0))
    return 0


def _build_capstone_for_dict(arch: str, endianness: str) -> tuple[Cs, int] | None:
    a = arch.lower()
    cs_end = CS_MODE_BIG_ENDIAN if endianness == "big" else CS_MODE_LITTLE_ENDIAN
    if a in ("x86_64", "amd64", "x64"):
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        imm_type = X86_OP_IMM
    elif a in ("x86", "i386", "ia32"):
        cs = Cs(CS_ARCH_X86, CS_MODE_32)
        imm_type = X86_OP_IMM
    elif a in ("arm64", "aarch64"):
        cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM | cs_end)
        imm_type = ARM64_OP_IMM
    elif a in ("arm", "arm32", "thumb"):
        cs = Cs(CS_ARCH_ARM, CS_MODE_ARM | cs_end)
        imm_type = ARM_OP_IMM
    elif a in ("mips", "mips32", "mipsel", "mipsbe"):
        if a == "mipsbe":
            cs_end = CS_MODE_BIG_ENDIAN
        elif a == "mipsel":
            cs_end = CS_MODE_LITTLE_ENDIAN
        cs = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | cs_end)
        imm_type = MIPS_OP_IMM
    else:
        return None
    cs.detail = True
    return cs, imm_type


def _extract_auto_dictionary(
    uc: Uc,
    *,
    arch: str,
    endianness: str,
    start_address: int,
    scan_bytes: int,
    seed_inputs: list[bytes],
    printable_only: bool,
) -> list[bytes]:
    """Extract immediate comparison tokens from target code and substrings from seeds."""
    priority_tokens: list[bytes] = []
    secondary_tokens: list[bytes] = []
    seen: set[bytes] = set()

    def _add(tok: bytes, high_priority: bool) -> None:
        if not tok or tok in seen:
            return
        if printable_only and not _is_printable_bytes(tok):
            return
        seen.add(tok)
        if high_priority:
            priority_tokens.append(tok)
        else:
            secondary_tokens.append(tok)

    cs_pair = _build_capstone_for_dict(arch, endianness)
    if cs_pair is not None:
        cs, imm_type = cs_pair
        raw = b""
        read_len = max(16, min(scan_bytes, 1024))
        while read_len >= 16:
            try:
                raw = bytes(uc.mem_read(start_address, read_len))
                break
            except UcError:
                read_len //= 2
        if raw:
            big_end = endianness == "big" or arch.lower() == "mipsbe"
            pack16 = ">H" if big_end else "<H"
            pack32 = ">I" if big_end else "<I"
            for idx, insn in enumerate(cs.disasm(raw, start_address)):
                if idx >= 180:
                    break
                mnem = str(insn.mnemonic).lower()
                is_pri = mnem in _PRIORITY_IMM_MNEMS
                is_sec = mnem in _SECONDARY_IMM_MNEMS
                if not (is_pri or is_sec):
                    continue
                for op in insn.operands:
                    if op.type != imm_type:
                        continue
                    imm = int(op.imm)
                    if imm <= 0 or imm > 0xFFFF_FFFF:
                        continue
                    if imm <= 0xFF:
                        _add(bytes([imm]), is_pri)
                    elif imm <= 0xFFFF:
                        _add(struct.pack(pack16, imm), is_pri)
                    else:
                        _add(struct.pack(pack32, imm), is_pri)

    # Extract non-trivial printable runs from user-supplied seeds as secondary dictionary tokens.
    for seed in seed_inputs:
        run = bytearray()
        for b in seed:
            if _PRINTABLE_MIN <= b <= _PRINTABLE_MAX:
                run.append(b)
            else:
                if 2 <= len(run) <= 16 and len(set(run)) >= 2:
                    _add(bytes(run), False)
                run.clear()
        if 2 <= len(run) <= 16 and len(set(run)) >= 2:
            _add(bytes(run), False)

    combined = priority_tokens + secondary_tokens
    return combined[:_MAX_AUTO_DICT_TOKENS]


def _snapshot_writable_sections(
    uc: Uc,
    metadata: BinaryMetadata | None,
) -> list[tuple[int, bytes]]:
    """Snapshot small writable binary sections after relocation/stub setup for fast reset."""
    if metadata is None or not metadata.sections:
        return []
    snapshots: list[tuple[int, bytes]] = []
    total = 0
    for sec in metadata.sections:
        perms = (sec.permissions or "").lower()
        if "w" not in perms:
            continue
        if sec.name == "__PAGEZERO":
            continue
        size = int(max(sec.virtual_size, sec.raw_size))
        if size <= 0 or size > _MAX_SNAPSHOT_SECTION_SIZE:
            continue
        if total + size > _MAX_TOTAL_SNAPSHOT_BYTES:
            continue
        try:
            data = bytes(uc.mem_read(sec.virtual_address, size))
        except UcError:
            continue
        snapshots.append((sec.virtual_address, data))
        total += size
    return snapshots


def _build_initial_seeds(
    seed_inputs: list[bytes] | None,
    user_dict: list[bytes],
    *,
    min_len: int,
    max_len: int,
    printable_only: bool,
) -> list[bytes]:
    seeds: list[bytes] = []
    seen: set[bytes] = set()

    def _push(buf: bytes) -> None:
        if len(buf) > max_len:
            buf = buf[:max_len]
        if len(buf) < min_len:
            pad_byte = b"A" if printable_only else b"\x00"
            buf = buf + pad_byte * (min_len - len(buf))
        if buf not in seen:
            seen.add(buf)
            seeds.append(buf)

    if seed_inputs:
        for item in seed_inputs:
            _push(bytes(item))

    if not seeds:
        for target_len in (4, 8, 16):
            clamped = max(min_len, min(target_len, max_len))
            _push(b"A" * clamped)
        if not printable_only:
            clamped = max(min_len, min(4, max_len))
            _push(b"\x00" * clamped)

    for tok in user_dict[:4]:
        if printable_only and not _is_printable_bytes(tok):
            continue
        _push(tok)

    return seeds


def _apply_single_mutation(
    buf: bytearray,
    rng: random.Random,
    *,
    corpus: list[_CorpusEntry],
    user_dict: list[bytes],
    auto_dict: list[bytes],
    min_len: int,
    max_len: int,
    printable_only: bool,
    big_endian: bool,
) -> bytearray:
    """Apply one deterministic coverage-friendly mutation operator to `buf`."""
    has_user_dict = bool(user_dict)
    has_auto_dict = bool(auto_dict)
    can_splice = len(corpus) >= 2
    can_resize = min_len < max_len

    # Build weighted operator choices.
    ops: list[str] = ["byte_tweak", "byte_tweak", "bit_flip", "magic_int"]
    if has_user_dict:
        ops.extend(["dict_user", "dict_user", "dict_user"])
    if has_auto_dict:
        ops.extend(["dict_auto", "dict_auto", "dict_auto"])
    if can_resize:
        ops.extend(["grow", "shrink"])
    if can_splice:
        ops.append("splice")

    op = rng.choice(ops)

    # Ensure non-empty buffer for in-place mutations when possible.
    if not buf and op not in ("grow", "dict_user", "dict_auto", "splice"):
        if max_len > 0:
            buf.append(_random_byte(rng, printable_only))
        return buf

    if op == "bit_flip":
        idx = rng.randrange(len(buf))
        if printable_only:
            # Flip one of the low 6 bits and clamp into printable ASCII.
            bit = 1 << rng.randrange(6)
            buf[idx] = _clamp_printable_byte(buf[idx] ^ bit)
        else:
            bit = 1 << rng.randrange(8)
            buf[idx] ^= bit
        return buf

    if op == "byte_tweak":
        idx = rng.randrange(len(buf))
        if rng.random() < 0.35:
            delta = rng.choice((-2, -1, 1, 2))
            if printable_only:
                buf[idx] = _clamp_printable_byte(buf[idx] + delta)
            else:
                buf[idx] = (buf[idx] + delta) & 0xFF
        else:
            buf[idx] = _random_byte(rng, printable_only)
        return buf

    if op == "magic_int":
        if printable_only:
            idx = rng.randrange(len(buf))
            buf[idx] = rng.choice(_PRINTABLE_MAGIC)
            return buf
        widths = [1]
        if len(buf) >= 2:
            widths.append(2)
        if len(buf) >= 4:
            widths.append(4)
        width = rng.choice(widths)
        idx = rng.randrange(len(buf) - width + 1)
        if width == 1:
            buf[idx] = rng.choice(_MAGIC_U8)
        elif width == 2:
            fmt = ">H" if (big_endian and rng.random() < 0.7) else "<H"
            buf[idx : idx + 2] = struct.pack(fmt, rng.choice(_MAGIC_U16))
        else:
            fmt = ">I" if (big_endian and rng.random() < 0.7) else "<I"
            buf[idx : idx + 4] = struct.pack(fmt, rng.choice(_MAGIC_U32))
        return buf

    if op in ("dict_user", "dict_auto"):
        pool = user_dict if op == "dict_user" else auto_dict
        tok = rng.choice(pool)
        if len(tok) > max_len:
            tok = tok[:max_len]
        if not tok:
            return buf
        if len(buf) == 0:
            buf.extend(tok)
        elif rng.random() < 0.78:
            # Overwrite at an existing offset (biasing early offsets for headers/prefixes).
            if len(tok) > len(buf):
                buf[:] = tok
            else:
                max_off = len(buf) - len(tok)
                pos_roll = rng.random()
                if pos_roll < 0.25:
                    idx = 0
                elif pos_roll < 0.65 and max_off > 0:
                    idx = rng.randrange(min(max_off + 1, 8))
                else:
                    idx = rng.randrange(max_off + 1)
                buf[idx : idx + len(tok)] = tok
        else:
            # Insert token and clamp to max_len.
            idx = rng.randrange(len(buf) + 1)
            buf[idx:idx] = tok
            if len(buf) > max_len:
                del buf[max_len:]
        if len(buf) < min_len:
            fill = ord("A") if printable_only else 0
            buf.extend([fill] * (min_len - len(buf)))
        return buf

    if op == "grow":
        if len(buf) < max_len:
            add_n = min(rng.randint(1, 4), max_len - len(buf))
            extra = bytes(_random_byte(rng, printable_only) for _ in range(add_n))
            if rng.random() < 0.7:
                buf.extend(extra)
            else:
                idx = rng.randrange(len(buf) + 1)
                buf[idx:idx] = extra
        elif buf:
            idx = rng.randrange(len(buf))
            buf[idx] = _random_byte(rng, printable_only)
        return buf

    if op == "shrink":
        if len(buf) > min_len:
            drop_n = min(rng.randint(1, 4), len(buf) - min_len)
            if rng.random() < 0.6:
                del buf[-drop_n:]
            else:
                idx = rng.randrange(len(buf) - drop_n + 1)
                del buf[idx : idx + drop_n]
        elif buf:
            idx = rng.randrange(len(buf))
            buf[idx] = _random_byte(rng, printable_only)
        return buf

    # Splice with another corpus entry.
    other = rng.choice(corpus).data
    if not other or not buf:
        return buf
    cut1 = rng.randrange(len(buf) + 1)
    cut2 = rng.randrange(len(other) + 1)
    spliced = bytearray(buf[:cut1] + other[cut2:])
    if len(spliced) > max_len:
        del spliced[max_len:]
    while len(spliced) < min_len:
        spliced.append(_random_byte(rng, printable_only))
    return spliced


def _select_parent(corpus: list[_CorpusEntry], rng: random.Random) -> _CorpusEntry:
    """Bias selection toward the newest frontier entries while still exploring older ones."""
    if len(corpus) == 1:
        entry = corpus[0]
        entry.fuzz_count += 1
        return entry
    roll = rng.random()
    if roll < 0.65:
        entry = corpus[-1]
    elif roll < 0.82 and len(corpus) >= 2:
        entry = corpus[-2]
    else:
        entry = rng.choice(corpus)
    entry.fuzz_count += 1
    return entry


def _mutate_from_corpus(
    corpus: list[_CorpusEntry],
    rng: random.Random,
    *,
    user_dict: list[bytes],
    auto_dict: list[bytes],
    min_len: int,
    max_len: int,
    printable_only: bool,
    big_endian: bool,
    seen_inputs: set[bytes],
) -> bytes:
    parent = _select_parent(corpus, rng)
    candidate = parent.data
    for _ in range(6):
        buf = bytearray(parent.data)
        steps = 1 if rng.random() < 0.78 else rng.randint(2, 3)
        for _ in range(steps):
            buf = _apply_single_mutation(
                buf,
                rng,
                corpus=corpus,
                user_dict=user_dict,
                auto_dict=auto_dict,
                min_len=min_len,
                max_len=max_len,
                printable_only=printable_only,
                big_endian=big_endian,
            )
        if printable_only:
            for i in range(len(buf)):
                if not (_PRINTABLE_MIN <= buf[i] <= _PRINTABLE_MAX):
                    buf[i] = _clamp_printable_byte(buf[i])
        candidate = bytes(buf)
        if candidate not in seen_inputs:
            return candidate
    return candidate


def _matches_return_value(actual: int, target: int, is_64: bool) -> bool:
    if actual == target:
        return True
    mask = 0xFFFF_FFFF_FFFF_FFFF if is_64 else 0xFFFF_FFFF
    if (actual & mask) == (target & mask):
        return True
    # Also accept matching 32-bit C `int` return values on 64-bit targets when target fits in int32.
    if is_64 and -0x8000_0000 <= target <= 0xFFFF_FFFF:
        return (actual & 0xFFFF_FFFF) == (target & 0xFFFF_FFFF)
    return False


def microfuzz_function(
    sample_path: Path | None = None,
    *,
    metadata: BinaryMetadata | None = None,
    code_bytes: bytes | None = None,
    arch: str = "x86_64",
    start_address: int = 0x100000,
    max_iterations: int = 400,
    max_instructions: int = 4000,
    input_arg_index: int = 0,
    pass_length_arg: bool = True,
    min_len: int = 1,
    max_len: int = 64,
    seed_inputs: list[bytes] | None = None,
    dictionary: list[bytes] | None = None,
    target_address: int | None = None,
    target_return_value: int | None = None,
    printable_only: bool = False,
    rng_seed: int = 1337,
    calling_convention: str | None = None,
) -> MicroFuzzResult:
    """Run a coverage-guided Unicorn micro-fuzzer against a binary function or raw code bytes."""
    t_start = time.perf_counter()

    if sample_path is None and code_bytes is None:
        return MicroFuzzResult(
            ok=False,
            arch=arch,
            start_address=start_address,
            iterations_run=0,
            elapsed_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
            unique_pcs=0,
            corpus_size=0,
            error="Either sample_path or code_bytes must be provided.",
        )

    eff_meta: BinaryMetadata | None = metadata
    if sample_path is not None:
        sample_path = Path(sample_path)
        if not sample_path.exists():
            return MicroFuzzResult(
                ok=False,
                arch=arch,
                start_address=start_address,
                iterations_run=0,
                elapsed_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                unique_pcs=0,
                corpus_size=0,
                error=f"Sample path does not exist: {sample_path}",
            )
        if eff_meta is None:
            try:
                eff_meta = parse_binary_metadata(sample_path)
            except Exception as exc:
                return MicroFuzzResult(
                    ok=False,
                    arch=arch,
                    start_address=start_address,
                    iterations_run=0,
                    elapsed_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    unique_pcs=0,
                    corpus_size=0,
                    error=f"Failed to parse binary metadata: {exc}",
                )

    eff_arch = (
        eff_meta.arch
        if (sample_path is not None and eff_meta is not None and eff_meta.arch not in ("", "unknown"))
        else arch
    )
    eff_arch_l = eff_arch.lower()
    endianness = eff_meta.endianness if eff_meta is not None else "little"
    big_endian = endianness == "big" or eff_arch_l == "mipsbe"

    cc = calling_convention or (
        "win64"
        if eff_meta is not None
        and eff_meta.file_format == "pe"
        and eff_arch_l in ("x86_64", "amd64", "x64")
        else "cdecl"
        if eff_arch_l in ("x86", "i386", "ia32")
        else "sysv"
    )

    min_len = max(0, int(min_len))
    max_len = max(min_len, int(max_len))
    max_iterations = max(0, int(max_iterations))
    max_instructions = max(1, int(max_instructions))
    input_arg_index = max(0, int(input_arg_index))

    try:
        uc, is_64 = _create_uc(eff_arch, endianness)
    except ValueError as exc:
        return MicroFuzzResult(
            ok=False,
            arch=eff_arch,
            start_address=start_address,
            iterations_run=0,
            elapsed_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
            unique_pcs=0,
            corpus_size=0,
            error=str(exc),
        )

    mapped: list[tuple[int, int]] = []
    _lief_owner: Any = None
    parsed_bin: Any = None
    if sample_path is not None and eff_meta is not None:
        _lief_owner, parsed_bin = _parse_binary_with_owner(sample_path, eff_meta)
        mapped = _load_binary_segments(uc, sample_path, eff_meta, parsed=parsed_bin, is_64=is_64)
    elif code_bytes is not None:
        _map_range_safe(uc, mapped, start_address, max(len(code_bytes), PAGE_SIZE))
        uc.mem_write(start_address, code_bytes)

    stack_base = STACK_BASE if is_64 else STACK_BASE_32
    heap_base = HEAP_BASE if is_64 else HEAP_BASE_32
    sentinel = SENTINEL_BASE if is_64 else SENTINEL_BASE_32
    input_base = INPUT_BASE_64 if is_64 else INPUT_BASE_32
    input_region_size = _align_up(max(max_len + 16, PAGE_SIZE))

    _map_range_safe(uc, mapped, stack_base, STACK_SIZE)
    _map_range_safe(uc, mapped, heap_base, HEAP_SIZE)
    _map_range_safe(uc, mapped, sentinel, PAGE_SIZE)
    # Dedicated input page(s); adjacent pages remain unmapped as overflow guard pages.
    _map_range_safe(uc, mapped, input_base, input_region_size)

    img_base = (
        (eff_meta.image_base or (0x0000_0001_4000_0000 if is_64 else 0x0040_0000))
        if eff_meta is not None
        else start_address
    )

    syscall_engine: LinuxSyscallEngine | None = None
    brk_base = heap_base + HEAP_SIZE + 0x10_000
    mmap_base = brk_base + 0x100_0000
    if eff_meta is None or eff_meta.file_format in ("elf", "raw"):
        syscall_engine = LinuxSyscallEngine(
            uc,
            arch=eff_arch,
            is_64=is_64,
            endianness=endianness,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            brk_base=brk_base,
            mmap_base=mmap_base,
        )
        syscall_engine.install()

    stub_engine: StubEngine | None = None
    stub_base = STUB_BASE_64 if is_64 else STUB_BASE_32
    stub_end = stub_base + STUB_CODE_SIZE
    if eff_arch_l in ("x86_64", "amd64", "x64", "x86", "i386", "ia32", "arm64", "aarch64"):
        stub_engine = StubEngine(
            uc,
            arch=eff_arch,
            calling_convention=cc,
            is_64=is_64,
            heap_cursor=heap_base + PAGE_SIZE,
            heap_end=heap_base + HEAP_SIZE,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            image_base=img_base,
        )
        if _is_x86_family(eff_arch):
            stub_engine.setup_peb(
                image_base=img_base,
                stack_base=stack_base,
                stack_top=stack_base + STACK_SIZE,
            )
        if eff_meta is not None:
            stub_engine.install_binary_imports(parsed_bin, eff_meta)
    elif _is_x86_family(eff_arch):
        setup_windows_peb(
            uc,
            is_64=is_64,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            image_base=img_base,
            stack_base=stack_base,
            stack_top=stack_base + STACK_SIZE,
        )

    writable_snapshots = _snapshot_writable_sections(uc, eff_meta)

    # Set up clean base call frame and snapshot CPU registers for fast per-iteration restore.
    _setup_call_frame(
        uc,
        arch=eff_arch,
        calling_convention=cc,
        stack_base=stack_base,
        sentinel=sentinel,
        args=[],
        registers=None,
        heap_cursor=heap_base,
    )
    base_ctx = uc.context_save()

    arg_regs = _arg_regs_for_abi(eff_arch, cc)
    needed_args = input_arg_index + (2 if pass_length_arg else 1)
    use_fast_reg_args = bool(arg_regs) and needed_args <= len(arg_regs)
    sentinel_bytes = struct.pack("<Q" if is_64 else "<I", sentinel)
    base_sp = (
        int(uc.reg_read(UC_X86_REG_RSP))
        if eff_arch_l in ("x86_64", "amd64", "x64")
        else int(uc.reg_read(UC_X86_REG_ESP))
        if eff_arch_l in ("x86", "i386", "ia32")
        else 0
    )

    user_dict: list[bytes] = []
    seen_dict: set[bytes] = set()
    for raw_tok in dictionary or []:
        tok = bytes(raw_tok)
        if not tok or tok in seen_dict:
            continue
        if printable_only and not _is_printable_bytes(tok):
            continue
        seen_dict.add(tok)
        user_dict.append(tok)

    initial_seeds = _build_initial_seeds(
        seed_inputs,
        user_dict,
        min_len=min_len,
        max_len=max_len,
        printable_only=printable_only,
    )
    auto_dict = _extract_auto_dictionary(
        uc,
        arch=eff_arch,
        endianness=endianness,
        start_address=start_address,
        scan_bytes=len(code_bytes) if code_bytes is not None else 1024,
        seed_inputs=[bytes(s) for s in (seed_inputs or [])],
        printable_only=printable_only,
    )

    if max_iterations == 0:
        return MicroFuzzResult(
            ok=True,
            arch=eff_arch,
            start_address=start_address,
            iterations_run=0,
            elapsed_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
            unique_pcs=0,
            corpus_size=0,
        )

    # Coverage and event state updated inside lightweight Unicorn hooks.
    global_pcs: set[int] = set()
    global_edges: set[tuple[int, int]] = set()
    run_pcs: set[int] = set()
    run_edges: set[tuple[int, int]] = set()
    prev_bb = 0
    hit_target = False
    last_mem_fault: dict[str, Any] | None = None

    def _on_block(_emu: Uc, address: int, _size: int, _user: Any) -> None:
        nonlocal prev_bb
        addr = int(address)
        if addr == sentinel or (stub_base <= addr < stub_end):
            return
        run_pcs.add(addr)
        run_edges.add((prev_bb, addr))
        prev_bb = addr

    def _on_target_hit(emu: Uc, _address: int, _size: int, _user: Any) -> None:
        nonlocal hit_target
        hit_target = True
        emu.emu_stop()

    def _on_mem_invalid(
        emu: Uc, access: int, address: int, size: int, _value: int, _user: Any
    ) -> bool:
        nonlocal last_mem_fault
        last_mem_fault = {
            "access": _MEM_ACCESS_NAMES.get(int(access), f"INVALID({access})"),
            "fault_address": int(address),
            "size": int(size),
            "pc": _read_pc(emu, eff_arch),
        }
        return False

    uc.hook_add(UC_HOOK_BLOCK, _on_block)
    if target_address is not None:
        uc.hook_add(
            UC_HOOK_CODE,
            _on_target_hit,
            begin=target_address,
            end=target_address,
        )
    uc.hook_add(UC_HOOK_MEM_INVALID, _on_mem_invalid)

    rng = random.Random(rng_seed)
    corpus: list[_CorpusEntry] = []
    seen_inputs: set[bytes] = set()
    seen_crash_pcs: set[int] = set()
    crashes: list[FuzzFinding] = []
    interesting_inputs: list[FuzzFinding] = []
    target_finding: FuzzFinding | None = None
    return_finding: FuzzFinding | None = None

    prev_written_len = 0
    iterations_run = 0
    pending_seeds = list(initial_seeds)

    for iteration in range(1, max_iterations + 1):
        if pending_seeds:
            payload = pending_seeds.pop(0)
        elif corpus:
            payload = _mutate_from_corpus(
                corpus,
                rng,
                user_dict=user_dict,
                auto_dict=auto_dict,
                min_len=min_len,
                max_len=max_len,
                printable_only=printable_only,
                big_endian=big_endian,
                seen_inputs=seen_inputs,
            )
        else:
            payload = b"A" * max(min_len, min(4, max_len))

        if len(seen_inputs) < max(max_iterations * 2, 4096):
            seen_inputs.add(payload)

        # Reset per-iteration CPU, stub, syscall, and writable-section state.
        uc.context_restore(base_ctx)
        if writable_snapshots:
            for snap_addr, snap_bytes in writable_snapshots:
                uc.mem_write(snap_addr, snap_bytes)
        if stub_engine is not None:
            stub_engine.heap_cursor = stub_engine.heap_base
            stub_engine.calls.clear()
            stub_engine.total_calls = 0
            stub_engine.stdout.clear()
            stub_engine.last_error = None
            stub_engine.stopped_by_stub = None
        if syscall_engine is not None:
            syscall_engine.brk_cur = brk_base
            syscall_engine.mmap_cur = mmap_base
            syscall_engine.stdout.clear()
            syscall_engine.calls.clear()
            syscall_engine.exited = False
            syscall_engine.exit_code = None

        # Write mutated input buffer with NUL terminator and clear stale tail bytes.
        write_buf = payload + b"\x00"
        if len(write_buf) < prev_written_len:
            write_buf = write_buf + b"\x00" * (prev_written_len - len(write_buf))
        uc.mem_write(input_base, write_buf)
        prev_written_len = len(payload) + 1

        # Prepare ABI arguments and return sentinel.
        if use_fast_reg_args:
            if eff_arch_l in ("x86_64", "amd64", "x64"):
                uc.mem_write(base_sp, sentinel_bytes)
            for arg_idx in range(needed_args):
                if arg_idx == input_arg_index:
                    val = input_base
                elif pass_length_arg and arg_idx == input_arg_index + 1:
                    val = len(payload)
                else:
                    val = 0
                uc.reg_write(arg_regs[arg_idx], val)
        else:
            call_args: list[int] = [0] * needed_args
            call_args[input_arg_index] = input_base
            if pass_length_arg:
                call_args[input_arg_index + 1] = len(payload)
            _setup_call_frame(
                uc,
                arch=eff_arch,
                calling_convention=cc,
                stack_base=stack_base,
                sentinel=sentinel,
                args=call_args,
                registers=None,
                heap_cursor=heap_base,
            )

        run_pcs.clear()
        run_edges.clear()
        prev_bb = 0
        hit_target = False
        last_mem_fault = None

        crashed = False
        crash_pc: int | None = None
        crash_error: str | None = None

        try:
            uc.emu_start(start_address, sentinel, count=max_instructions)
        except UcError as exc:
            crashed = True
            crash_pc = (
                int(last_mem_fault["pc"])
                if last_mem_fault is not None
                else _read_pc(uc, eff_arch)
            )
            crash_error, _fault_info = _format_fault_diagnostic(
                uc, eff_arch, exc, last_mem_fault
            )

        iterations_run = iteration

        if not crashed and stub_engine is not None:
            if stub_engine.last_error is not None:
                crashed = True
                crash_pc = _read_pc(uc, eff_arch)
                crash_error = stub_engine.last_error
            elif stub_engine.stopped_by_stub == "__stack_chk_fail":
                crashed = True
                crash_pc = _read_pc(uc, eff_arch)
                crash_error = "stack canary violation (__stack_chk_fail)"

        # Update coverage maps and corpus.
        new_pcs = run_pcs - global_pcs
        new_edges = run_edges - global_edges
        discovered_new_cov = bool(new_pcs or new_edges)
        if discovered_new_cov:
            global_pcs.update(new_pcs)
            global_edges.update(new_edges)

        ret_val: int | None = None
        end_pc = _read_pc(uc, eff_arch)
        if not crashed:
            with contextlib.suppress(UcError):
                ret_val = _read_return_value(uc, eff_arch)

        if discovered_new_cov and len(corpus) < _MAX_CORPUS_SIZE:
            corpus.append(
                _CorpusEntry(
                    data=payload,
                    edge_count=len(run_edges),
                    depth=len(corpus),
                )
            )
            if len(interesting_inputs) < _MAX_INTERESTING_FINDINGS:
                interesting_inputs.append(
                    FuzzFinding(
                        kind="new_coverage",
                        iteration=iteration,
                        input_hex=payload.hex(),
                        input_ascii=_printable_preview(payload),
                        return_value=ret_val if not crashed else None,
                        coverage_edges=len(global_edges),
                    )
                )

        # Objective 1: target_address reached -> capture and stop early.
        if hit_target:
            target_finding = FuzzFinding(
                kind="target_hit",
                iteration=iteration,
                input_hex=payload.hex(),
                input_ascii=_printable_preview(payload),
                return_value=ret_val,
                coverage_edges=len(global_edges),
            )
            break

        # Objective 2: target_return_value matched on clean return -> capture and stop early.
        if (
            target_return_value is not None
            and not crashed
            and ret_val is not None
            and end_pc == sentinel
            and _matches_return_value(ret_val, target_return_value, is_64)
        ):
            return_finding = FuzzFinding(
                kind="return_match",
                iteration=iteration,
                input_hex=payload.hex(),
                input_ascii=_printable_preview(payload),
                return_value=ret_val,
                coverage_edges=len(global_edges),
            )
            break

        # Objective 3: memory fault / crash -> record deduplicated by crash_pc.
        if crashed and crash_pc is not None and crash_pc not in seen_crash_pcs:
            seen_crash_pcs.add(crash_pc)
            crashes.append(
                FuzzFinding(
                    kind="crash",
                    iteration=iteration,
                    input_hex=payload.hex(),
                    input_ascii=_printable_preview(payload),
                    crash_pc=crash_pc,
                    crash_error=crash_error,
                    coverage_edges=len(global_edges),
                )
            )

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    return MicroFuzzResult(
        ok=True,
        arch=eff_arch,
        start_address=start_address,
        iterations_run=iterations_run,
        elapsed_ms=elapsed_ms,
        unique_pcs=len(global_pcs),
        corpus_size=len(corpus),
        target_hit=target_finding,
        return_match=return_finding,
        crashes=crashes,
        interesting_inputs=interesting_inputs,
    )
