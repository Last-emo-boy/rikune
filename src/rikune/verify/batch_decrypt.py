"""Automated batch string/payload decryption across all call-sites of a decryptor function."""

from __future__ import annotations

import re
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from capstone import (
    CS_ARCH_ARM64,
    CS_ARCH_X86,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    CS_MODE_BIG_ENDIAN,
    CS_MODE_LITTLE_ENDIAN,
    Cs,
)
from capstone.arm64 import ARM64_OP_IMM
from capstone.x86 import X86_OP_IMM
from pydantic import BaseModel, Field

from rikune.backends.base import DecompilerBackend
from rikune.backends.rizin import parse_address
from rikune.core.models import AnnotationRecord, BinaryMetadata, EmulationResult, FunctionInfo
from rikune.core.store import SQLiteStore
from rikune.static.disasm import vaddr_to_file_offset
from rikune.verify.peb import (
    KERNEL32_EXPORTS,
    NTDLL_EXPORTS,
    SYNTHETIC_KERNEL32_BASE_32,
    SYNTHETIC_KERNEL32_BASE_64,
    SYNTHETIC_NTDLL_BASE_32,
    SYNTHETIC_NTDLL_BASE_64,
    SYNTHETIC_TRAMPOLINE_RVA,
    SYNTHETIC_TRAMPOLINE_STRIDE,
)
from rikune.verify.stubs import STUB_BASE_32, STUB_BASE_64, STUB_CODE_SIZE
from rikune.verify.unicorn_emu import (
    HEAP_BASE,
    HEAP_BASE_32,
    HEAP_SIZE,
    PAGE_SIZE,
    STACK_BASE,
    STACK_BASE_32,
    STACK_SIZE,
    emulate_function,
)

# Reserved scratch buffer slots live inside [heap_base, heap_base + PAGE_SIZE),
# which emulate_function maps RWX and StubEngine leaves untouched (bump heap starts at +PAGE_SIZE).
_SCRATCH_SLOT_SIZE = 0x200
_MAX_SCRATCH_SLOTS = PAGE_SIZE // _SCRATCH_SLOT_SIZE
_SCRATCH_READ_LEN = 256
_MAX_FUNC_DISASM_BYTES = 128 * 1024
_DEFAULT_FUNC_SCAN_BYTES = 4096
_EXTENDED_WINDOW_INSNS = 96

_ARM64_CALL_MNEMS = frozenset({"bl", "blr", "blraa", "blraaz", "blrab", "blrabz"})
_ARM64_BRANCH_MNEMS = frozenset(
    {"b", "br", "braa", "braaz", "brab", "brabz", "cbz", "cbnz", "tbz", "tbnz"}
)
_ARM64_STOP_MNEMS = frozenset({"ret", "retaa", "retab", "eret", "svc", "hvc", "smc", "brk", "hlt", "udf"})

_X86_CALL_MNEMS = frozenset({"call", "callq", "lcall"})
_X86_STOP_MNEMS = frozenset(
    {
        "ret",
        "retq",
        "retn",
        "retf",
        "iret",
        "iretd",
        "iretq",
        "syscall",
        "sysenter",
        "int",
        "int3",
        "ud2",
        "hlt",
    }
)
_X86_LOOP_MNEMS = frozenset({"loop", "loope", "loopne", "loopz", "loopnz"})

_HEX_IMM_RE = re.compile(r"#?(0x[0-9a-fA-F]+)")
_ARM64_FP_REF_RE = re.compile(r"\b(?:x29|fp)\b")
_ARM64_DST_REG_RE = re.compile(r"^\s*([xw]\d+)\s*,")

_SYNTHETIC_PEB_RANGE_64 = (0x7FF0_0000_0000, 0x7FF0_0010_0000)
_SYNTHETIC_PEB_RANGE_32 = (0x7700_0000, 0x7710_0000)


def _build_synthetic_peb_symbol_map() -> dict[int, str]:
    """Map synthetic PEB DLL bases and export trampolines to deterministic symbol names."""
    table: dict[int, str] = {
        SYNTHETIC_NTDLL_BASE_64: "ntdll.dll",
        SYNTHETIC_KERNEL32_BASE_64: "kernel32.dll",
        SYNTHETIC_NTDLL_BASE_32: "ntdll.dll",
        SYNTHETIC_KERNEL32_BASE_32: "kernel32.dll",
    }
    for dll_name, dll_base, exports in (
        ("ntdll.dll", SYNTHETIC_NTDLL_BASE_64, NTDLL_EXPORTS),
        ("kernel32.dll", SYNTHETIC_KERNEL32_BASE_64, KERNEL32_EXPORTS),
        ("ntdll.dll", SYNTHETIC_NTDLL_BASE_32, NTDLL_EXPORTS),
        ("kernel32.dll", SYNTHETIC_KERNEL32_BASE_32, KERNEL32_EXPORTS),
    ):
        for idx, api_name in enumerate(sorted(set(exports))):
            tramp_va = dll_base + SYNTHETIC_TRAMPOLINE_RVA + idx * SYNTHETIC_TRAMPOLINE_STRIDE
            table[tramp_va] = f"{dll_name}!{api_name}"
    return table


_SYNTHETIC_PEB_SYMBOL_MAP: dict[int, str] = _build_synthetic_peb_symbol_map()


def _resolve_synthetic_return_symbol(ret_val: int, emu: EmulationResult) -> str | None:
    """Resolve return values pointing into synthetic PEB DLLs or Unicorn stub slots."""
    peb_sym = _SYNTHETIC_PEB_SYMBOL_MAP.get(ret_val)
    if peb_sym is not None:
        return peb_sym

    in_stub_64 = STUB_BASE_64 <= ret_val < STUB_BASE_64 + STUB_CODE_SIZE
    in_stub_32 = STUB_BASE_32 <= ret_val < STUB_BASE_32 + STUB_CODE_SIZE
    if in_stub_64 or in_stub_32:
        stub_calls = emu.memory_reads.get("__stub_calls__")
        if isinstance(stub_calls, dict):
            for call in stub_calls.get("calls", ()):
                if (
                    isinstance(call, dict)
                    and call.get("address") == ret_val
                    and call.get("symbol")
                ):
                    return str(call["symbol"])
        return f"resolved_ptr:0x{ret_val:x}"

    in_peb_64 = _SYNTHETIC_PEB_RANGE_64[0] <= ret_val < _SYNTHETIC_PEB_RANGE_64[1]
    in_peb_32 = _SYNTHETIC_PEB_RANGE_32[0] <= ret_val < _SYNTHETIC_PEB_RANGE_32[1]
    if in_peb_64 or in_peb_32:
        return f"resolved_ptr:0x{ret_val:x}"

    return None


class CallSiteRecovery(BaseModel):
    """Recovered arguments and emulated decryption output for a single call-site."""

    call_site: int
    caller_address: int
    caller_name: str
    recovered_args: dict[str, int] = Field(default_factory=dict)
    emulation_ok: bool
    decoded_text: str | None = None
    decoded_hex: str | None = None
    return_value: int | None = None
    error: str | None = None


class BatchDecryptResult(BaseModel):
    """Aggregate result of batch decryptor emulation across all discovered call-sites."""

    sample_sha256: str
    target_address: int
    target_name: str
    total_call_sites: int
    succeeded: int
    results: list[CallSiteRecovery] = Field(default_factory=list)
    annotations_written: int = 0


@dataclass(slots=True)
class _DecodedInsn:
    address: int
    size: int
    mnemonic: str
    op_str: str
    branch_target: int | None


@dataclass(slots=True)
class _CallSiteInfo:
    call_site: int
    call_idx: int
    caller_address: int
    caller_name: str
    caller_insns: list[_DecodedInsn]
    block_leaders: set[int]


def _normalize_arch(arch: str) -> str:
    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if a in ("x86", "i386", "ia32"):
        return "x86"
    if a in ("arm64", "aarch64"):
        return "arm64"
    return a


def _resolve_calling_convention(
    arch: str,
    metadata: BinaryMetadata,
    calling_convention: str | None,
) -> str:
    if calling_convention:
        return calling_convention.lower()
    if metadata.file_format == "pe" and arch == "x86_64":
        return "win64"
    if arch == "x86":
        return "cdecl"
    return "sysv"


def _create_capstone(arch: str, endianness: str = "little") -> Cs:
    endian = CS_MODE_BIG_ENDIAN if endianness == "big" else CS_MODE_LITTLE_ENDIAN
    if arch == "x86_64":
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
    elif arch == "x86":
        cs = Cs(CS_ARCH_X86, CS_MODE_32)
    elif arch == "arm64":
        cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM | endian)
    else:
        raise ValueError(f"Unsupported architecture for batch decryption: {arch}")
    cs.detail = True
    return cs


def _strip_symbol_prefix(name: str) -> str:
    for prefix in ("sym.imp.", "sym._", "sym.", "fcn."):
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name.lstrip("_")


def _resolve_target_function(
    functions: list[FunctionInfo],
    target: str | int,
    sample_sha256: str,
) -> tuple[int, str]:
    addr = parse_address(target)
    if addr is not None:
        for fn in functions:
            if fn.address == addr or (fn.size > 0 and fn.address <= addr < fn.address + fn.size):
                return fn.address, fn.name
        return addr, f"sub_{addr:x}"

    needle = str(target).strip()
    needle_lower = needle.lower()

    for fn in functions:
        if fn.name == needle:
            return fn.address, fn.name

    for fn in functions:
        clean = _strip_symbol_prefix(fn.name).lower()
        if clean == needle_lower or (
            needle_lower == "main" and fn.name in ("entry0", "main", "sym._main", "_main")
        ):
            return fn.address, fn.name

    for fn in functions:
        if needle_lower in fn.name.lower():
            return fn.address, fn.name

    raise KeyError(f"Target function '{target}' not found in sample {sample_sha256[:12]}")


def _is_direct_call_or_tail_call(arch: str, insn: _DecodedInsn, target_address: int) -> bool:
    if insn.branch_target != target_address:
        return False
    mnem = insn.mnemonic
    if arch == "arm64":
        return mnem in ("bl", "b")
    return mnem in ("call", "callq", "jmp", "jmpq")


def _is_call_mnemonic(arch: str, mnemonic: str) -> bool:
    if arch == "arm64":
        return mnemonic in _ARM64_CALL_MNEMS
    return mnemonic in _X86_CALL_MNEMS


def _is_non_call_control_flow(arch: str, mnemonic: str) -> bool:
    if arch == "arm64":
        return (
            mnemonic in _ARM64_BRANCH_MNEMS
            or mnemonic.startswith("b.")
            or mnemonic in _ARM64_STOP_MNEMS
        )
    if mnemonic in _X86_STOP_MNEMS or mnemonic in _X86_LOOP_MNEMS:
        return True
    return mnemonic.startswith("j")


def _is_control_flow(arch: str, mnemonic: str) -> bool:
    return _is_call_mnemonic(arch, mnemonic) or _is_non_call_control_flow(arch, mnemonic)


def _extract_branch_target(arch: str, insn: Any) -> int | None:
    mnem = str(getattr(insn, "mnemonic", "")).lower()
    if arch == "arm64":
        if not (mnem in ("bl", "b", "cbz", "cbnz", "tbz", "tbnz") or mnem.startswith("b.")):
            return None
        operands: list[Any] = list(getattr(insn, "operands", ()))
        imms = [int(op.imm) for op in operands if op.type == ARM64_OP_IMM]
        if imms:
            return imms[-1]
    else:
        if not (mnem in ("call", "callq", "jmp", "jmpq") or mnem.startswith("j") or mnem in _X86_LOOP_MNEMS):
            return None
        operands = list(getattr(insn, "operands", ()))
        if len(operands) == 1 and operands[0].type == X86_OP_IMM:
            return int(operands[0].imm)

    op_str = str(getattr(insn, "op_str", ""))
    matches = _HEX_IMM_RE.findall(op_str)
    if matches:
        try:
            return int(matches[-1], 16)
        except ValueError:
            return None
    return None


def _read_vaddr_bytes(
    raw_binary: bytes,
    metadata: BinaryMetadata,
    vaddr: int,
    max_len: int,
) -> bytes:
    if max_len <= 0:
        return b""
    for sec in metadata.sections:
        sec_end = sec.virtual_address + max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= vaddr < sec_end:
            delta = vaddr - sec.virtual_address
            if delta >= sec.raw_size:
                return b""
            avail = min(max_len, sec.raw_size - delta)
            file_off = sec.raw_offset + delta
            if file_off < 0 or file_off >= len(raw_binary):
                return b""
            return raw_binary[file_off : file_off + avail]

    file_off_opt = vaddr_to_file_offset(vaddr, metadata)
    if file_off_opt is not None and 0 <= file_off_opt < len(raw_binary):
        return raw_binary[file_off_opt : file_off_opt + max_len]

    if not metadata.sections:
        base = metadata.image_base or 0
        rel = vaddr - base
        if 0 <= rel < len(raw_binary):
            return raw_binary[rel : rel + max_len]
    return b""


def _disassemble_function_insns(
    cs: Cs,
    arch: str,
    raw_binary: bytes,
    metadata: BinaryMetadata,
    fn_addr: int,
    fn_size: int,
) -> list[_DecodedInsn]:
    byte_len = min(max(fn_size, 16), _MAX_FUNC_DISASM_BYTES)
    code = _read_vaddr_bytes(raw_binary, metadata, fn_addr, byte_len)
    if not code:
        return []
    out: list[_DecodedInsn] = []
    for insn in cs.disasm(code, fn_addr):
        mnem = insn.mnemonic.lower()
        target = _extract_branch_target(arch, insn)
        out.append(
            _DecodedInsn(
                address=int(insn.address),
                size=int(insn.size),
                mnemonic=mnem,
                op_str=insn.op_str,
                branch_target=target,
            )
        )
    return out


def _compute_block_leaders(insns: list[_DecodedInsn], arch: str) -> set[int]:
    if not insns:
        return set()
    addr_set = {ins.address for ins in insns}
    leaders: set[int] = {insns[0].address}
    for idx, ins in enumerate(insns):
        if ins.branch_target is not None and not _is_call_mnemonic(arch, ins.mnemonic):
            if ins.branch_target in addr_set:
                leaders.add(ins.branch_target)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].address)
    return leaders


def _estimate_function_size(fn: FunctionInfo, sorted_addrs: list[int]) -> int:
    if fn.size > 0:
        return fn.size
    for addr in sorted_addrs:
        if addr > fn.address:
            return min(addr - fn.address, _MAX_FUNC_DISASM_BYTES)
    return _DEFAULT_FUNC_SCAN_BYTES


def _discover_call_sites(
    sample_path: Path,
    sample_sha256: str,
    metadata: BinaryMetadata,
    backend: DecompilerBackend,
    functions: list[FunctionInfo],
    target_address: int,
    arch: str,
    max_call_sites: int,
) -> list[_CallSiteInfo]:
    raw_binary = sample_path.read_bytes()
    cs = _create_capstone(arch, endianness=metadata.endianness)
    sorted_addrs = sorted({f.address for f in functions})

    def _find_containing_fn(addr: int) -> FunctionInfo | None:
        for fn in functions:
            if fn.address == addr:
                return fn
        for fn in functions:
            est = _estimate_function_size(fn, sorted_addrs)
            if fn.address <= addr < fn.address + est:
                return fn
        return None

    # 1. Gather candidate caller functions from backend xrefs.
    caller_fns: dict[int, FunctionInfo] = {}
    try:
        xref_map = backend.xrefs(sample_path, sample_sha256, hex(target_address))
        for ref in xref_map.get("callers", []):
            containing = _find_containing_fn(ref.from_addr)
            if containing is not None:
                caller_fns[containing.address] = containing
            else:
                caller_fns[ref.from_addr] = FunctionInfo(
                    address=ref.from_addr,
                    name=ref.from_name or f"sub_{ref.from_addr:x}",
                    size=_DEFAULT_FUNC_SCAN_BYTES,
                )
    except Exception:
        caller_fns = {}

    def _scan_functions(candidates: list[FunctionInfo]) -> list[_CallSiteInfo]:
        found: dict[int, _CallSiteInfo] = {}
        for fn in candidates:
            if fn.address == target_address or fn.is_import:
                continue
            fn_size = _estimate_function_size(fn, sorted_addrs)
            insns = _disassemble_function_insns(cs, arch, raw_binary, metadata, fn.address, fn_size)
            if not insns:
                continue
            leaders = _compute_block_leaders(insns, arch)
            for idx, ins in enumerate(insns):
                if _is_direct_call_or_tail_call(arch, ins, target_address):
                    found[ins.address] = _CallSiteInfo(
                        call_site=ins.address,
                        call_idx=idx,
                        caller_address=fn.address,
                        caller_name=fn.name,
                        caller_insns=insns,
                        block_leaders=leaders,
                    )
        return sorted(found.values(), key=lambda c: c.call_site)

    call_sites = _scan_functions(list(caller_fns.values()))

    # 2. Fallback: if backend xrefs yielded no direct call-sites (e.g. missed tail calls or
    #    stripped/incomplete xref table), scan non-import functions directly with Capstone.
    if not call_sites:
        non_imports = [f for f in functions if not f.is_import and f.address != target_address]
        call_sites = _scan_functions(non_imports)

    return call_sites[: max(1, max_call_sites)]


def _select_window_start(
    insns: list[_DecodedInsn],
    call_idx: int,
    block_leaders: set[int],
    arch: str,
    *,
    max_back: int,
    allow_prior_calls: bool,
) -> int:
    start_idx = call_idx
    lower = max(0, call_idx - max_back)
    for i in range(call_idx - 1, lower - 1, -1):
        mnem = insns[i].mnemonic
        if allow_prior_calls:
            if _is_non_call_control_flow(arch, mnem):
                break
        elif _is_control_flow(arch, mnem):
            break
        start_idx = i
        if insns[i].address in block_leaders:
            break
    return start_idx


def _abi_arg_registers(arch: str, cc: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (primary_arg_regs, extra_arg_regs) for the architecture and ABI."""
    if arch == "arm64":
        return ("x0", "x1", "x2", "x3"), ("x4", "x5", "x6", "x7")
    if arch == "x86_64":
        if cc == "win64":
            return ("rcx", "rdx", "r8", "r9"), ()
        return ("rdi", "rsi", "rdx", "rcx"), ("r8", "r9")
    return (), ()


def _extract_abi_arg_regs(
    reg_snapshot: dict[str, int],
    arch: str,
    cc: str,
) -> dict[str, int]:
    primary, extra = _abi_arg_registers(arch, cc)
    out: dict[str, int] = {}
    for name in primary:
        if name in reg_snapshot:
            out[name] = int(reg_snapshot[name])
    for name in extra:
        val = int(reg_snapshot.get(name, 0))
        if val != 0:
            out[name] = val
    return out


def _fp_derived_arm64_regs(window_insns: list[_DecodedInsn], arch: str) -> set[str]:
    if arch != "arm64":
        return set()
    derived: set[str] = set()
    for ins in window_insns:
        if not _ARM64_FP_REF_RE.search(ins.op_str):
            continue
        m = _ARM64_DST_REG_RE.match(ins.op_str)
        if m:
            dst = m.group(1).lower()
            if dst.startswith("w"):
                dst = "x" + dst[1:]
            derived.add(dst)
    return derived


def _emulate_arg_window(
    sample_path: Path,
    metadata: BinaryMetadata,
    site: _CallSiteInfo,
    *,
    start_idx: int,
    fallback_bb_start_idx: int | None,
    arch: str,
    cc: str,
    max_instructions: int,
) -> tuple[EmulationResult | None, list[_DecodedInsn], list[int]]:
    """Micro-emulate caller instructions up to call_site to recover argument registers/stack."""
    insns = site.caller_insns
    call_idx = site.call_idx
    if start_idx >= call_idx:
        return None, [], []

    addr_to_idx = {ins.address: idx for idx, ins in enumerate(insns)}
    cur_start = start_idx
    tried_bb_fallback = False

    for _attempt in range(5):
        if cur_start >= call_idx:
            break
        win_start_addr = insns[cur_start].address
        win_res = emulate_function(
            sample_path,
            metadata,
            start_address=win_start_addr,
            end_address=site.call_site,
            max_instructions=max_instructions,
            calling_convention=cc,
            arch_override=arch,
            enable_stubs=True,
        )
        if win_res.ok and win_res.end_address == site.call_site:
            cdecl_args: list[int] = []
            # Capture caller-initialized stack buffers (e.g. mov [rbp-0x20], <cipher_bytes>)
            # so stack-constructed ciphertexts/keys are forwarded into the decryptor call.
            is_64 = arch != "x86"
            stack_base = STACK_BASE if is_64 else STACK_BASE_32
            stack_probe_reads: dict[str, tuple[int | str, int]] = {}
            if arch == "x86" and "esp" in win_res.registers:
                stack_probe_reads["__cdecl_args__"] = (win_res.registers["esp"], 16)
            else:
                abi_regs = _extract_abi_arg_regs(win_res.registers, arch, cc)
                for rname, rval in abi_regs.items():
                    if stack_base <= rval < stack_base + STACK_SIZE:
                        stack_probe_reads[f"__stack_in_{rname}__"] = (rval, _SCRATCH_SLOT_SIZE)

            if stack_probe_reads:
                stack_probe = emulate_function(
                    sample_path,
                    metadata,
                    start_address=win_start_addr,
                    end_address=site.call_site,
                    read_memory=stack_probe_reads,
                    max_instructions=max_instructions,
                    calling_convention=cc,
                    arch_override=arch,
                    enable_stubs=True,
                )
                probe_entry = stack_probe.memory_reads.get("__cdecl_args__")
                if probe_entry and "hex" in probe_entry:
                    raw_stack = bytes.fromhex(probe_entry["hex"])
                    if len(raw_stack) >= 16:
                        cdecl_args = list(struct.unpack("<IIII", raw_stack[:16]))
                for key, entry in stack_probe.memory_reads.items():
                    if key.startswith("__stack_in_") and "hex" in entry:
                        win_res.memory_reads[key] = entry
            return win_res, insns[cur_start:call_idx], cdecl_args

        # If window was truncated mid-basic-block (missing prologue frame setup), try full BB once.
        if (
            not tried_bb_fallback
            and fallback_bb_start_idx is not None
            and fallback_bb_start_idx < cur_start
        ):
            tried_bb_fallback = True
            cur_start = fallback_bb_start_idx
            continue

        # Otherwise advance past the failing instruction so clean argument setup right before the call runs.
        fail_idx = addr_to_idx.get(win_res.end_address)
        if fail_idx is not None and fail_idx >= cur_start and fail_idx + 1 < call_idx:
            cur_start = fail_idx + 1
        elif cur_start + 1 < call_idx:
            cur_start += 1
        else:
            return win_res, insns[cur_start:call_idx], []

    return None, [], []


def _is_writable_section_addr(addr: int, metadata: BinaryMetadata) -> bool:
    for sec in metadata.sections:
        sec_end = sec.virtual_address + max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= addr < sec_end:
            return "w" in sec.permissions.lower()
    return False


def _is_mapped_binary_addr(addr: int, metadata: BinaryMetadata) -> bool:
    for sec in metadata.sections:
        sec_end = sec.virtual_address + max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= addr < sec_end:
            return True
    return False


def _was_address_written(win_res: EmulationResult | None, addr: int) -> bool:
    if win_res is None:
        return False
    return any(w.address <= addr < w.address + w.size for w in win_res.memory_writes)


def _printable_text(data: bytes) -> str | None:
    stripped = data.split(b"\x00", 1)[0]
    if not stripped:
        return None
    printable = sum(1 for b in stripped if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if printable / len(stripped) >= 0.8:
        text = stripped.decode("utf-8", errors="replace").rstrip("\r\n")
        return text if text else None
    return None


def _extract_decoded_output(
    sample_path: Path,
    metadata: BinaryMetadata,
    raw_binary: bytes,
    target_address: int,
    emu: EmulationResult,
    *,
    emu_regs: dict[str, int],
    cdecl_args: list[int],
    scratch_labels: list[str],
    writable_arg_addrs: dict[str, int],
    arch: str,
    cc: str,
    max_instructions: int,
) -> tuple[str | None, str | None]:
    """Extract decoded plaintext / hex from stdout stubs, memory writes/buffers, or return pointer."""
    # 1. __stub_stdout__ (captured by stubs.py via fwrite/fputc/puts/fputs)
    stdout_entry = emu.memory_reads.get("__stub_stdout__")
    if stdout_entry and stdout_entry.get("hex"):
        raw_stdout = bytes.fromhex(str(stdout_entry["hex"]))
        if raw_stdout:
            text = _printable_text(raw_stdout)
            return text, raw_stdout.hex()

    # 2. Remapped scratch output buffers (captures writes even via memcpy/memset stubs)
    best_text: str | None = None
    best_hex: str | None = None
    fallback_bin_hex: str | None = None

    for label in scratch_labels:
        entry = emu.memory_reads.get(label)
        if not entry or "hex" not in entry:
            continue
        raw = bytes.fromhex(str(entry["hex"]))
        if not any(raw):
            continue
        cstr = raw.split(b"\x00", 1)[0]
        text = _printable_text(cstr)
        if text and (best_text is None or len(text) > len(best_text)):
            best_text = text
            best_hex = cstr.hex()
        elif fallback_bin_hex is None:
            trimmed = raw.rstrip(b"\x00")
            if trimmed:
                fallback_bin_hex = trimmed.hex()

    # 2b. Emulation memory_writes (heap/global output buffers and in-place decryption)
    ret_val = emu.return_value
    for w in emu.memory_writes:
        if w.size <= 0:
            continue
        raw_w = bytes.fromhex(w.hex_preview) if w.hex_preview else b""
        # If write exceeded the 64-byte preview cap, re-read the full written range cleanly.
        if w.size > 64 and emu.ok:
            full_len = min(w.size + 16, 4096)
            reread = emulate_function(
                sample_path,
                metadata,
                start_address=target_address,
                args=cdecl_args if arch == "x86" else None,
                registers=emu_regs if arch != "x86" else None,
                read_memory={"__full_write__": (w.address, full_len)},
                max_instructions=max_instructions,
                calling_convention=cc,
                arch_override=arch,
                enable_stubs=True,
            )
            full_entry = reread.memory_reads.get("__full_write__")
            if full_entry and "hex" in full_entry:
                raw_w = bytes.fromhex(str(full_entry["hex"]))

        cstr = raw_w.split(b"\x00", 1)[0]
        text = _printable_text(cstr)
        if text:
            is_ret_match = ret_val is not None and w.address == ret_val
            if best_text is None or is_ret_match or len(text) > len(best_text):
                best_text = text
                best_hex = cstr.hex()
        elif fallback_bin_hex is None:
            trimmed = raw_w.rstrip(b"\x00")
            if trimmed:
                fallback_bin_hex = trimmed.hex()

    # 2c. Writable binary section arg buffers (.data/.bss) whose contents changed during emulation
    if best_text is None:
        for label, addr in writable_arg_addrs.items():
            entry = emu.memory_reads.get(label)
            if not entry or "hex" not in entry:
                continue
            after_bytes = bytes.fromhex(str(entry["hex"]))
            before_bytes = _read_vaddr_bytes(raw_binary, metadata, addr, len(after_bytes))
            if before_bytes and after_bytes[: len(before_bytes)] == before_bytes:
                continue
            if not any(after_bytes):
                continue
            cstr = after_bytes.split(b"\x00", 1)[0]
            text = _printable_text(cstr)
            if text and (best_text is None or len(text) > len(best_text)):
                best_text = text
                best_hex = cstr.hex()

    if best_text is not None:
        return best_text, best_hex

    # 3. Synthetic PEB / Unicorn stub return pointers (e.g. PEB-walking API-hash resolvers)
    #    and return value pointer dereference (malloc'd buffer or static table pointer).
    is_64 = arch != "x86"
    heap_base = HEAP_BASE if is_64 else HEAP_BASE_32
    if emu.ok and ret_val is not None and ret_val != 0:
        resolved_sym = _resolve_synthetic_return_symbol(ret_val, emu)
        if resolved_sym is not None:
            ret_hex = f"{ret_val:016x}" if is_64 else f"{ret_val:08x}"
            return resolved_sym, ret_hex
        in_heap = heap_base <= ret_val < heap_base + HEAP_SIZE
        in_binary = _is_mapped_binary_addr(ret_val, metadata)
        if in_heap or in_binary:
            reread = emulate_function(
                sample_path,
                metadata,
                start_address=target_address,
                args=cdecl_args if arch == "x86" else None,
                registers=emu_regs if arch != "x86" else None,
                read_memory={"__ret_ptr__": (ret_val, _SCRATCH_READ_LEN)},
                max_instructions=max_instructions,
                calling_convention=cc,
                arch_override=arch,
                enable_stubs=True,
            )
            ret_entry = reread.memory_reads.get("__ret_ptr__")
            if ret_entry and "hex" in ret_entry and "error" not in ret_entry:
                raw_ret = bytes.fromhex(str(ret_entry["hex"]))
                cstr = raw_ret.split(b"\x00", 1)[0]
                text = _printable_text(cstr)
                if text:
                    return text, cstr.hex()

    if fallback_bin_hex is not None:
        return None, fallback_bin_hex
    return None, None


def _execute_decryptor_for_window(
    sample_path: Path,
    metadata: BinaryMetadata,
    raw_binary: bytes,
    target_address: int,
    win_res: EmulationResult,
    window_insns: list[_DecodedInsn],
    cdecl_args: list[int],
    *,
    arch: str,
    cc: str,
    max_instructions: int,
) -> tuple[dict[str, int], EmulationResult, str | None, str | None]:
    is_64 = arch != "x86"
    stack_base = STACK_BASE if is_64 else STACK_BASE_32
    heap_base = HEAP_BASE if is_64 else HEAP_BASE_32

    if arch == "x86":
        recovered_args = {f"arg{i}": val for i, val in enumerate(cdecl_args)}
    else:
        recovered_args = _extract_abi_arg_regs(win_res.registers, arch, cc)

    fp_derived = _fp_derived_arm64_regs(window_insns, arch)
    emu_regs = dict(recovered_args)
    emu_cdecl = list(cdecl_args)
    read_memory: dict[str, tuple[int, int]] = {}
    write_memory: dict[int, bytes] = {}
    scratch_labels: list[str] = []
    writable_arg_addrs: dict[str, int] = {}
    scratch_slot = 0

    # Forward non-stack writes produced during the caller setup window (e.g. initialized globals/heap).
    for w in win_res.memory_writes:
        if w.size > 0 and w.hex_preview:
            write_memory[w.address] = bytes.fromhex(w.hex_preview)

    def _alloc_scratch(label: str) -> int | None:
        nonlocal scratch_slot
        if scratch_slot >= _MAX_SCRATCH_SLOTS:
            return None
        ptr = heap_base + scratch_slot * _SCRATCH_SLOT_SIZE
        scratch_slot += 1
        read_memory[label] = (ptr, _SCRATCH_READ_LEN)
        scratch_labels.append(label)
        return ptr

    if arch == "x86":
        for idx, val in enumerate(emu_cdecl):
            if stack_base <= val < stack_base + STACK_SIZE:
                ptr = _alloc_scratch(f"__out_arg{idx}__")
                if ptr is not None:
                    emu_cdecl[idx] = ptr
            elif _is_writable_section_addr(val, metadata):
                lbl = f"__arg_arg{idx}__"
                read_memory[lbl] = (val, _SCRATCH_READ_LEN)
                writable_arg_addrs[lbl] = val
    else:
        for rname, val in list(emu_regs.items()):
            in_stack = stack_base <= val < stack_base + STACK_SIZE
            fp_uninit = (
                arch == "arm64"
                and rname in fp_derived
                and (val >= 0xFFFF_FFFF_FFFF_0000 or val < 0x1000)
            )
            empty_caller_heap = (
                heap_base + PAGE_SIZE <= val < heap_base + HEAP_SIZE
                and not _was_address_written(win_res, val)
            )
            if in_stack or fp_uninit or empty_caller_heap:
                ptr = _alloc_scratch(f"__out_{rname}__")
                if ptr is not None:
                    emu_regs[rname] = ptr
                    # Seed the remapped scratch slot with any caller-initialized stack bytes.
                    if in_stack:
                        stack_in = win_res.memory_reads.get(f"__stack_in_{rname}__")
                        if stack_in and "hex" in stack_in:
                            seeded = bytes.fromhex(str(stack_in["hex"])).rstrip(b"\x00")
                            if seeded:
                                write_memory[ptr] = seeded
            elif _is_writable_section_addr(val, metadata):
                lbl = f"__arg_{rname}__"
                read_memory[lbl] = (val, _SCRATCH_READ_LEN)
                writable_arg_addrs[lbl] = val

    emu = emulate_function(
        sample_path,
        metadata,
        start_address=target_address,
        args=emu_cdecl if arch == "x86" else None,
        registers=emu_regs if arch != "x86" else None,
        read_memory=read_memory or None,
        write_memory=write_memory or None,
        max_instructions=max_instructions,
        calling_convention=cc,
        arch_override=arch,
        enable_stubs=True,
    )

    decoded_text, decoded_hex = _extract_decoded_output(
        sample_path,
        metadata,
        raw_binary,
        target_address,
        emu,
        emu_regs=emu_regs,
        cdecl_args=emu_cdecl,
        scratch_labels=scratch_labels,
        writable_arg_addrs=writable_arg_addrs,
        arch=arch,
        cc=cc,
        max_instructions=max_instructions,
    )
    return recovered_args, emu, decoded_text, decoded_hex


def _recover_call_site(
    sample_path: Path,
    metadata: BinaryMetadata,
    raw_binary: bytes,
    target_address: int,
    site: _CallSiteInfo,
    *,
    arch: str,
    cc: str,
    window_instructions: int,
    max_instructions: int,
) -> CallSiteRecovery:
    local_start = _select_window_start(
        site.caller_insns,
        site.call_idx,
        site.block_leaders,
        arch,
        max_back=max(window_instructions, 32),
        allow_prior_calls=False,
    )
    full_bb_start = _select_window_start(
        site.caller_insns,
        site.call_idx,
        site.block_leaders,
        arch,
        max_back=64,
        allow_prior_calls=False,
    )

    win_res, win_insns, cdecl_args = _emulate_arg_window(
        sample_path,
        metadata,
        site,
        start_idx=local_start,
        fallback_bb_start_idx=full_bb_start,
        arch=arch,
        cc=cc,
        max_instructions=max(2000, window_instructions * 32),
    )

    best_recovery: CallSiteRecovery | None = None
    if win_res is not None and win_res.ok and win_res.end_address == site.call_site:
        rec_args, emu, decoded_text, decoded_hex = _execute_decryptor_for_window(
            sample_path,
            metadata,
            raw_binary,
            target_address,
            win_res,
            win_insns,
            cdecl_args,
            arch=arch,
            cc=cc,
            max_instructions=max_instructions,
        )
        best_recovery = CallSiteRecovery(
            call_site=site.call_site,
            caller_address=site.caller_address,
            caller_name=site.caller_name,
            recovered_args=rec_args,
            emulation_ok=emu.ok,
            decoded_text=decoded_text,
            decoded_hex=decoded_hex,
            return_value=emu.return_value,
            error=emu.error,
        )
        if emu.ok and (decoded_text is not None or decoded_hex is not None):
            return best_recovery

    # Fallback: extended straight-line window crossing prior calls in the same basic block
    # (recovers callee-saved pointers like x86_64 %rbx or stack-spilled args reused across calls).
    ext_start = _select_window_start(
        site.caller_insns,
        site.call_idx,
        site.block_leaders,
        arch,
        max_back=_EXTENDED_WINDOW_INSNS,
        allow_prior_calls=True,
    )
    if ext_start < local_start:
        ext_win, ext_insns, ext_cdecl = _emulate_arg_window(
            sample_path,
            metadata,
            site,
            start_idx=ext_start,
            fallback_bb_start_idx=None,
            arch=arch,
            cc=cc,
            max_instructions=max(max_instructions, 20000),
        )
        if ext_win is not None and ext_win.ok and ext_win.end_address == site.call_site:
            rec_args, emu, decoded_text, decoded_hex = _execute_decryptor_for_window(
                sample_path,
                metadata,
                raw_binary,
                target_address,
                ext_win,
                ext_insns,
                ext_cdecl,
                arch=arch,
                cc=cc,
                max_instructions=max_instructions,
            )
            ext_recovery = CallSiteRecovery(
                call_site=site.call_site,
                caller_address=site.caller_address,
                caller_name=site.caller_name,
                recovered_args=rec_args,
                emulation_ok=emu.ok,
                decoded_text=decoded_text,
                decoded_hex=decoded_hex,
                return_value=emu.return_value,
                error=emu.error,
            )
            if emu.ok and (decoded_text is not None or decoded_hex is not None):
                return ext_recovery
            if best_recovery is None:
                best_recovery = ext_recovery

    if best_recovery is not None:
        return best_recovery

    err = (
        win_res.error
        if win_res is not None and win_res.error
        else f"Failed to recover caller arguments before call-site 0x{site.call_site:x}"
    )
    return CallSiteRecovery(
        call_site=site.call_site,
        caller_address=site.caller_address,
        caller_name=site.caller_name,
        recovered_args={},
        emulation_ok=False,
        error=err,
    )


def batch_decrypt_callsites(
    sample_path: Path,
    sample_sha256: str,
    metadata: BinaryMetadata,
    backend: DecompilerBackend,
    target: str | int,
    *,
    store: SQLiteStore | None = None,
    persist_annotations: bool = True,
    max_call_sites: int = 128,
    max_instructions: int = 10000,
    window_instructions: int = 16,
    calling_convention: str | None = None,
    arch_override: str | None = None,
) -> BatchDecryptResult:
    """Discover all call-sites to a decryptor function, recover arguments, and emulate each call."""
    arch = _normalize_arch(arch_override or metadata.arch)
    cc = _resolve_calling_convention(arch, metadata, calling_convention)

    functions = backend.list_functions(sample_path, sample_sha256)
    target_address, target_name = _resolve_target_function(functions, target, sample_sha256)

    call_sites = _discover_call_sites(
        sample_path,
        sample_sha256,
        metadata,
        backend,
        functions,
        target_address,
        arch,
        max_call_sites=max_call_sites,
    )

    raw_binary = sample_path.read_bytes()
    results: list[CallSiteRecovery] = []
    annotations_written = 0

    for site in call_sites:
        try:
            rec = _recover_call_site(
                sample_path,
                metadata,
                raw_binary,
                target_address,
                site,
                arch=arch,
                cc=cc,
                window_instructions=window_instructions,
                max_instructions=max_instructions,
            )
        except Exception as exc:
            rec = CallSiteRecovery(
                call_site=site.call_site,
                caller_address=site.caller_address,
                caller_name=site.caller_name,
                recovered_args={},
                emulation_ok=False,
                error=str(exc),
            )

        results.append(rec)

        if (
            store is not None
            and persist_annotations
            and rec.emulation_ok
            and (rec.decoded_text is not None or rec.decoded_hex is not None)
        ):
            ann_val = (
                rec.decoded_text
                if rec.decoded_text is not None
                else f"hex:{rec.decoded_hex}"
            )
            store.add_annotation(
                AnnotationRecord(
                    id=f"ann_{uuid.uuid4().hex[:10]}",
                    sample_sha256=sample_sha256,
                    address=rec.call_site,
                    kind="decoded_value",
                    value=ann_val,
                    verified=True,
                    source="unicorn_batch",
                )
            )
            annotations_written += 1

    succeeded = sum(
        1
        for r in results
        if r.emulation_ok and (r.decoded_text is not None or r.decoded_hex is not None)
    )

    return BatchDecryptResult(
        sample_sha256=sample_sha256,
        target_address=target_address,
        target_name=target_name,
        total_call_sites=len(results),
        succeeded=succeeded,
        results=results,
        annotations_written=annotations_written,
    )
