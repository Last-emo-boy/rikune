"""Stateful Unicorn breakpoint, indirect-branch, and VM-dispatch tracing."""

from __future__ import annotations

import contextlib
import struct
from pathlib import Path
from typing import Any, Literal

from capstone import (
    CS_ARCH_ARM64,
    CS_ARCH_X86,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    Cs,
)
from capstone.x86 import X86_OP_IMM
from pydantic import BaseModel, Field
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_INVALID, Uc, UcError
from unicorn import arm64_const as _arm64_const
from unicorn import x86_const as _x86_const

from rikune.core.models import BinaryMetadata
from rikune.verify.peb import setup_windows_peb
from rikune.verify.stubs import STUB_CODE_SIZE, STUB_DATA_SIZE, StubEngine
from rikune.verify.unicorn_emu import (
    _MEM_ACCESS_NAMES,
    ARM64_REG_MAP,
    HEAP_BASE,
    HEAP_BASE_32,
    HEAP_SIZE,
    PAGE_SIZE,
    SENTINEL_BASE,
    SENTINEL_BASE_32,
    STACK_BASE,
    STACK_BASE_32,
    STACK_SIZE,
    X64_REG_MAP,
    X86_REG_MAP,
    _apply_code_hook_override,
    _apply_write_memory,
    _create_uc,
    _format_fault_diagnostic,
    _is_x86_family,
    _load_binary_segments,
    _map_range_safe,
    _parse_binary_with_owner,
    _read_pc,
    _setup_call_frame,
    _snapshot_registers,
)

_MAX_WATCH_MEM_LEN = 4096

_DEFAULT_WATCH_REGS: dict[str, tuple[str, ...]] = {
    "x64": ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"),
    "x86": ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"),
    "arm64": ("x0", "x1", "x2", "x3", "x8", "sp", "lr"),
}

_TRACE_X64_REG_MAP: dict[str, int] = {
    **X64_REG_MAP,
    "r10": int(_x86_const.UC_X86_REG_R10),
    "r11": int(_x86_const.UC_X86_REG_R11),
    "r12": int(_x86_const.UC_X86_REG_R12),
    "r13": int(_x86_const.UC_X86_REG_R13),
    "r14": int(_x86_const.UC_X86_REG_R14),
    "r15": int(_x86_const.UC_X86_REG_R15),
    "cs": int(_x86_const.UC_X86_REG_CS),
    "ss": int(_x86_const.UC_X86_REG_SS),
    "ds": int(_x86_const.UC_X86_REG_DS),
    "es": int(_x86_const.UC_X86_REG_ES),
    "fs": int(_x86_const.UC_X86_REG_FS),
    "gs": int(_x86_const.UC_X86_REG_GS),
    "rflags": int(_x86_const.UC_X86_REG_EFLAGS),
    "eflags": int(_x86_const.UC_X86_REG_EFLAGS),
}

_TRACE_X86_REG_MAP: dict[str, int] = {
    **X86_REG_MAP,
    "cs": int(_x86_const.UC_X86_REG_CS),
    "ss": int(_x86_const.UC_X86_REG_SS),
    "ds": int(_x86_const.UC_X86_REG_DS),
    "es": int(_x86_const.UC_X86_REG_ES),
    "fs": int(_x86_const.UC_X86_REG_FS),
    "gs": int(_x86_const.UC_X86_REG_GS),
    "eflags": int(_x86_const.UC_X86_REG_EFLAGS),
}

_TRACE_ARM64_REG_MAP: dict[str, int] = {
    **ARM64_REG_MAP,
    **{f"x{i}": int(getattr(_arm64_const, f"UC_ARM64_REG_X{i}")) for i in range(8, 31)},
    "fp": int(_arm64_const.UC_ARM64_REG_FP),
}

_X86_CALL_MNEMS = frozenset({"call", "callq"})
_X86_JMP_MNEMS = frozenset({"jmp", "jmpq"})
_X86_RET_MNEMS = frozenset({"ret", "retq", "retn", "retf", "retfq"})
_ARM64_INDIRECT_CALL_MNEMS = frozenset({"blr", "blraa", "blraaz", "blrab", "blrabz"})
_ARM64_INDIRECT_JMP_MNEMS = frozenset({"br", "braa", "braaz", "brab", "brabz"})
_ARM64_DIRECT_CALL_MNEMS = frozenset({"bl"})
_ARM64_RET_MNEMS = frozenset({"ret", "retaa", "retab"})


class TraceEvent(BaseModel):
    step: int
    kind: Literal["breakpoint", "indirect_branch", "direct_call"]
    address: int
    target: int | None = None
    mnemonic: str | None = None
    registers: dict[str, int] = Field(default_factory=dict)
    memory: dict[str, str] = Field(default_factory=dict)


class EmulationTraceResult(BaseModel):
    ok: bool
    arch: str
    start_address: int
    end_address: int
    instructions_executed: int
    stop_reason: str
    return_value: int | None = None
    events: list[TraceEvent] = Field(default_factory=list)
    unique_indirect_targets: list[int] = Field(default_factory=list)
    events_truncated: bool = False
    final_registers: dict[str, int] = Field(default_factory=dict)
    error: str | None = None


def _arch_family(arch: str) -> str:
    a = arch.lower()
    if a in ("x86_64", "amd64", "x64"):
        return "x64"
    if a in ("x86", "i386", "ia32"):
        return "x86"
    if a in ("arm64", "aarch64"):
        return "arm64"
    raise ValueError(f"Unsupported trace architecture: {arch}")


def _trace_reg_map(arch: str) -> dict[str, int]:
    family = _arch_family(arch)
    return (
        _TRACE_X64_REG_MAP
        if family == "x64"
        else _TRACE_X86_REG_MAP
        if family == "x86"
        else _TRACE_ARM64_REG_MAP
    )


def _resolve_watch_regs(arch: str, watch_regs: list[str] | None) -> list[tuple[str, int]]:
    family = _arch_family(arch)
    reg_map = _trace_reg_map(arch)
    if watch_regs is not None and any(n.lower() == "all" for n in watch_regs):
        return list(reg_map.items())
    names = watch_regs if watch_regs is not None else list(_DEFAULT_WATCH_REGS[family])
    return [(k, reg_map[k]) for n in names if (k := n.lower()) in reg_map]


def _build_capstone(arch: str) -> Cs:
    family = _arch_family(arch)
    if family == "x64":
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        cs.detail = True
        return cs
    if family == "x86":
        cs = Cs(CS_ARCH_X86, CS_MODE_32)
        cs.detail = True
        return cs
    # ARM64 branch classification only needs the mnemonic; skipping detail keeps disassembly fast.
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    cs.detail = False
    return cs


def _classify_insn(
    emu: Uc,
    cs: Cs,
    is_x86: bool,
    address: int,
    size: int,
) -> tuple[str, bool, bool, bool, bool, int]:
    """Return `(mnemonic, is_indirect_branch, is_direct_call, is_call, is_ret, insn_size)`."""
    read_len = size if 1 <= size <= 16 else 16
    try:
        raw = bytes(emu.mem_read(address, read_len))
    except UcError:
        return ("", False, False, False, False, max(1, size))

    insn = next(cs.disasm(raw, address, count=1), None)
    if insn is None:
        return ("", False, False, False, False, max(1, size))

    mnem = str(insn.mnemonic).lower()
    insn_size = int(insn.size) or max(1, size)
    if is_x86:
        if mnem in _X86_CALL_MNEMS:
            ops = insn.operands
            if ops and ops[0].type == X86_OP_IMM:
                return (mnem, False, True, True, False, insn_size)
            return (mnem, True, False, True, False, insn_size)
        if mnem in _X86_JMP_MNEMS:
            ops = insn.operands
            if ops and ops[0].type != X86_OP_IMM:
                return (mnem, True, False, False, False, insn_size)
        if mnem in _X86_RET_MNEMS:
            return (mnem, False, False, False, True, insn_size)
        return (mnem, False, False, False, False, insn_size)

    if mnem in _ARM64_INDIRECT_CALL_MNEMS:
        return (mnem, True, False, True, False, insn_size)
    if mnem in _ARM64_INDIRECT_JMP_MNEMS:
        return (mnem, True, False, False, False, insn_size)
    if mnem in _ARM64_DIRECT_CALL_MNEMS:
        return (mnem, False, True, True, False, insn_size)
    if mnem in _ARM64_RET_MNEMS:
        return (mnem, False, False, False, True, insn_size)
    return (mnem, False, False, False, False, insn_size)


def _run_trace_session(
    uc: Uc,
    *,
    arch: str,
    calling_convention: str,
    stack_base: int,
    heap_cursor: int,
    sentinel: int,
    stub_engine: StubEngine | None,
    start_address: int,
    end_address: int | None,
    args: list[Any] | None,
    registers: dict[str, int] | None,
    pre_calls: list[dict[str, Any]] | None,
    breakpoints: list[int] | None,
    watch_regs: list[str] | None,
    watch_mem: dict[str, tuple[int, int]] | None,
    trace_indirect_branches: bool,
    trace_direct_calls: bool,
    max_instructions: int,
    max_events: int,
    stub_registers: dict[str, str] | None = None,
    hook_returns: dict[int, int] | None = None,
    hook_skips: dict[int, int] | None = None,
) -> EmulationTraceResult:
    stop_addr = end_address if end_address is not None else sentinel
    bp_set = frozenset(int(bp) for bp in (breakpoints or ()))
    resolved_watch_regs = _resolve_watch_regs(arch, watch_regs) if bp_set else []
    resolved_watch_mem = [
        (label, int(addr), max(1, min(int(length), _MAX_WATCH_MEM_LEN)))
        for label, (addr, length) in (watch_mem or {}).items()
    ]

    need_disasm = trace_indirect_branches or trace_direct_calls
    cs = _build_capstone(arch) if need_disasm else None
    is_x86 = _is_x86_family(arch)
    family = _arch_family(arch)
    sp_reg = (
        X64_REG_MAP["rsp"]
        if family == "x64"
        else X86_REG_MAP["esp"]
        if family == "x86"
        else ARM64_REG_MAP["sp"]
    )
    ptr_size = 4 if family == "x86" else 8
    # Cache (mnemonic, is_indirect_branch, is_direct_call, is_call, is_ret, insn_size) by PC.
    insn_cache: dict[int, tuple[str, bool, bool, bool, bool, int]] = {}

    stub_base = stub_engine.stub_base if stub_engine is not None else -1
    stub_end = (
        stub_engine.stub_base + STUB_CODE_SIZE + STUB_DATA_SIZE if stub_engine is not None else -1
    )

    events: list[TraceEvent] = []
    unique_indirect_targets: list[int] = []
    seen_indirect_targets: set[int] = set()
    events_truncated = False

    total_insn_count = 0
    phase_insn_count = 0
    phase_max_instructions = max_instructions
    stop_reason = "completed"
    in_pre_call = False
    pending_branch: tuple[int, Literal["indirect_branch", "direct_call"], int, str] | None = None
    # Lightweight shadow call-return stack storing (expected_ret_addr, ret_slot_sp).
    shadow_stack: list[tuple[int, int]] = []
    pending_ret: tuple[int, int, int] | None = None  # (step, ret_addr, sp_at_ret)
    pending_stub_ret = False
    last_mem_fault: dict[str, Any] | None = None
    norm_hook_returns = {int(k): int(v) for k, v in hook_returns.items()} if hook_returns else None
    norm_hook_skips = {int(k): int(v) for k, v in hook_skips.items()} if hook_skips else None
    has_code_hooks = bool(norm_hook_returns or norm_hook_skips)

    def _record_branch(
        branch: tuple[int, Literal["indirect_branch", "direct_call"], int, str],
        target: int,
    ) -> None:
        nonlocal events_truncated
        if target == sentinel or (stub_base <= target < stub_end):
            return
        if stub_engine is not None and stub_engine.is_stub_address(target):
            return
        b_step, b_kind, b_addr, b_mnem = branch
        if b_kind == "indirect_branch" and target not in seen_indirect_targets:
            seen_indirect_targets.add(target)
            unique_indirect_targets.append(target)
        if len(events) < max_events:
            events.append(
                TraceEvent(
                    step=b_step,
                    kind=b_kind,
                    address=b_addr,
                    target=target,
                    mnemonic=b_mnem,
                )
            )
        else:
            events_truncated = True

    def _resolve_pending_ret(ret_info: tuple[int, int, int], target: int) -> None:
        ret_step, ret_addr, sp_at_ret = ret_info
        if is_x86:
            while shadow_stack and shadow_stack[-1][1] < sp_at_ret:
                shadow_stack.pop()
            if (
                shadow_stack
                and shadow_stack[-1][0] == target
                and shadow_stack[-1][1] == sp_at_ret
            ):
                shadow_stack.pop()
                return
            if shadow_stack and shadow_stack[-1][1] == sp_at_ret:
                shadow_stack.pop()
        elif shadow_stack and shadow_stack[-1][0] == target:
            shadow_stack.pop()
            return
        _record_branch((ret_step, "indirect_branch", ret_addr, "computed_ret"), target)

    def _on_code(emu: Uc, address: int, size: int, _user: Any) -> None:
        nonlocal total_insn_count, phase_insn_count, stop_reason
        nonlocal pending_branch, pending_ret, pending_stub_ret, events_truncated

        addr = int(address)
        if in_pre_call:
            total_insn_count += 1
            phase_insn_count += 1
            if has_code_hooks and (
                _apply_code_hook_override(emu, arch, addr, norm_hook_returns, norm_hook_skips)
                is not None
            ):
                if phase_insn_count >= phase_max_instructions:
                    emu.emu_stop()
                return
            if phase_insn_count >= phase_max_instructions:
                emu.emu_stop()
            return

        if pending_stub_ret:
            pending_stub_ret = False
            if shadow_stack and shadow_stack[-1][0] == addr:
                shadow_stack.pop()

        if pending_ret is not None:
            _resolve_pending_ret(pending_ret, addr)
            pending_ret = None

        if pending_branch is not None:
            _record_branch(pending_branch, addr)
            pending_branch = None

        total_insn_count += 1
        phase_insn_count += 1

        if has_code_hooks:
            is_ret_hook = norm_hook_returns is not None and addr in norm_hook_returns
            if (
                _apply_code_hook_override(emu, arch, addr, norm_hook_returns, norm_hook_skips)
                is not None
            ):
                if is_ret_hook:
                    pending_stub_ret = True
                if phase_insn_count >= phase_max_instructions:
                    stop_reason = "max_instructions_reached"
                    emu.emu_stop()
                return

        if (stub_base <= addr < stub_end) or (
            stub_engine is not None and stub_engine.is_stub_address(addr)
        ):
            pending_stub_ret = True
            if phase_insn_count >= phase_max_instructions:
                stop_reason = "max_instructions_reached"
                emu.emu_stop()
            return

        if bp_set and addr in bp_set:
            if len(events) < max_events:
                reg_vals = {name: int(emu.reg_read(rid)) for name, rid in resolved_watch_regs}
                mem_vals: dict[str, str] = {}
                for label, m_addr, m_len in resolved_watch_mem:
                    with contextlib.suppress(UcError):
                        mem_vals[label] = bytes(emu.mem_read(m_addr, m_len)).hex()
                events.append(
                    TraceEvent(
                        step=phase_insn_count,
                        kind="breakpoint",
                        address=addr,
                        registers=reg_vals,
                        memory=mem_vals,
                    )
                )
            else:
                events_truncated = True

        if phase_insn_count >= phase_max_instructions:
            stop_reason = "max_instructions_reached"
            emu.emu_stop()
            return

        if cs is not None:
            cached = insn_cache.get(addr)
            if cached is None:
                cached = _classify_insn(emu, cs, is_x86, addr, int(size))
                insn_cache[addr] = cached
            mnem, is_indirect, is_direct_call, is_call, is_ret, insn_size = cached
            if trace_indirect_branches:
                if is_call:
                    sp_now = int(emu.reg_read(sp_reg))
                    ret_slot_sp = (sp_now - ptr_size) if is_x86 else sp_now
                    shadow_stack.append((addr + insn_size, ret_slot_sp))
                elif is_ret:
                    pending_ret = (phase_insn_count, addr, int(emu.reg_read(sp_reg)))
            if is_indirect and trace_indirect_branches:
                pending_branch = (phase_insn_count, "indirect_branch", addr, mnem)
            elif is_direct_call and trace_direct_calls:
                pending_branch = (phase_insn_count, "direct_call", addr, mnem)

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
    uc.hook_add(UC_HOOK_MEM_INVALID, _on_mem_invalid)

    error_msg: str | None = None
    ok = True

    if pre_calls:
        in_pre_call = True
        for idx, pre in enumerate(pre_calls):
            pre_addr = int(pre["address"])
            pre_end = pre.get("end_address")
            pre_stop = int(pre_end) if pre_end is not None else sentinel
            pre_max = int(pre.get("max_instructions") or max_instructions)

            heap_cursor, _ = _setup_call_frame(
                uc,
                arch=arch,
                calling_convention=calling_convention,
                stack_base=stack_base,
                sentinel=sentinel,
                args=pre.get("args"),
                registers=pre.get("registers"),
                heap_cursor=heap_cursor,
            )
            prev_stub_cursor = 0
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
                diag_msg, _fault_info = _format_fault_diagnostic(uc, arch, exc, last_mem_fault)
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
        pending_branch = None
        pending_ret = None
        pending_stub_ret = False
        shadow_stack.clear()

    if ok:
        heap_cursor, _ = _setup_call_frame(
            uc,
            arch=arch,
            calling_convention=calling_convention,
            stack_base=stack_base,
            sentinel=sentinel,
            args=args,
            registers=None,
            heap_cursor=heap_cursor,
        )
        reg_table = _trace_reg_map(arch)
        if stub_engine is not None and stub_registers:
            for rname, sym_name in stub_registers.items():
                rid = reg_table.get(rname.lower())
                if rid is not None and (reg_slot := stub_engine.allocate_dynamic_stub(sym_name)) is not None:
                    uc.reg_write(rid, reg_slot)
        for rname, rval in (registers or {}).items():
            if (rid := reg_table.get(rname.lower())) is not None:
                uc.reg_write(rid, int(rval))

        if stub_engine is not None:
            stub_engine.heap_cursor = max(stub_engine.heap_cursor, (heap_cursor + 0xF) & ~0xF)

        phase_insn_count = 0
        phase_max_instructions = max_instructions
        last_mem_fault = None
        try:
            uc.emu_start(start_address, stop_addr, count=max_instructions)
        except UcError as exc:
            ok = False
            stop_reason = "uc_error"
            error_msg, _fault_info = _format_fault_diagnostic(uc, arch, exc, last_mem_fault)

        if stub_engine is not None:
            if stub_engine.last_error is not None:
                ok = False
                stop_reason = "uc_error"
                error_msg = stub_engine.last_error
            elif stub_engine.stopped_by_stub is not None and ok:
                stop_reason = f"stub_stop:{stub_engine.stopped_by_stub}"

    final_regs, ret_val = _snapshot_registers(uc, arch)
    end_pc = final_regs.get("rip") or final_regs.get("pc") or final_regs.get("eip") or start_address

    # Unicorn stops before firing UC_HOOK_CODE at end_address; capture a branch/ret that landed there.
    if ok and end_address is not None and end_pc == end_address:
        if pending_ret is not None:
            _resolve_pending_ret(pending_ret, end_pc)
        if pending_branch is not None:
            _record_branch(pending_branch, end_pc)

    return EmulationTraceResult(
        ok=ok,
        arch=arch,
        start_address=start_address,
        end_address=end_pc,
        instructions_executed=total_insn_count,
        stop_reason=stop_reason,
        return_value=ret_val,
        events=events,
        unique_indirect_targets=unique_indirect_targets,
        events_truncated=events_truncated,
        final_registers=final_regs,
        error=error_msg,
    )


def _init_runtime_env(
    uc: Uc,
    mapped: list[tuple[int, int]],
    *,
    arch: str,
    calling_convention: str,
    is_64: bool,
    image_base: int,
    enable_stubs: bool,
    setup_peb: bool,
) -> tuple[int, int, int, StubEngine | None]:
    """Map stack/heap/sentinel and initialize optional StubEngine and Windows PEB."""
    stack_base = STACK_BASE if is_64 else STACK_BASE_32
    heap_base = HEAP_BASE if is_64 else HEAP_BASE_32
    sentinel = SENTINEL_BASE if is_64 else SENTINEL_BASE_32
    _map_range_safe(uc, mapped, stack_base, STACK_SIZE)
    _map_range_safe(uc, mapped, heap_base, HEAP_SIZE)
    _map_range_safe(uc, mapped, sentinel, PAGE_SIZE)

    def _map(start: int, size: int) -> None:
        _map_range_safe(uc, mapped, start, size)

    stub_engine: StubEngine | None = None
    if enable_stubs:
        stub_engine = StubEngine(
            uc,
            arch=arch,
            calling_convention=calling_convention,
            is_64=is_64,
            heap_cursor=heap_base + PAGE_SIZE,
            heap_end=heap_base + HEAP_SIZE,
            map_range=_map,
            image_base=image_base,
        )
        if setup_peb and _is_x86_family(arch):
            stub_engine.setup_peb(
                image_base=image_base, stack_base=stack_base, stack_top=stack_base + STACK_SIZE
            )
    elif setup_peb and _is_x86_family(arch):
        setup_windows_peb(
            uc,
            is_64=is_64,
            map_range=_map,
            image_base=image_base,
            stack_base=stack_base,
            stack_top=stack_base + STACK_SIZE,
        )
    return stack_base, heap_base, sentinel, stub_engine


def trace_function(
    sample_path: Path,
    metadata: BinaryMetadata,
    *,
    start_address: int,
    end_address: int | None = None,
    args: list[Any] | None = None,
    registers: dict[str, int] | None = None,
    write_memory: dict[int, bytes] | None = None,
    manual_iat_map: dict[int, str] | None = None,
    pre_calls: list[dict[str, Any]] | None = None,
    breakpoints: list[int] | None = None,
    watch_regs: list[str] | None = None,
    watch_mem: dict[str, tuple[int, int]] | None = None,
    trace_indirect_branches: bool = True,
    trace_direct_calls: bool = False,
    max_instructions: int = 50000,
    max_events: int = 200,
    calling_convention: str | None = None,
    arch_override: str | None = None,
    enable_stubs: bool = True,
    setup_peb: bool = True,
    hook_returns: dict[int, int] | None = None,
    hook_skips: dict[int, int] | None = None,
) -> EmulationTraceResult:
    """Trace breakpoints and indirect/direct branches of a function in a real binary via Unicorn."""
    arch = arch_override or metadata.arch
    arch_l = arch.lower()
    cc = calling_convention or (
        "win64"
        if metadata.file_format == "pe" and arch_l in ("x86_64", "amd64", "x64")
        else "cdecl"
        if arch_l in ("x86", "i386", "ia32")
        else "sysv"
    )
    uc, is_64 = _create_uc(arch)
    _lief_owner, parsed_bin = _parse_binary_with_owner(sample_path, metadata)
    mapped = _load_binary_segments(uc, sample_path, metadata, parsed=parsed_bin, is_64=is_64)
    img_base = metadata.image_base or (0x0000_0001_4000_0000 if is_64 else 0x0040_0000)

    stack_base, heap_base, sentinel, stub_engine = _init_runtime_env(
        uc,
        mapped,
        arch=arch,
        calling_convention=cc,
        is_64=is_64,
        image_base=img_base,
        enable_stubs=enable_stubs,
        setup_peb=setup_peb,
    )
    if stub_engine is not None:
        stub_engine.install_binary_imports(parsed_bin, metadata)
        if manual_iat_map:
            ptr_fmt = "<Q" if is_64 else "<I"
            for slot_va, api_name in manual_iat_map.items():
                slot_addr = stub_engine.allocate_dynamic_stub(api_name)
                if slot_addr is not None:
                    _map_range_safe(uc, mapped, slot_va, 8 if is_64 else 4)
                    uc.mem_write(slot_va, struct.pack(ptr_fmt, slot_addr))
    _apply_write_memory(uc, mapped, write_memory)

    return _run_trace_session(
        uc,
        arch=arch,
        calling_convention=cc,
        stack_base=stack_base,
        heap_cursor=heap_base,
        sentinel=sentinel,
        stub_engine=stub_engine,
        start_address=start_address,
        end_address=end_address,
        args=args,
        registers=registers,
        pre_calls=pre_calls,
        breakpoints=breakpoints,
        watch_regs=watch_regs,
        watch_mem=watch_mem,
        trace_indirect_branches=trace_indirect_branches,
        trace_direct_calls=trace_direct_calls,
        max_instructions=max_instructions,
        max_events=max_events,
        hook_returns=hook_returns,
        hook_skips=hook_skips,
    )


def trace_bytes(
    code: bytes,
    *,
    arch: str = "x86_64",
    base_address: int = 0x100000,
    end_address: int | None = None,
    args: list[Any] | None = None,
    registers: dict[str, int] | None = None,
    write_memory: dict[int, bytes] | None = None,
    pre_calls: list[dict[str, Any]] | None = None,
    breakpoints: list[int] | None = None,
    watch_regs: list[str] | None = None,
    watch_mem: dict[str, tuple[int, int]] | None = None,
    trace_indirect_branches: bool = True,
    trace_direct_calls: bool = False,
    max_instructions: int = 50000,
    max_events: int = 200,
    calling_convention: str | None = None,
    enable_stubs: bool = True,
    setup_peb: bool = True,
    stub_registers: dict[str, str] | None = None,
    stub_imports: dict[int, str] | None = None,
    memory_writes: dict[int, bytes] | None = None,
    hook_returns: dict[int, int] | None = None,
    hook_skips: dict[int, int] | None = None,
) -> EmulationTraceResult:
    """Trace standalone raw machine code (shellcode, VM loop, or extracted function bytes)."""
    arch_l = arch.lower()
    cc = calling_convention or ("cdecl" if arch_l in ("x86", "i386", "ia32") else "sysv")
    uc, is_64 = _create_uc(arch)
    mapped: list[tuple[int, int]] = []
    _map_range_safe(uc, mapped, base_address, max(len(code), PAGE_SIZE))
    uc.mem_write(base_address, code)

    _apply_write_memory(uc, mapped, memory_writes)

    stack_base, heap_base, sentinel, stub_engine = _init_runtime_env(
        uc,
        mapped,
        arch=arch,
        calling_convention=cc,
        is_64=is_64,
        image_base=base_address,
        enable_stubs=enable_stubs,
        setup_peb=setup_peb,
    )
    if stub_engine is not None and stub_imports:
        ptr_fmt = "<Q" if is_64 else "<I"
        ptr_sz = 8 if is_64 else 4
        for slot_addr, sym_name in stub_imports.items():
            stub_target = stub_engine.allocate_dynamic_stub(sym_name)
            if stub_target is not None:
                _map_range_safe(uc, mapped, slot_addr, ptr_sz)
                uc.mem_write(slot_addr, struct.pack(ptr_fmt, stub_target))
    _apply_write_memory(uc, mapped, write_memory)

    return _run_trace_session(
        uc,
        arch=arch,
        calling_convention=cc,
        stack_base=stack_base,
        heap_cursor=heap_base,
        sentinel=sentinel,
        stub_engine=stub_engine,
        start_address=base_address,
        end_address=end_address,
        args=args,
        registers=registers,
        pre_calls=pre_calls,
        breakpoints=breakpoints,
        watch_regs=watch_regs,
        watch_mem=watch_mem,
        trace_indirect_branches=trace_indirect_branches,
        trace_direct_calls=trace_direct_calls,
        max_instructions=max_instructions,
        max_events=max_events,
        stub_registers=stub_registers,
        hook_returns=hook_returns,
        hook_skips=hook_skips,
    )
