"""Cross-function C struct and type recovery from CFG disassembly (zero new dependencies)."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field

from rikune.core.models import AnnotationRecord, CfgResult, FunctionInfo
from rikune.graph.lifter import (
    _ABI_PARAM_MAPS,
    _ARM32_ARG_ORDER,
    _ARM64_ARG_ORDER,
    _CALL_MNEMONICS,
    _CALLER_SAVED_ARM32,
    _CALLER_SAVED_ARM64,
    _CALLER_SAVED_X86,
    _COND_BRANCH_OPS,
    _PC_BASE_REGS,
    _REG_CANON,
    _STACK_BASE_REGS,
    _SYSV_ARG_ORDER,
    _WIN64_ARG_ORDER,
    _ZERO_REGS,
    _build_symbol_maps,
    _clean_symbol_prefix,
    _order_blocks,
    _parse_instruction,
    _parse_int_literal,
    _split_operands,
    infer_abi_from_cfg,
    resolve_symbol_name,
)

# ---------------------------------------------------------------------------
# Public Pydantic models
# ---------------------------------------------------------------------------


class RecoveredField(BaseModel):
    """Single recovered member field within an inferred C struct."""

    offset: int
    offset_hex: str
    size: int
    inferred_type: str
    name: str
    access_count: int = 1
    access_modes: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class RecoveredStruct(BaseModel):
    """Recovered C struct layout aggregated across one or more functions."""

    name: str
    base_var: str
    total_size: int
    fields: list[RecoveredField] = Field(default_factory=list)
    functions: list[str] = Field(default_factory=list)
    c_definition: str
    ida_python_snippet: str


class TypeRecoveryReport(BaseModel):
    """Cross-function struct & type recovery report."""

    functions_analyzed: int
    structs: list[RecoveredStruct] = Field(default_factory=list)
    combined_c_header: str
    summary: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Architecture width tables & API semantic signatures
# ---------------------------------------------------------------------------

_SIZE_QUALIFIER_RE = re.compile(
    r"^\s*(qword|dword|word|byte|xmmword|ymmword|oword)\b",
    re.IGNORECASE,
)
_SIZE_QUALIFIER_MAP: dict[str, int] = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "qword": 8,
    "oword": 16,
    "xmmword": 16,
    "ymmword": 32,
}

_MEM_BRACKET_RE = re.compile(
    r"^(?:(?:qword|dword|word|byte|xmmword|ymmword|oword|tbyte|fword)\s+)?"
    r"(?:ptr\s+)?(?:[cdefgs]s:)?\[([^\]]+)\](!?)$",
    re.IGNORECASE,
)
_X86_DISP_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9]*)(?:\s*([+-])\s*(#?0x[0-9a-fA-F]+|#?\d+))?$"
)
_ARM_DISP_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9]*)\s*,\s*#?([+-]?(?:0x[0-9a-fA-F]+|\d+))$"
)

_REG_WIDTH_X86: dict[str, int] = {
    # 8-bit
    "al": 1, "ah": 1, "bl": 1, "bh": 1, "cl": 1, "ch": 1, "dl": 1, "dh": 1,
    "sil": 1, "dil": 1, "bpl": 1, "spl": 1,
    **{f"r{i}b": 1 for i in range(8, 16)},
    # 16-bit
    "ax": 2, "bx": 2, "cx": 2, "dx": 2, "si": 2, "di": 2, "bp": 2, "sp": 2,
    **{f"r{i}w": 2 for i in range(8, 16)},
    # 32-bit
    "eax": 4, "ebx": 4, "ecx": 4, "edx": 4, "esi": 4, "edi": 4, "ebp": 4, "esp": 4,
    **{f"r{i}d": 4 for i in range(8, 16)},
    # 64-bit
    "rax": 8, "rbx": 8, "rcx": 8, "rdx": 8, "rsi": 8, "rdi": 8, "rbp": 8, "rsp": 8,
    **{f"r{i}": 8 for i in range(8, 16)},
    # ARM64
    **{f"w{i}": 4 for i in range(31)},
    **{f"x{i}": 8 for i in range(31)},
    "wzr": 4, "xzr": 8, "fp": 8, "lr": 8,
    # ARM32
    **{f"r{i}": 4 for i in range(8)},
}

_ARM_LOAD_WIDTHS: dict[str, tuple[int, bool]] = {
    "ldrb": (1, False),
    "ldurb": (1, False),
    "ldrsb": (1, True),
    "ldursb": (1, True),
    "ldrh": (2, False),
    "ldurh": (2, False),
    "ldrsh": (2, True),
    "ldursh": (2, True),
    "ldrsw": (4, True),
    "ldursw": (4, True),
}
_ARM_STORE_WIDTHS: dict[str, int] = {
    "strb": 1,
    "sturb": 1,
    "strh": 2,
    "sturh": 2,
}

_STRING_ARG1_APIS = frozenset({
    "strlen", "strnlen", "strcmp", "strncmp", "strcasecmp", "strncasecmp",
    "strcpy", "strncpy", "strlcpy", "strcat", "strncat", "strlcat",
    "strdup", "strndup", "strchr", "strrchr", "strstr", "strpbrk", "strtok",
    "printf", "puts", "fputs", "atoi", "atol", "atoll", "strtol", "strtoul",
    "strtoll", "strtoull", "fopen", "open", "unlink", "stat", "lstat",
})
_STRING_ARG2_APIS = frozenset({
    "strcmp", "strncmp", "strcasecmp", "strncasecmp",
    "strcpy", "strncpy", "strlcpy", "strcat", "strncat", "strlcat",
    "strstr", "fprintf", "sprintf", "dprintf",
})
_STRING_ARG3_APIS = frozenset({
    "snprintf", "vsnprintf",
})

_VOID_PTR_ARG1_APIS = frozenset({
    "free", "m_free", "buf_free", "realloc", "memcpy", "memmove", "memcmp",
    "memset", "bzero", "explicit_bzero", "munmap", "__memcpy_chk",
    "__memmove_chk", "__memset_chk", "memcpy_s", "memmove_s", "memset_s",
})
_VOID_PTR_ARG2_APIS = frozenset({
    "memcpy", "memmove", "memcmp", "read", "write", "recv", "send",
    "__memcpy_chk", "__memmove_chk", "memcpy_s", "memmove_s",
})

_SIZE_ARG1_APIS = frozenset({"malloc", "calloc", "alloca"})
_SIZE_ARG2_APIS = frozenset({"calloc", "strnlen", "strndup", "realloc", "snprintf", "vsnprintf"})
_SIZE_ARG3_APIS = frozenset({
    "memcpy", "memmove", "memcmp", "memset", "strncmp", "strncpy",
    "strlcpy", "strncat", "strlcat", "strncasecmp", "read", "write",
    "recv", "send", "__memcpy_chk", "__memmove_chk", "__memset_chk",
})

# APIs where arg1 is a buffer and arg3 (or arg2) gives its byte length
_BUF_LEN_ARG_PAIR: dict[str, tuple[int, int]] = {
    "memcpy": (0, 2),
    "memmove": (0, 2),
    "memset": (0, 2),
    "strncpy": (0, 2),
    "strlcpy": (0, 2),
    "strncat": (0, 2),
    "snprintf": (0, 1),
    "__memcpy_chk": (0, 2),
    "__memset_chk": (0, 2),
    "read": (1, 2),
    "write": (1, 2),
    "recv": (1, 2),
    "send": (1, 2),
}

_SIGNED_BRANCH_MNEMS = frozenset({
    "jg", "jnle", "jge", "jnl", "jl", "jnge", "jle", "jng", "js", "jns",
    "b.gt", "bgt", "b.ge", "bge", "b.lt", "blt", "b.le", "ble", "b.mi", "bmi", "b.pl", "bpl",
})
_UNSIGNED_BRANCH_MNEMS = frozenset({
    "ja", "jnbe", "jae", "jnb", "jnc", "jb", "jnae", "jc", "jbe", "jna",
    "b.hi", "bhi", "b.hs", "b.cs", "bhs", "b.lo", "b.cc", "blo", "b.ls", "bls",
})
_EQ_BRANCH_MNEMS = frozenset({"je", "jz", "jne", "jnz", "b.eq", "beq", "b.ne", "bne"})

_DEFAULT_INLINE_BUF_SIZE = 64

# ---------------------------------------------------------------------------
# Internal tracked values & per-field evidence
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _BasePtr:
    base_var: str


@dataclass(frozen=True)
class _FieldVal:
    base_var: str
    offset: int
    size: int
    is_addr: bool = False


@dataclass(frozen=True)
class _ImmVal:
    value: int


_TrackedVal = _BasePtr | _FieldVal | _ImmVal


@dataclass
class _FieldEvidence:
    offset: int
    size: int  # 0 when only seen via LEA / address-of so far
    access_count: int = 0
    modes: set[str] = field(default_factory=set)
    evidence: list[str] = field(default_factory=list)
    is_lea: bool = False
    has_scalar_access: bool = False
    explicit_array_len: int | None = None
    hint_char_ptr: bool = False
    hint_char_array: bool = False
    hint_byte_array: bool = False
    hint_void_ptr: bool = False
    hint_size_t: bool = False
    hint_signed: bool = False
    compared_to_zero: bool = False
    dereferenced: bool = False

    def add_evidence(self, note: str) -> None:
        if note not in self.evidence:
            self.evidence.append(note)

    def merge_from(self, other: _FieldEvidence) -> None:
        self.access_count += other.access_count
        self.modes.update(other.modes)
        for note in other.evidence:
            self.add_evidence(note)
        had_scalar = self.has_scalar_access
        self.is_lea = self.is_lea or other.is_lea
        self.has_scalar_access = had_scalar or other.has_scalar_access
        if other.size > 0 and (
            self.size == 0
            or (other.has_scalar_access and not had_scalar)
            or (other.size > self.size and not had_scalar)
        ):
            self.size = other.size
        if other.explicit_array_len is not None and (
            self.explicit_array_len is None or other.explicit_array_len > self.explicit_array_len
        ):
            self.explicit_array_len = other.explicit_array_len
        self.hint_char_ptr = self.hint_char_ptr or other.hint_char_ptr
        self.hint_char_array = self.hint_char_array or other.hint_char_array
        self.hint_byte_array = self.hint_byte_array or other.hint_byte_array
        self.hint_void_ptr = self.hint_void_ptr or other.hint_void_ptr
        self.hint_size_t = self.hint_size_t or other.hint_size_t
        self.hint_signed = self.hint_signed or other.hint_signed
        self.compared_to_zero = self.compared_to_zero or other.compared_to_zero
        self.dereferenced = self.dereferenced or other.dereferenced


@dataclass
class _StructObservation:
    func_name: str
    base_var: str
    fields: dict[int, _FieldEvidence] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def _normalize_api_name(name: str) -> str:
    s = _clean_symbol_prefix(name.strip())
    for suffix in ("@plt", "@got", "@got.plt"):
        if s.endswith(suffix):
            s = s[: -len(suffix)]
    if s.startswith("_") and not s.startswith("__"):
        s = s[1:]
    return s.lower()


def _parse_mem_operand(operand: str) -> tuple[str, int, int | None] | None:
    """Parse memory operand into (base_reg_lower, offset, explicit_size_or_None)."""
    raw = operand.strip()
    m = _MEM_BRACKET_RE.match(raw)
    if not m:
        return None
    inner = m.group(1).strip()

    explicit_size: int | None = None
    qm = _SIZE_QUALIFIER_RE.match(raw)
    if qm:
        explicit_size = _SIZE_QUALIFIER_MAP.get(qm.group(1).lower())

    m_arm = _ARM_DISP_RE.match(inner)
    if m_arm:
        base_raw = m_arm.group(1).strip().lower()
        offset = _parse_int_literal(m_arm.group(2))
        if offset is None:
            return None
        return base_raw, offset, explicit_size

    m_x86 = _X86_DISP_RE.match(inner)
    if m_x86:
        base_raw = m_x86.group(1).strip().lower()
        sign = m_x86.group(2)
        disp_tok = m_x86.group(3)
        if disp_tok is None:
            return base_raw, 0, explicit_size
        parsed = _parse_int_literal(disp_tok)
        if parsed is None:
            return None
        offset = -parsed if sign == "-" else parsed
        return base_raw, offset, explicit_size

    return None


def _reg_width(raw_reg: str) -> int | None:
    return _REG_WIDTH_X86.get(raw_reg.strip().lower())


def _abi_arg_order(abi: str) -> tuple[str, ...]:
    if abi == "win64":
        return _WIN64_ARG_ORDER
    if abi == "arm64":
        return _ARM64_ARG_ORDER
    if abi == "arm32":
        return _ARM32_ARG_ORDER
    return _SYSV_ARG_ORDER


def _abi_caller_saved(abi: str) -> frozenset[str]:
    if abi == "arm64":
        return _CALLER_SAVED_ARM64
    if abi == "arm32":
        return _CALLER_SAVED_ARM32
    return _CALLER_SAVED_X86


def _is_stack_slot(base_low: str) -> bool:
    return base_low in _STACK_BASE_REGS


def _stack_key(base_low: str, offset: int) -> tuple[str, int]:
    canon = _REG_CANON.get(base_low, base_low)
    return (canon, offset)


# ---------------------------------------------------------------------------
# Per-function CFG field & semantic extraction
# ---------------------------------------------------------------------------


def _analyze_function_cfg(
    cfg: CfgResult,
    *,
    annotations: list[AnnotationRecord] | None = None,
    known_functions: list[FunctionInfo] | None = None,
) -> list[_StructObservation]:
    """Analyze one function CFG and return per-base_var struct observations."""
    if not cfg.blocks:
        return []

    addr_to_name, alias_to_name, _ = _build_symbol_maps(annotations, known_functions)
    func_name = addr_to_name.get(cfg.address) or _clean_symbol_prefix(cfg.name) or f"sub_{cfg.address:x}"
    abi = infer_abi_from_cfg(cfg)
    param_map = _ABI_PARAM_MAPS.get(abi, _ABI_PARAM_MAPS["sysv"])
    arg_order = _abi_arg_order(abi)
    caller_saved = _abi_caller_saved(abi)

    blocks_by_addr = {b.address: b for b in cfg.blocks}
    cfg_addrs = set(blocks_by_addr)
    entry_addr = cfg.address if cfg.address in blocks_by_addr else cfg.blocks[0].address
    ordered_addrs = _order_blocks(cfg.blocks, entry_addr)

    preds: dict[int, list[int]] = defaultdict(list)
    for blk in cfg.blocks:
        if blk.jump_target is not None and blk.jump_target in cfg_addrs:
            preds[blk.jump_target].append(blk.address)
        if blk.fail_target is not None and blk.fail_target in cfg_addrs:
            preds[blk.fail_target].append(blk.address)

    # Track observations keyed by base_var ("arg1", "arg2", ...)
    obs_by_base: dict[str, dict[int, _FieldEvidence]] = defaultdict(dict)

    def _get_or_create_field(
        base_var: str,
        offset: int,
        size: int,
        *,
        mode: Literal["read", "write"] | None = None,
        is_lea: bool = False,
        signed: bool = False,
        note: str | None = None,
    ) -> _FieldEvidence:
        fields = obs_by_base[base_var]
        fe = fields.get(offset)
        if fe is None:
            fe = _FieldEvidence(offset=offset, size=size if not is_lea else 0)
            fields[offset] = fe
        fe.access_count += 1
        if mode is not None:
            fe.modes.add(mode)
        if is_lea:
            fe.is_lea = True
        elif size > 0:
            fe.has_scalar_access = True
            if fe.size == 0 or size > fe.size:
                fe.size = size
        if signed:
            fe.hint_signed = True
            fe.add_evidence(f"{func_name}: sign-extended load -> signed")
        if note:
            fe.add_evidence(note)
        return fe

    def _record_mem_access(
        mem: tuple[str, int, int | None],
        inferred_size: int,
        *,
        mode: Literal["read", "write"],
        reg_val: dict[str, _TrackedVal],
        is_lea: bool = False,
        signed: bool = False,
    ) -> _FieldVal | None:
        base_low, offset, explicit_size = mem
        if base_low in _PC_BASE_REGS or _is_stack_slot(base_low) or offset < 0:
            return None
        base_canon = _REG_CANON.get(base_low)
        if not base_canon:
            return None
        tracked = reg_val.get(base_canon)
        if isinstance(tracked, _BasePtr):
            width = 0 if is_lea else (explicit_size or inferred_size or 8)
            note = (
                f"{func_name}: address-of {tracked.base_var}+0x{offset:x}"
                if is_lea
                else f"{func_name}: {mode} {width}B via {tracked.base_var}+0x{offset:x}"
            )
            _get_or_create_field(
                tracked.base_var,
                offset,
                width,
                mode=mode,
                is_lea=is_lea,
                signed=signed,
                note=note,
            )
            return _FieldVal(tracked.base_var, offset, width, is_addr=is_lea)
        if isinstance(tracked, _FieldVal) and not tracked.is_addr and not is_lea:
            # Dereferencing a loaded struct field confirms it is a pointer!
            fe = obs_by_base[tracked.base_var].get(tracked.offset)
            if fe is not None:
                fe.dereferenced = True
                if fe.compared_to_zero:
                    fe.hint_void_ptr = True
                    fe.add_evidence(f"{func_name}: null-checked and dereferenced -> void *")
                else:
                    fe.hint_void_ptr = True
                    fe.add_evidence(f"{func_name}: dereferenced as pointer -> void *")
        return None

    def _apply_call_semantics(
        callee_raw: str,
        reg_val: dict[str, _TrackedVal],
    ) -> None:
        api = _normalize_api_name(callee_raw)
        if not api:
            return

        args: list[_TrackedVal | None] = [
            reg_val.get(arg_order[i]) if i < len(arg_order) else None
            for i in range(4)
        ]

        # Capture explicit buffer length constants for inline array sizing
        pair = _BUF_LEN_ARG_PAIR.get(api)
        if pair is not None:
            buf_idx, len_idx = pair
            buf_arg = args[buf_idx] if buf_idx < len(args) else None
            len_arg = args[len_idx] if len_idx < len(args) else None
            if isinstance(buf_arg, _FieldVal) and buf_arg.is_addr and isinstance(len_arg, _ImmVal) and len_arg.value > 0:
                fe = obs_by_base[buf_arg.base_var].get(buf_arg.offset)
                if fe is not None and (fe.explicit_array_len is None or len_arg.value > fe.explicit_array_len):
                    fe.explicit_array_len = len_arg.value
                    fe.add_evidence(f"{func_name}: {api} length {len_arg.value}")

        # arg1 string APIs
        if api in _STRING_ARG1_APIS and isinstance(args[0], _FieldVal):
            fv = args[0]
            fe = obs_by_base[fv.base_var].get(fv.offset)
            if fe is not None:
                if fv.is_addr:
                    fe.hint_char_array = True
                    fe.add_evidence(f"{func_name}: &field passed as arg1 to {api} -> char[N]")
                else:
                    fe.hint_char_ptr = True
                    fe.add_evidence(f"{func_name}: arg1 of {api} -> char *")

        # arg2 string APIs
        if api in _STRING_ARG2_APIS and isinstance(args[1], _FieldVal):
            fv = args[1]
            fe = obs_by_base[fv.base_var].get(fv.offset)
            if fe is not None:
                if fv.is_addr:
                    fe.hint_char_array = True
                    fe.add_evidence(f"{func_name}: &field passed as arg2 to {api} -> char[N]")
                else:
                    fe.hint_char_ptr = True
                    fe.add_evidence(f"{func_name}: arg2 of {api} -> char *")

        # arg3 string APIs (e.g. snprintf format)
        if api in _STRING_ARG3_APIS and isinstance(args[2], _FieldVal):
            fv = args[2]
            fe = obs_by_base[fv.base_var].get(fv.offset)
            if fe is not None:
                if fv.is_addr:
                    fe.hint_char_array = True
                    fe.add_evidence(f"{func_name}: &field passed as arg3 to {api} -> char[N]")
                else:
                    fe.hint_char_ptr = True
                    fe.add_evidence(f"{func_name}: arg3 of {api} -> char *")

        # arg1 void* / buffer APIs
        if api in _VOID_PTR_ARG1_APIS and isinstance(args[0], _FieldVal):
            fv = args[0]
            fe = obs_by_base[fv.base_var].get(fv.offset)
            if fe is not None:
                if fv.is_addr:
                    fe.hint_byte_array = True
                    fe.add_evidence(f"{func_name}: &field passed as arg1 to {api} -> buffer")
                else:
                    fe.hint_void_ptr = True
                    fe.add_evidence(f"{func_name}: arg1 of {api} -> void *")

        # arg2 void* / buffer APIs
        if api in _VOID_PTR_ARG2_APIS and isinstance(args[1], _FieldVal):
            fv = args[1]
            fe = obs_by_base[fv.base_var].get(fv.offset)
            if fe is not None:
                if fv.is_addr:
                    fe.hint_byte_array = True
                    fe.add_evidence(f"{func_name}: &field passed as arg2 to {api} -> buffer")
                else:
                    fe.hint_void_ptr = True
                    fe.add_evidence(f"{func_name}: arg2 of {api} -> void *")

        # size_t length arguments
        for idx, api_set in (
            (0, _SIZE_ARG1_APIS),
            (1, _SIZE_ARG2_APIS),
            (2, _SIZE_ARG3_APIS),
        ):
            arg_val = args[idx]
            if api in api_set and isinstance(arg_val, _FieldVal) and not arg_val.is_addr:
                fe = obs_by_base[arg_val.base_var].get(arg_val.offset)
                if fe is not None:
                    fe.hint_size_t = True
                    fe.add_evidence(f"{func_name}: arg{idx + 1} of {api} -> size_t")

    # Block-level exit states for lightweight forward propagation
    exit_regs: dict[int, dict[str, _TrackedVal]] = {}
    exit_stack: dict[int, dict[tuple[str, int], _TrackedVal]] = {}

    for addr in ordered_addrs:
        blk = blocks_by_addr[addr]
        reg_val: dict[str, _TrackedVal] = {}
        stack_val: dict[tuple[str, int], _TrackedVal] = {}

        if addr == entry_addr:
            for reg, arg_name in param_map.items():
                reg_val[reg] = _BasePtr(arg_name)
        else:
            visited_preds = [p for p in preds.get(addr, []) if p in exit_regs]
            if visited_preds:
                # Merge predecessor states: preserve consistent tracked registers & stack slots
                first_p = visited_preds[0]
                for k, v in exit_regs[first_p].items():
                    if all(exit_regs[p].get(k) == v for p in visited_preds[1:]):
                        reg_val[k] = v
                for sk, sv in exit_stack[first_p].items():
                    if all(exit_stack[p].get(sk) == sv for p in visited_preds[1:]):
                        stack_val[sk] = sv

        last_cmp: tuple[str, _FieldVal | None, _TrackedVal | None] | None = None

        for raw in blk.instructions:
            _, mnem, op_str, comment = _parse_instruction(raw)
            if not mnem:
                continue
            ops = _split_operands(op_str)

            # ---- Calls ----
            if mnem in _CALL_MNEMONICS:
                callee, _ = resolve_symbol_name(op_str, comment, addr_to_name, alias_to_name)
                _apply_call_semantics(callee, reg_val)
                for cs in caller_saved:
                    reg_val.pop(cs, None)
                last_cmp = None
                continue

            # ---- ARM64 compare-and-branch ----
            if mnem in ("cbz", "cbnz") and ops:
                canon = _REG_CANON.get(ops[0].strip().lower())
                tv = reg_val.get(canon) if canon else None
                if isinstance(tv, _FieldVal) and not tv.is_addr:
                    fe = obs_by_base[tv.base_var].get(tv.offset)
                    if fe is not None:
                        fe.compared_to_zero = True
                        if fe.dereferenced:
                            fe.hint_void_ptr = True
                            fe.add_evidence(f"{func_name}: null-checked and dereferenced -> void *")
                last_cmp = None
                continue

            # ---- Conditional branches using last_cmp ----
            if mnem in _COND_BRANCH_OPS:
                if last_cmp is not None:
                    cmp_kind, fv, rhs = last_cmp
                    if fv is not None and not fv.is_addr:
                        fe = obs_by_base[fv.base_var].get(fv.offset)
                        if fe is not None:
                            is_zero_rhs = isinstance(rhs, _ImmVal) and rhs.value == 0
                            if cmp_kind == "test_self" or (cmp_kind == "cmp" and is_zero_rhs):
                                if mnem in _EQ_BRANCH_MNEMS:
                                    fe.compared_to_zero = True
                                    if fe.dereferenced:
                                        fe.hint_void_ptr = True
                                        fe.add_evidence(
                                            f"{func_name}: null-checked and dereferenced -> void *"
                                        )
                                elif mnem in _SIGNED_BRANCH_MNEMS:
                                    fe.hint_signed = True
                                    fe.add_evidence(f"{func_name}: signed zero check ({mnem}) -> signed")
                            elif cmp_kind == "cmp":
                                if mnem in _UNSIGNED_BRANCH_MNEMS:
                                    if fe.size == 8 or fv.size == 8:
                                        fe.hint_size_t = True
                                        fe.add_evidence(
                                            f"{func_name}: unsigned length check ({mnem}) -> size_t"
                                        )
                                elif mnem in _SIGNED_BRANCH_MNEMS:
                                    fe.hint_signed = True
                                    fe.add_evidence(
                                        f"{func_name}: signed comparison ({mnem}) -> signed"
                                    )
                last_cmp = None
                continue

            # ---- cmp / test ----
            if mnem in ("cmp", "cmpl", "cmpq", "cmpw", "cmpb", "subs") and len(ops) >= 2:
                lhs_raw, rhs_raw = ops[0].strip(), ops[1].strip()
                def _record_cmp_mem(
                    mem_op: tuple[str, int, int | None],
                    width: int,
                    mode: Literal["read", "write"],
                    rv: dict[str, _TrackedVal],
                ) -> _FieldVal | None:
                    return _record_mem_access(mem_op, width, mode=mode, reg_val=rv)

                lhs_val = _resolve_cmp_operand(
                    lhs_raw, rhs_raw, reg_val, stack_val, _record_cmp_mem
                )
                rhs_val = _resolve_cmp_operand(
                    rhs_raw, lhs_raw, reg_val, stack_val, _record_cmp_mem
                )
                if isinstance(lhs_val, _FieldVal):
                    last_cmp = ("cmp", lhs_val, rhs_val)
                elif isinstance(rhs_val, _FieldVal):
                    last_cmp = ("cmp", rhs_val, lhs_val)
                else:
                    last_cmp = None
                # Immediate zero comparison detection (even without following branch in same block)
                if last_cmp is not None and last_cmp[1] is not None:
                    fv_cmp, rhs_cmp = last_cmp[1], last_cmp[2]
                    if isinstance(rhs_cmp, _ImmVal) and rhs_cmp.value == 0:
                        fe = obs_by_base[fv_cmp.base_var].get(fv_cmp.offset)
                        if fe is not None:
                            fe.compared_to_zero = True
                            if fe.dereferenced:
                                fe.hint_void_ptr = True
                                fe.add_evidence(f"{func_name}: null-checked and dereferenced -> void *")
                continue

            if mnem in ("test", "testl", "testq", "testw", "testb", "tst") and len(ops) >= 2:
                lhs_raw, rhs_raw = ops[0].strip(), ops[1].strip()
                lhs_canon = _REG_CANON.get(lhs_raw.lower())
                rhs_canon = _REG_CANON.get(rhs_raw.lower())
                if lhs_canon and lhs_canon == rhs_canon:
                    tv = reg_val.get(lhs_canon)
                    if isinstance(tv, _FieldVal) and not tv.is_addr:
                        fe = obs_by_base[tv.base_var].get(tv.offset)
                        if fe is not None:
                            fe.compared_to_zero = True
                            if fe.dereferenced:
                                fe.hint_void_ptr = True
                                fe.add_evidence(f"{func_name}: null-checked and dereferenced -> void *")
                        last_cmp = ("test_self", tv, _ImmVal(0))
                        continue
                last_cmp = None
                continue

            # ---- ARM64 loads: ldr/ldrb/ldrh/ldrsw/ldur/... ----
            if (mnem in _ARM_LOAD_WIDTHS or mnem in ("ldr", "ldur")) and len(ops) >= 2:
                dst_raw, src_raw = ops[0].strip(), ops[1].strip()
                dst_canon = _REG_CANON.get(dst_raw.lower())
                mem = _parse_mem_operand(src_raw)
                if mem is not None:
                    base_low, off, _ = mem
                    if _is_stack_slot(base_low):
                        if dst_canon:
                            sk = _stack_key(base_low, off)
                            if sk in stack_val:
                                reg_val[dst_canon] = stack_val[sk]
                            else:
                                reg_val.pop(dst_canon, None)
                    else:
                        if mnem in _ARM_LOAD_WIDTHS:
                            width, is_signed = _ARM_LOAD_WIDTHS[mnem]
                        else:
                            width = _reg_width(dst_raw) or 8
                            is_signed = False
                        fv = _record_mem_access(
                            mem, width, mode="read", reg_val=reg_val, signed=is_signed
                        )
                        if dst_canon:
                            if fv is not None:
                                reg_val[dst_canon] = fv
                            else:
                                reg_val.pop(dst_canon, None)
                elif dst_canon:
                    reg_val.pop(dst_canon, None)
                continue

            # ---- ARM64 load pair: ldp x1, x2, [base, #off] ----
            if mnem == "ldp" and len(ops) >= 3:
                d1_raw, d2_raw, src_raw = ops[0].strip(), ops[1].strip(), ops[2].strip()
                d1_canon = _REG_CANON.get(d1_raw.lower())
                d2_canon = _REG_CANON.get(d2_raw.lower())
                mem = _parse_mem_operand(src_raw)
                if mem is not None:
                    base_low, off, exp_sz = mem
                    width = _reg_width(d1_raw) or 8
                    if _is_stack_slot(base_low):
                        for dc, slot_off in ((d1_canon, off), (d2_canon, off + width)):
                            if dc:
                                sk = _stack_key(base_low, slot_off)
                                if sk in stack_val:
                                    reg_val[dc] = stack_val[sk]
                                else:
                                    reg_val.pop(dc, None)
                    else:
                        fv1 = _record_mem_access(
                            (base_low, off, exp_sz), width, mode="read", reg_val=reg_val
                        )
                        fv2 = _record_mem_access(
                            (base_low, off + width, exp_sz), width, mode="read", reg_val=reg_val
                        )
                        if d1_canon:
                            if fv1 is not None:
                                reg_val[d1_canon] = fv1
                            else:
                                reg_val.pop(d1_canon, None)
                        if d2_canon:
                            if fv2 is not None:
                                reg_val[d2_canon] = fv2
                            else:
                                reg_val.pop(d2_canon, None)
                continue

            # ---- ARM64 stores: str/strb/strh/stur/... ----
            if (mnem in _ARM_STORE_WIDTHS or mnem in ("str", "stur")) and len(ops) >= 2:
                src_raw, dst_raw = ops[0].strip(), ops[1].strip()
                mem = _parse_mem_operand(dst_raw)
                if mem is not None:
                    base_low, off, _ = mem
                    src_canon = _REG_CANON.get(src_raw.lower())
                    if _is_stack_slot(base_low):
                        sk = _stack_key(base_low, off)
                        if src_canon and src_canon in reg_val:
                            stack_val[sk] = reg_val[src_canon]
                        else:
                            stack_val.pop(sk, None)
                    else:
                        width = _ARM_STORE_WIDTHS.get(mnem) or _reg_width(src_raw) or 8
                        _record_mem_access(mem, width, mode="write", reg_val=reg_val)
                continue

            # ---- ARM64 store pair: stp x1, x2, [base, #off] ----
            if mnem == "stp" and len(ops) >= 3:
                s1_raw, s2_raw, dst_raw = ops[0].strip(), ops[1].strip(), ops[2].strip()
                mem = _parse_mem_operand(dst_raw)
                if mem is not None:
                    base_low, off, exp_sz = mem
                    width = _reg_width(s1_raw) or 8
                    if _is_stack_slot(base_low):
                        for s_raw, slot_off in ((s1_raw, off), (s2_raw, off + width)):
                            sc = _REG_CANON.get(s_raw.lower())
                            sk = _stack_key(base_low, slot_off)
                            if sc and sc in reg_val:
                                stack_val[sk] = reg_val[sc]
                            else:
                                stack_val.pop(sk, None)
                    else:
                        _record_mem_access(
                            (base_low, off, exp_sz), width, mode="write", reg_val=reg_val
                        )
                        _record_mem_access(
                            (base_low, off + width, exp_sz), width, mode="write", reg_val=reg_val
                        )
                continue

            # ---- x86 LEA ----
            if mnem == "lea" and len(ops) >= 2:
                dst_raw, src_raw = ops[0].strip(), ops[1].strip()
                dst_canon = _REG_CANON.get(dst_raw.lower())
                mem = _parse_mem_operand(src_raw)
                if mem is not None:
                    fv = _record_mem_access(
                        mem, 0, mode="read", reg_val=reg_val, is_lea=True
                    )
                    if dst_canon:
                        if fv is not None:
                            reg_val[dst_canon] = fv
                        else:
                            reg_val.pop(dst_canon, None)
                elif dst_canon:
                    reg_val.pop(dst_canon, None)
                continue

            # ---- ARM64 add dst, base, #off (address-of struct member) ----
            if mnem == "add" and len(ops) == 3:
                dst_raw, src1_raw, src2_raw = ops[0].strip(), ops[1].strip(), ops[2].strip()
                dst_canon = _REG_CANON.get(dst_raw.lower())
                src1_canon = _REG_CANON.get(src1_raw.lower())
                imm_off = _parse_int_literal(src2_raw)
                if (
                    dst_canon
                    and src1_canon
                    and imm_off is not None
                    and imm_off >= 0
                    and isinstance(reg_val.get(src1_canon), _BasePtr)
                ):
                    fv = _record_mem_access(
                        (src1_raw.lower(), imm_off, None),
                        0,
                        mode="read",
                        reg_val=reg_val,
                        is_lea=True,
                    )
                    if fv is not None:
                        reg_val[dst_canon] = fv
                    else:
                        reg_val.pop(dst_canon, None)
                elif dst_canon:
                    reg_val.pop(dst_canon, None)
                continue

            # ---- x86 / ARM64 mov, movabs, movzx, movsx, movsxd ----
            if mnem in ("mov", "movabs", "movzx", "movsx", "movsxd", "movz", "movn") and len(ops) >= 2:
                dst_raw, src_raw = ops[0].strip(), ops[1].strip()
                dst_mem = _parse_mem_operand(dst_raw)
                src_mem = _parse_mem_operand(src_raw)
                is_signed_load = mnem in ("movsx", "movsxd")

                if dst_mem is not None:
                    base_low, off, _ = dst_mem
                    src_canon = _REG_CANON.get(src_raw.lower())
                    if _is_stack_slot(base_low):
                        sk = _stack_key(base_low, off)
                        if src_canon and src_canon in reg_val:
                            stack_val[sk] = reg_val[src_canon]
                        else:
                            imm = _parse_int_literal(src_raw)
                            if imm is not None:
                                stack_val[sk] = _ImmVal(imm)
                            else:
                                stack_val.pop(sk, None)
                    else:
                        width = _reg_width(src_raw) or 4
                        _record_mem_access(dst_mem, width, mode="write", reg_val=reg_val)
                    continue

                dst_canon = _REG_CANON.get(dst_raw.lower())
                if src_mem is not None:
                    base_low, off, exp_sz = src_mem
                    if _is_stack_slot(base_low):
                        if dst_canon:
                            sk = _stack_key(base_low, off)
                            if sk in stack_val:
                                reg_val[dst_canon] = stack_val[sk]
                            else:
                                reg_val.pop(dst_canon, None)
                    else:
                        if exp_sz is not None:
                            width = exp_sz
                        elif mnem == "movsxd":
                            width = 4
                        else:
                            width = _reg_width(dst_raw) or 8
                        fv = _record_mem_access(
                            src_mem, width, mode="read", reg_val=reg_val, signed=is_signed_load
                        )
                        if dst_canon:
                            if fv is not None:
                                reg_val[dst_canon] = fv
                            else:
                                reg_val.pop(dst_canon, None)
                    continue

                # Register-to-register or immediate-to-register move
                if dst_canon:
                    if src_raw.lower() in _ZERO_REGS:
                        reg_val[dst_canon] = _ImmVal(0)
                    else:
                        src_canon = _REG_CANON.get(src_raw.lower())
                        if src_canon and src_canon in reg_val:
                            reg_val[dst_canon] = reg_val[src_canon]
                        else:
                            imm = _parse_int_literal(src_raw)
                            if imm is not None:
                                reg_val[dst_canon] = _ImmVal(imm)
                            else:
                                reg_val.pop(dst_canon, None)
                continue

            # ---- Zero idiom: xor eax, eax / sub eax, eax ----
            if mnem in ("xor", "sub") and len(ops) == 2 and ops[0].strip().lower() == ops[1].strip().lower():
                dst_canon = _REG_CANON.get(ops[0].strip().lower())
                if dst_canon:
                    reg_val[dst_canon] = _ImmVal(0)
                continue

            # ---- Arithmetic / bitwise / inc / dec touching memory ----
            if mnem in ("add", "sub", "and", "or", "xor", "inc", "dec") and ops:
                dst_raw = ops[0].strip()
                dst_mem = _parse_mem_operand(dst_raw)
                if dst_mem is not None:
                    src_w = _reg_width(ops[1].strip()) if len(ops) >= 2 else None
                    width = dst_mem[2] or src_w or 4
                    _record_mem_access(dst_mem, width, mode="read", reg_val=reg_val)
                    _record_mem_access(dst_mem, width, mode="write", reg_val=reg_val)
                else:
                    if len(ops) >= 2:
                        src_mem = _parse_mem_operand(ops[1].strip())
                        if src_mem is not None:
                            width = src_mem[2] or _reg_width(dst_raw) or 4
                            _record_mem_access(src_mem, width, mode="read", reg_val=reg_val)
                    dst_canon = _REG_CANON.get(dst_raw.lower())
                    if dst_canon:
                        reg_val.pop(dst_canon, None)

        exit_regs[addr] = dict(reg_val)
        exit_stack[addr] = dict(stack_val)

    observations: list[_StructObservation] = []
    for base_var, field_map in obs_by_base.items():
        if field_map:
            observations.append(
                _StructObservation(func_name=func_name, base_var=base_var, fields=field_map)
            )
    return observations


_RecordMemFn = Callable[
    [tuple[str, int, int | None], int, Literal["read", "write"], dict[str, _TrackedVal]],
    _FieldVal | None,
]


def _resolve_cmp_operand(
    raw_op: str,
    other_op: str,
    reg_val: dict[str, _TrackedVal],
    stack_val: dict[tuple[str, int], _TrackedVal],
    record_mem: _RecordMemFn,
) -> _TrackedVal | None:
    """Resolve a cmp operand to a tracked value, recording direct memory reads."""
    mem = _parse_mem_operand(raw_op)
    if mem is not None:
        base_low, off, exp_sz = mem
        if _is_stack_slot(base_low):
            return stack_val.get(_stack_key(base_low, off))
        width = exp_sz or _reg_width(other_op) or 4
        return record_mem(mem, width, "read", reg_val)

    if raw_op.lower() in _ZERO_REGS:
        return _ImmVal(0)
    canon = _REG_CANON.get(raw_op.lower())
    if canon and canon in reg_val:
        return reg_val[canon]
    imm = _parse_int_literal(raw_op)
    if imm is not None:
        return _ImmVal(imm)
    return None


# ---------------------------------------------------------------------------
# Cross-function clustering & final type/layout resolution
# ---------------------------------------------------------------------------


@dataclass
class _StructCluster:
    base_vars: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    fields: dict[int, _FieldEvidence] = field(default_factory=dict)

    def add_observation(self, obs: _StructObservation) -> None:
        self.base_vars.append(obs.base_var)
        if obs.func_name not in self.functions:
            self.functions.append(obs.func_name)
        for off, fe in obs.fields.items():
            if off in self.fields:
                self.fields[off].merge_from(fe)
            else:
                copied = _FieldEvidence(offset=fe.offset, size=fe.size)
                copied.merge_from(fe)
                self.fields[off] = copied


def _effective_span(fe: _FieldEvidence) -> int:
    """Minimal byte span used during compatibility checks before final array sizing."""
    if fe.size > 0:
        return fe.size
    return 1


def _are_compatible_and_shared(
    fields_a: dict[int, _FieldEvidence],
    fields_b: dict[int, _FieldEvidence],
) -> tuple[bool, int]:
    """Check layout compatibility (no conflicting overlaps) and count shared (offset, size) fields."""
    shared = 0
    for off_a, fa in fields_a.items():
        span_a = _effective_span(fa)
        end_a = off_a + span_a
        for off_b, fb in fields_b.items():
            span_b = _effective_span(fb)
            end_b = off_b + span_b
            if off_a == off_b:
                # Same starting offset: compatible if same size or either is LEA-only
                if fa.size == fb.size or fa.size == 0 or fb.size == 0:
                    shared += 1
                else:
                    return False, 0
            elif off_a < end_b and off_b < end_a:
                # Partial overlap between different starting offsets -> layout conflict
                return False, 0
    return True, shared


def _cluster_observations(observations: list[_StructObservation]) -> list[_StructCluster]:
    """Cluster per-function struct observations that share compatible (offset, size) signatures."""
    clusters: list[_StructCluster] = []
    # Sort richer observations first for stable greedy clustering
    ordered = sorted(
        observations,
        key=lambda o: (-len(o.fields), o.base_var, o.func_name),
    )

    for obs in ordered:
        best_cluster: _StructCluster | None = None
        best_shared = 0
        for cl in clusters:
            compatible, shared = _are_compatible_and_shared(cl.fields, obs.fields)
            if compatible and shared > best_shared:
                best_shared = shared
                best_cluster = cl

        if best_cluster is not None and best_shared > 0:
            best_cluster.add_observation(obs)
        else:
            new_cl = _StructCluster()
            new_cl.add_observation(obs)
            clusters.append(new_cl)

    return clusters


def _resolve_field_type_and_size(
    fe: _FieldEvidence,
    next_offset: int | None,
) -> tuple[str, int, str]:
    """Resolve final (inferred_type, byte_size, field_name) for a clustered field."""
    off = fe.offset
    max_gap = (next_offset - off) if (next_offset is not None and next_offset > off) else None

    def _pick_array_len() -> int:
        if fe.explicit_array_len is not None and fe.explicit_array_len > 0:
            if max_gap is not None:
                return min(fe.explicit_array_len, max_gap)
            return fe.explicit_array_len
        if max_gap is not None and max_gap > 0:
            return max_gap
        return _DEFAULT_INLINE_BUF_SIZE

    # 1. Inline char array (LEA + string API)
    if fe.hint_char_array:
        arr_len = _pick_array_len()
        return f"char[{arr_len}]", arr_len, f"buf_0x{off:x}"

    # 2. char * pointer (loaded value + string API)
    if fe.hint_char_ptr:
        return "char *", max(fe.size, 8) if fe.size in (0, 8) else fe.size, f"str_0x{off:x}"

    # 3. Inline byte buffer (LEA + memcpy/memset/read/write)
    if fe.hint_byte_array:
        arr_len = _pick_array_len()
        return f"uint8_t[{arr_len}]", arr_len, f"data_0x{off:x}"

    # 4. void * pointer (free/memcpy/memset or null-checked & dereferenced)
    if fe.hint_void_ptr or (fe.compared_to_zero and fe.dereferenced):
        return "void *", max(fe.size, 8) if fe.size in (0, 8) else fe.size, f"ptr_0x{off:x}"

    # 5. size_t (length API arg or unsigned 64-bit length check)
    if fe.hint_size_t:
        sz = fe.size if fe.size in (4, 8) else 8
        return "size_t", sz, f"len_0x{off:x}"

    # 6. Pure LEA without specific API hint
    if fe.is_lea and not fe.has_scalar_access:
        arr_len = _pick_array_len()
        if arr_len in (1, 2, 4, 8) and fe.explicit_array_len is None:
            scalar = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[arr_len]
            return scalar, arr_len, f"field_0x{off:x}"
        return f"uint8_t[{arr_len}]", arr_len, f"data_0x{off:x}"

    sz = fe.size or 8

    # 7. Signed integer (signed comparison or sign-extending load)
    if fe.hint_signed:
        signed_map = {1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t"}
        return signed_map.get(sz, "int32_t"), sz, f"field_0x{off:x}"

    # 8. Default width-based unsigned integer
    unsigned_map = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}
    if sz in unsigned_map:
        return unsigned_map[sz], sz, f"field_0x{off:x}"
    return f"uint8_t[{sz}]", sz, f"field_0x{off:x}"


# ---------------------------------------------------------------------------
# C struct & IDA Python code generators
# ---------------------------------------------------------------------------

_ARRAY_TYPE_RE = re.compile(r"^(.+)\[(\d+)\]$")


def _format_c_member(inferred_type: str, name: str) -> str:
    m = _ARRAY_TYPE_RE.match(inferred_type.strip())
    if m:
        elem_type = m.group(1).strip()
        count = m.group(2)
        return f"{elem_type} {name}[{count}];"
    if inferred_type.endswith("*"):
        return f"{inferred_type}{name};"
    return f"{inferred_type} {name};"


def _emit_c_struct(struct_name: str, fields: list[RecoveredField]) -> str:
    """Emit a byte-accurate, compilable C `typedef struct` with explicit gap padding."""
    lines = [f"typedef struct {struct_name} {{"]
    cursor = 0
    for fld in fields:
        if fld.offset > cursor:
            gap = fld.offset - cursor
            lines.append(f"    uint8_t _pad_0x{cursor:x}[{gap}]; /* +0x{cursor:x} ({gap}B padding) */")
        decl = _format_c_member(fld.inferred_type, fld.name)
        lines.append(f"    {decl} /* +0x{fld.offset:x} ({fld.size}B) */")
        cursor = max(cursor, fld.offset + fld.size)
    lines.append(f"}} {struct_name};")
    return "\n".join(lines)


def _ida_flag_for_field(fld: RecoveredField) -> str:
    if _ARRAY_TYPE_RE.match(fld.inferred_type):
        return "ida_bytes.FF_BYTE | ida_bytes.FF_DATA"
    return {
        1: "ida_bytes.FF_BYTE | ida_bytes.FF_DATA",
        2: "ida_bytes.FF_WORD | ida_bytes.FF_DATA",
        4: "ida_bytes.FF_DWORD | ida_bytes.FF_DATA",
        8: "ida_bytes.FF_QWORD | ida_bytes.FF_DATA",
    }.get(fld.size, "ida_bytes.FF_BYTE | ida_bytes.FF_DATA")


def _emit_ida_python(struct_name: str, fields: list[RecoveredField]) -> str:
    """Emit an IDA Python script defining the struct via `idc.add_struc` / `add_struc_member`."""
    lines = [
        "import ida_bytes",
        "import idc",
        "",
        f'sid = idc.add_struc(-1, "{struct_name}", 0)',
        "if sid != idc.BADADDR:",
    ]
    for fld in fields:
        flags = _ida_flag_for_field(fld)
        lines.append(
            f'    idc.add_struc_member(sid, "{fld.name}", 0x{fld.offset:x}, {flags}, -1, {fld.size})'
        )
        lines.append(
            f'    idc.set_member_cmt(sid, 0x{fld.offset:x}, "{fld.inferred_type}", 0)'
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------


def recover_struct_types(
    cfgs: list[CfgResult],
    *,
    base_name: str = "auto_struct",
    annotations: list[AnnotationRecord] | None = None,
    known_functions: list[FunctionInfo] | None = None,
) -> TypeRecoveryReport:
    """Recover C struct layouts and semantic field types across one or more function CFGs."""
    all_observations: list[_StructObservation] = []
    for cfg in cfgs:
        all_observations.extend(
            _analyze_function_cfg(
                cfg,
                annotations=annotations,
                known_functions=known_functions,
            )
        )

    if not all_observations:
        return TypeRecoveryReport(
            functions_analyzed=len(cfgs),
            structs=[],
            combined_c_header="/* No struct layouts recovered */\n",
            summary=[f"Analyzed {len(cfgs)} function(s); no struct field accesses detected."],
        )

    clusters = _cluster_observations(all_observations)
    # Rank richer / more widely shared structs first
    clusters.sort(key=lambda c: (-len(c.functions), -len(c.fields), min(c.base_vars)))

    recovered_structs: list[RecoveredStruct] = []
    for idx, cl in enumerate(clusters):
        struct_name = base_name if len(clusters) == 1 else f"{base_name}_{idx}"
        primary_base = Counter(cl.base_vars).most_common(1)[0][0]
        sorted_offsets = sorted(cl.fields)

        fields_out: list[RecoveredField] = []
        for i, off in enumerate(sorted_offsets):
            fe = cl.fields[off]
            next_off = sorted_offsets[i + 1] if i + 1 < len(sorted_offsets) else None
            inferred_type, byte_size, field_name = _resolve_field_type_and_size(fe, next_off)
            fields_out.append(
                RecoveredField(
                    offset=off,
                    offset_hex=f"0x{off:x}",
                    size=byte_size,
                    inferred_type=inferred_type,
                    name=field_name,
                    access_count=fe.access_count,
                    access_modes=sorted(fe.modes) if fe.modes else ["read"],
                    evidence=list(fe.evidence),
                )
            )

        total_size = max((f.offset + f.size for f in fields_out), default=0)
        c_def = _emit_c_struct(struct_name, fields_out)
        ida_py = _emit_ida_python(struct_name, fields_out)
        recovered_structs.append(
            RecoveredStruct(
                name=struct_name,
                base_var=primary_base,
                total_size=total_size,
                fields=fields_out,
                functions=list(cl.functions),
                c_definition=c_def,
                ida_python_snippet=ida_py,
            )
        )

    combined_header = (
        "#include <stddef.h>\n"
        "#include <stdint.h>\n\n"
        + "\n\n".join(s.c_definition for s in recovered_structs)
        + "\n"
    )

    summary = [
        f"Analyzed {len(cfgs)} function(s) and recovered {len(recovered_structs)} struct layout(s)."
    ]
    for st in recovered_structs:
        typed_count = sum(
            1 for f in st.fields if f.inferred_type not in {"uint8_t", "uint16_t", "uint32_t", "uint64_t"}
        )
        summary.append(
            f"{st.name} ({st.total_size}B, {len(st.fields)} fields, {typed_count} semantically typed) "
            f"across {len(st.functions)} function(s): {', '.join(st.functions[:4])}"
        )

    return TypeRecoveryReport(
        functions_analyzed=len(cfgs),
        structs=recovered_structs,
        combined_c_header=combined_header,
        summary=summary,
    )
