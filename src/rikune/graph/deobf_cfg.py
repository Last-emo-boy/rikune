"""Zero-dependency native OLLVM CFG deobfuscator (CFF, opaque predicates, MBA)."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from rikune.core.models import AnnotationRecord, BasicBlock, CfgResult, FunctionInfo
from rikune.graph.lifter import lift_cfg_to_pseudocode

# ---------------------------------------------------------------------------
# Public Pydantic Models
# ---------------------------------------------------------------------------


class FlatteningDispatcherInfo(BaseModel):
    """Metadata for a detected OLLVM control-flow flattening dispatcher."""

    dispatcher_addr: int
    dispatcher_hex: str
    state_var: str
    in_degree: int
    dispatch_blocks: list[int] = Field(default_factory=list)
    state_map: dict[str, int] = Field(default_factory=dict)
    recovered_edges: list[dict[str, Any]] = Field(default_factory=list)


class OpaquePredicateHit(BaseModel):
    """A statically proven opaque predicate detected and simplified in a block."""

    block_addr: int
    block_hex: str
    pattern: str
    always_taken: bool
    live_target: int | None = None
    dead_target: int | None = None


class DeobfCfgResult(BaseModel):
    """Full output of CFG deobfuscation (opaque pruning, CFF unflattening, MBA)."""

    function_name: str
    function_addr: int
    original_block_count: int
    deobfuscated_block_count: int
    flattening_detected: bool
    dispatcher: FlatteningDispatcherInfo | None = None
    opaque_predicates: list[OpaquePredicateHit] = Field(default_factory=list)
    removed_dead_blocks: list[int] = Field(default_factory=list)
    mba_simplifications: int = 0
    deobfuscated_cfg: CfgResult
    lifted_pseudocode: str
    summary: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Instruction Parsing & Architecture Tables (x86_64 + ARM64)
# ---------------------------------------------------------------------------

_ADDR_PREFIX_RE = re.compile(r"^(?:0x([0-9a-fA-F]+)\s*[:\s]+|([0-9a-fA-F]{6,16})\s+)")
_IMM_RE = re.compile(r"^#?([+-]?)(?:0x([0-9a-fA-F]+)|(\d+))$")
_MEM_OP_RE = re.compile(
    r"^(?:(?:qword|dword|word|byte|xmmword|ymmword|oword|tbyte|fword)\s+)?"
    r"(?:ptr\s+)?(?:[cdefgs]s:)?\[([^\]]+)\](!?)$",
    re.IGNORECASE,
)
_X86_BASE_DISP_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9]*)(?:\s*([+-])\s*(#?0x[0-9a-fA-F]+|#?\d+))?$"
)
_ARM_BASE_DISP_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9]*)\s*,\s*#?([+-]?(?:0x[0-9a-fA-F]+|\d+))$"
)
_ARM_LSL_RE = re.compile(r"^(?:lsl|shl)\s+#?(0x[0-9a-fA-F]+|\d+)$", re.IGNORECASE)
_ARM64_REG_RE = re.compile(r"\b(?:[xw](?:[12]\d|30|\d)|sp|xzr|wzr)\b", re.IGNORECASE)
_ARM64_MNEM_HINTS = frozenset(
    {
        "b",
        "bl",
        "blr",
        "b.eq",
        "b.ne",
        "b.gt",
        "b.ge",
        "b.lt",
        "b.le",
        "b.hi",
        "b.hs",
        "b.lo",
        "b.ls",
        "cbz",
        "cbnz",
        "csel",
        "movz",
        "movk",
        "movn",
        "ldr",
        "str",
        "stp",
        "ldp",
        "eor",
        "orr",
        "subs",
        "ands",
        "tst",
    }
)

_REG_CANON: dict[str, str] = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "sp", "spl": "rsp",
    "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10": "r10", "r10d": "r10", "r10w": "r10", "r10b": "r10",
    "r11": "r11", "r11d": "r11", "r11w": "r11", "r11b": "r11",
    "r12": "r12", "r12d": "r12", "r12w": "r12", "r12b": "r12",
    "r13": "r13", "r13d": "r13", "r13w": "r13", "r13b": "r13",
    "r14": "r14", "r14d": "r14", "r14w": "r14", "r14b": "r14",
    "r15": "r15", "r15d": "r15", "r15w": "r15", "r15b": "r15",
    **{f"x{i}": f"x{i}" for i in range(31)},
    **{f"w{i}": f"x{i}" for i in range(31)},
    "fp": "x29",
    "lr": "x30",
    "xzr": "xzr",
    "wzr": "xzr",
}

_REG_BITS: dict[str, int] = {
    **{r: 64 for r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "sp")},
    **{f"r{i}": 64 for i in range(8, 16)},
    **{r: 32 for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")},
    **{f"r{i}d": 32 for i in range(8, 16)},
    **{r: 16 for r in ("ax", "bx", "cx", "dx", "si", "di", "bp")},
    **{f"r{i}w": 16 for i in range(8, 16)},
    **{r: 8 for r in ("al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "bpl", "spl")},
    **{f"r{i}b": 8 for i in range(8, 16)},
    **{f"x{i}": 64 for i in range(31)},
    **{f"w{i}": 32 for i in range(31)},
    "fp": 64,
    "lr": 64,
    "xzr": 64,
    "wzr": 32,
}

_ZERO_REGS = frozenset({"xzr", "wzr"})
_CALL_MNEMS = frozenset({"call", "callq", "bl", "blr", "jal", "jalr", "blx"})
_RET_MNEMS = frozenset({"ret", "retq", "retn", "iret", "iretq", "bx", "retaa", "retab"})
_UNCOND_JMP_MNEMS = frozenset({"jmp", "jmpq", "b", "br", "j"})
_NOP_MNEMS = frozenset({"nop", "nopl", "nopw", "endbr64", "endbr32", "bti", "hint", "ud2"})

_EQ_BRANCHES = frozenset({"je", "jz", "b.eq", "beq"})
_NE_BRANCHES = frozenset({"jne", "jnz", "b.ne", "bne"})
_ORDER_BRANCHES = frozenset(
    {
        "jg", "jnle", "jge", "jnl", "jl", "jnge", "jle", "jng",
        "ja", "jnbe", "jae", "jnb", "jnc", "jb", "jnae", "jc", "jbe", "jna",
        "b.gt", "bgt", "b.ge", "bge", "b.lt", "blt", "b.le", "ble",
        "b.hi", "bhi", "b.hs", "b.cs", "bhs", "b.lo", "b.cc", "blo", "b.ls", "bls",
    }
)
_ALL_COND_BRANCHES = _EQ_BRANCHES | _NE_BRANCHES | _ORDER_BRANCHES | frozenset(
    {"js", "jns", "jo", "jno", "b.mi", "bmi", "b.pl", "bpl", "b.vs", "b.vc", "cbz", "cbnz"}
)

_CMOV_TO_JCC: dict[str, str] = {
    "cmove": "je", "cmovz": "jz",
    "cmovne": "jne", "cmovnz": "jnz",
    "cmovg": "jg", "cmovnle": "jg",
    "cmovge": "jge", "cmovnl": "jge",
    "cmovl": "jl", "cmovnge": "jl",
    "cmovle": "jle", "cmovng": "jle",
    "cmova": "ja", "cmovnbe": "ja",
    "cmovae": "jae", "cmovnb": "jae", "cmovnc": "jae",
    "cmovb": "jb", "cmovnae": "jb", "cmovc": "jb",
    "cmovbe": "jbe", "cmovna": "jbe",
    "cmovs": "js", "cmovns": "jns",
    "cmovo": "jo", "cmovno": "jno",
}

_ARM_CC_TO_BRANCH: dict[str, str] = {
    "eq": "b.eq", "ne": "b.ne",
    "gt": "b.gt", "ge": "b.ge",
    "lt": "b.lt", "le": "b.le",
    "hi": "b.hi", "hs": "b.hs", "cs": "b.hs",
    "lo": "b.lo", "cc": "b.lo", "ls": "b.ls",
    "mi": "b.mi", "pl": "b.pl",
    "vs": "b.vs", "vc": "b.vc",
}

# Branch outcomes when comparing equal values (x == x, i.e. ZF=1, SF=0, OF=0, CF=0)
_TAKEN_ON_EQUAL = frozenset(
    {
        "je", "jz", "jge", "jnl", "jle", "jng", "jae", "jnb", "jnc", "jbe", "jna",
        "jns", "jno",
        "b.eq", "beq", "b.ge", "bge", "b.le", "ble", "b.hs", "b.cs", "bhs", "b.ls", "bls",
        "b.pl", "bpl", "b.vc",
    }
)
_NOT_TAKEN_ON_EQUAL = frozenset(
    {
        "jne", "jnz", "jg", "jnle", "jl", "jnge", "ja", "jnbe", "jb", "jnae", "jc",
        "js", "jo",
        "b.ne", "bne", "b.gt", "bgt", "b.lt", "blt", "b.hi", "bhi", "b.lo", "b.cc", "blo",
        "b.mi", "bmi", "b.vs",
    }
)

_CALLER_SAVED_X86 = frozenset({"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"})
_CALLER_SAVED_ARM64 = frozenset({f"x{i}" for i in range(19)})


@dataclass(frozen=True)
class ParsedInsn:
    """Normalized representation of a single disassembly instruction line."""

    raw: str
    address: int | None
    mnemonic: str
    operands: tuple[str, ...]
    op_str: str
    comment: str | None


def _split_inline_comment(line: str) -> tuple[str, str | None]:
    in_double = False
    in_single = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and (in_double or in_single):
            i += 2
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif not in_double and not in_single:
            if ch == ";":
                return line[:i].strip(), line[i + 1 :].strip()
            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                return line[:i].strip(), line[i + 2 :].strip()
        i += 1
    return line.strip(), None


def _split_operands(op_str: str) -> tuple[str, ...]:
    if not op_str:
        return ()
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in op_str:
        if ch in "[({":
            depth += 1
            cur.append(ch)
        elif ch in "])}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part:
                out.append(part)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return tuple(out)


def parse_instruction(raw_line: str) -> ParsedInsn:
    """Parse an instruction string (with or without leading address prefix)."""
    code, comment = _split_inline_comment(raw_line.strip())
    if not code:
        return ParsedInsn(raw=raw_line, address=None, mnemonic="", operands=(), op_str="", comment=comment)

    addr: int | None = None
    m = _ADDR_PREFIX_RE.match(code)
    if m:
        hex_str = m.group(1) or m.group(2)
        try:
            addr = int(hex_str, 16)
        except ValueError:
            addr = None
        code = code[m.end() :].strip()

    if not code:
        return ParsedInsn(raw=raw_line, address=addr, mnemonic="", operands=(), op_str="", comment=comment)

    parts = code.split(None, 1)
    mnem = parts[0].lower()
    op_str = parts[1].strip() if len(parts) > 1 else ""
    ops = _split_operands(op_str)
    return ParsedInsn(raw=raw_line, address=addr, mnemonic=mnem, operands=ops, op_str=op_str, comment=comment)


def _parse_imm(tok: str) -> int | None:
    s = tok.strip()
    if not s:
        return None
    m = _IMM_RE.match(s)
    if not m:
        return None
    sign = -1 if m.group(1) == "-" else 1
    if m.group(2) is not None:
        return sign * int(m.group(2), 16)
    if m.group(3) is not None:
        return sign * int(m.group(3), 10)
    return None


def _norm_state_const(val: int) -> int:
    """Normalize negative 32-bit/64-bit immediates to unsigned representation."""
    if -0x80000000 <= val < 0:
        return val & 0xFFFFFFFF
    if val < -0x80000000:
        return val & 0xFFFFFFFFFFFFFFFF
    return val


def _canon_reg(tok: str) -> str | None:
    low = tok.strip().lower()
    return _REG_CANON.get(low)


def _canon_mem_slot(tok: str) -> str | None:
    """Canonicalize memory operands like `dword ptr [rbp - 0x14]` or `[sp, #0x10]`."""
    m = _MEM_OP_RE.match(tok.strip())
    if not m:
        return None
    inner = m.group(1).strip()

    m_x86 = _X86_BASE_DISP_RE.match(inner)
    if m_x86:
        base_raw = m_x86.group(1).lower()
        base = _REG_CANON.get(base_raw, base_raw)
        sign = m_x86.group(2)
        disp_str = m_x86.group(3)
        if disp_str is None:
            return f"[{base}]"
        disp = _parse_imm(disp_str)
        if disp is None:
            return f"[{base}{sign}{disp_str.lower()}]"
        if sign == "-":
            disp = -disp
        if disp == 0:
            return f"[{base}]"
        if disp > 0:
            return f"[{base}+0x{disp:x}]"
        return f"[{base}-0x{-disp:x}]"

    m_arm = _ARM_BASE_DISP_RE.match(inner)
    if m_arm:
        base_raw = m_arm.group(1).lower()
        base = _REG_CANON.get(base_raw, base_raw)
        disp = _parse_imm(m_arm.group(2))
        if disp is None:
            return f"[{base},{m_arm.group(2).lower()}]"
        if disp == 0:
            return f"[{base}]"
        if disp > 0:
            return f"[{base}+0x{disp:x}]"
        return f"[{base}-0x{-disp:x}]"

    compact = re.sub(r"\s+", "", inner.lower())
    return f"[{compact}]"


def _canon_loc(tok: str) -> str | None:
    """Canonicalize either a register or a memory slot."""
    reg = _canon_reg(tok)
    if reg is not None:
        return reg
    return _canon_mem_slot(tok)


def _is_arm64_cfg(cfg: CfgResult) -> bool:
    arm_score = 0
    x86_score = 0
    for blk in cfg.blocks:
        for line in blk.instructions:
            ins = parse_instruction(line)
            if not ins.mnemonic:
                continue
            if ins.mnemonic in _ARM64_MNEM_HINTS or ins.mnemonic.startswith("b."):
                arm_score += 2
            if _ARM64_REG_RE.search(ins.op_str):
                arm_score += 1
            if ins.mnemonic in ("push", "pop", "lea", "imul", "je", "jne", "jmp", "cmove", "cmovne"):
                x86_score += 2
            if re.search(r"\b(?:[er][abcd]x|[er][sd]i|[er][sb]p)\b", ins.op_str, re.IGNORECASE):
                x86_score += 1
    return arm_score > x86_score


def _format_insn(addr: int | None, body: str, *, use_addr_prefix: bool) -> str:
    if use_addr_prefix and addr is not None:
        return f"0x{addr:x}: {body}"
    return body


def _block_uses_addr_prefix(insns: list[ParsedInsn]) -> bool:
    return any(i.address is not None for i in insns)


# ---------------------------------------------------------------------------
# Constant / Symbolic Micro-State Helpers
# ---------------------------------------------------------------------------


def _eval_cmp_branch(
    mnem: str,
    lhs: int,
    rhs: int,
    *,
    bits: int = 32,
) -> bool | None:
    """Evaluate a conditional branch after `cmp lhs, rhs` on concrete constants."""
    mask = (1 << bits) - 1
    sign_bit = 1 << (bits - 1)
    u_lhs = lhs & mask
    u_rhs = rhs & mask
    s_lhs = u_lhs - (1 << bits) if (u_lhs & sign_bit) else u_lhs
    s_rhs = u_rhs - (1 << bits) if (u_rhs & sign_bit) else u_rhs

    if mnem in _EQ_BRANCHES:
        return u_lhs == u_rhs
    if mnem in _NE_BRANCHES:
        return u_lhs != u_rhs
    if mnem in ("jg", "jnle", "b.gt", "bgt"):
        return s_lhs > s_rhs
    if mnem in ("jge", "jnl", "b.ge", "bge"):
        return s_lhs >= s_rhs
    if mnem in ("jl", "jnge", "b.lt", "blt"):
        return s_lhs < s_rhs
    if mnem in ("jle", "jng", "b.le", "ble"):
        return s_lhs <= s_rhs
    if mnem in ("ja", "jnbe", "b.hi", "bhi"):
        return u_lhs > u_rhs
    if mnem in ("jae", "jnb", "jnc", "b.hs", "b.cs", "bhs"):
        return u_lhs >= u_rhs
    if mnem in ("jb", "jnae", "jc", "b.lo", "b.cc", "blo"):
        return u_lhs < u_rhs
    if mnem in ("jbe", "jna", "b.ls", "bls"):
        return u_lhs <= u_rhs
    if mnem in ("js", "b.mi", "bmi"):
        diff = (u_lhs - u_rhs) & mask
        return bool(diff & sign_bit)
    if mnem in ("jns", "b.pl", "bpl"):
        diff = (u_lhs - u_rhs) & mask
        return not bool(diff & sign_bit)
    return None


def _eval_test_branch(mnem: str, lhs: int, rhs: int, *, bits: int = 32) -> bool | None:
    """Evaluate a conditional branch after `test lhs, rhs` on concrete constants."""
    mask = (1 << bits) - 1
    sign_bit = 1 << (bits - 1)
    res = (lhs & rhs) & mask
    if mnem in _EQ_BRANCHES:
        return res == 0
    if mnem in _NE_BRANCHES:
        return res != 0
    if mnem in ("js", "b.mi", "bmi"):
        return bool(res & sign_bit)
    if mnem in ("jns", "b.pl", "bpl"):
        return not bool(res & sign_bit)
    if mnem in ("jle", "jng", "b.le", "ble"):
        return res == 0 or bool(res & sign_bit)
    if mnem in ("jg", "jnle", "b.gt", "bgt"):
        return res != 0 and not bool(res & sign_bit)
    if mnem in ("jge", "jnl", "b.ge", "bge"):
        return not bool(res & sign_bit)
    if mnem in ("jl", "jnge", "b.lt", "blt"):
        return bool(res & sign_bit)
    if mnem in ("jbe", "jna", "b.ls", "bls"):
        return res == 0
    if mnem in ("ja", "jnbe", "b.hi", "bhi"):
        return res != 0
    return None


def _parse_arm_shift(ops: tuple[str, ...], idx: int) -> int:
    if idx < len(ops):
        m = _ARM_LSL_RE.match(ops[idx].strip())
        if m:
            val = _parse_imm(m.group(1))
            if val is not None:
                return val
    return 0


def _infer_op_bits(op1: str, op2: str) -> int:
    b1 = _REG_BITS.get(op1.strip().lower())
    b2 = _REG_BITS.get(op2.strip().lower())
    if b1 is not None:
        return b1
    if b2 is not None:
        return b2
    return 32


# ---------------------------------------------------------------------------
# Step 1: Opaque Predicate & Bogus Control-Flow Pruner
# ---------------------------------------------------------------------------


@dataclass
class _FlagState:
    kind: str  # "self_cmp", "zero_reg", "even_zero", "even_cmp", "const_cmp", "const_test"
    lhs: int = 0
    rhs: int = 0
    bits: int = 32


def _analyze_block_opaque_predicate(
    blk: BasicBlock,
    insns: list[ParsedInsn],
) -> tuple[str, bool, int | None] | None:
    """Detect whether a 2-way block ends in a statically proven opaque predicate.

    Returns `(pattern, always_taken, branch_insn_index)` or `None`.
    """
    if blk.jump_target is None or blk.fail_target is None:
        return None

    # Pattern 1: identical jump and fail targets
    if blk.jump_target == blk.fail_target:
        branch_idx: int | None = None
        for idx in range(len(insns) - 1, -1, -1):
            if insns[idx].mnemonic in _ALL_COND_BRANCHES:
                branch_idx = idx
                break
        return ("identical_targets", True, branch_idx)

    # Track per-block register constants, zero-by-xor origins, and symbolic origins
    # for OLLVM `(x * (x +/- 1)) & 1 == 0`
    reg_consts: dict[str, int] = {}
    zeroed_by_xor: set[str] = set()
    # Symbolic origins: ("var", name), ("pm1", base_origin, delta), ("even_prod", base_origin), ("even_bit0", base_origin)
    origins: dict[str, tuple[Any, ...]] = {}
    mem_origins: dict[str, tuple[Any, ...]] = {}
    last_flags: _FlagState | None = None

    def _get_origin(op: str) -> tuple[Any, ...]:
        reg = _canon_reg(op)
        if reg is not None:
            return origins.get(reg, ("var", reg))
        slot = _canon_mem_slot(op)
        if slot is not None:
            return mem_origins.get(slot, ("mem", slot))
        return ("raw", op.strip().lower())

    def _resolve_const(op: str) -> int | None:
        low = op.strip().lower()
        if low in _ZERO_REGS:
            return 0
        imm = _parse_imm(op)
        if imm is not None:
            return imm
        reg = _canon_reg(op)
        if reg is not None and reg in reg_consts:
            return reg_consts[reg]
        return None

    def _invalidate_reg(reg: str) -> None:
        reg_consts.pop(reg, None)
        zeroed_by_xor.discard(reg)
        origins.pop(reg, None)

    for idx, ins in enumerate(insns):
        mnem = ins.mnemonic
        ops = ins.operands
        if not mnem or mnem in _NOP_MNEMS:
            continue

        # Calls clobber caller-saved regs and flags
        if mnem in _CALL_MNEMS:
            clobbered = _CALLER_SAVED_ARM64 if mnem in ("bl", "blr") else _CALLER_SAVED_X86
            for r in clobbered:
                _invalidate_reg(r)
            last_flags = None
            continue

        # Conditional branches: evaluate if we have proven flag state or known zero reg
        if mnem in _ALL_COND_BRANCHES:
            if mnem in ("cbz", "cbnz") and ops:
                reg = _canon_reg(ops[0])
                if reg is not None:
                    orig = origins.get(reg)
                    if orig is not None and orig[0] == "even_bit0":
                        return ("ollvm_bogus_even_product", mnem == "cbz", idx)
                    if reg in zeroed_by_xor:
                        return ("zero_reg_test", mnem == "cbz", idx)
                    if reg in reg_consts:
                        val = reg_consts[reg]
                        taken = (val == 0) if mnem == "cbz" else (val != 0)
                        return ("const_cmp", taken, idx)
                return None

            if last_flags is None:
                return None

            if last_flags.kind == "self_cmp":
                if mnem in _TAKEN_ON_EQUAL:
                    return ("self_cmp_zero", True, idx)
                if mnem in _NOT_TAKEN_ON_EQUAL:
                    return ("self_cmp_zero", False, idx)
                return None

            if last_flags.kind == "zero_reg":
                res_taken = _eval_test_branch(mnem, 0, 0, bits=last_flags.bits)
                if res_taken is not None:
                    return ("zero_reg_test", res_taken, idx)
                return None

            if last_flags.kind == "even_zero":
                res_taken = _eval_test_branch(mnem, 0, 0, bits=last_flags.bits)
                if res_taken is not None:
                    return ("ollvm_bogus_even_product", res_taken, idx)
                return None

            if last_flags.kind == "even_cmp":
                res_taken = _eval_cmp_branch(mnem, last_flags.lhs, last_flags.rhs, bits=last_flags.bits)
                if res_taken is not None:
                    return ("ollvm_bogus_even_product", res_taken, idx)
                return None

            if last_flags.kind == "const_cmp":
                res_taken = _eval_cmp_branch(mnem, last_flags.lhs, last_flags.rhs, bits=last_flags.bits)
                if res_taken is not None:
                    return ("const_cmp", res_taken, idx)
                return None

            if last_flags.kind == "const_test":
                res_taken = _eval_test_branch(mnem, last_flags.lhs, last_flags.rhs, bits=last_flags.bits)
                if res_taken is not None:
                    return ("const_cmp", res_taken, idx)
                return None

            return None

        # Data movement (does not clobber flags)
        if mnem in ("mov", "movl", "movq", "movw", "movb", "movzx", "movsx", "movsxd", "ldr", "ldur", "str", "stur") and len(ops) >= 2:
            if mnem in ("str", "stur"):
                src_orig = _get_origin(ops[0])
                dst_slot = _canon_mem_slot(ops[1])
                if dst_slot is not None:
                    mem_origins[dst_slot] = src_orig
                continue
            dst_reg = _canon_reg(ops[0])
            dst_slot = _canon_mem_slot(ops[0])
            src_const = _resolve_const(ops[1])
            src_orig = _get_origin(ops[1])
            src_reg = _canon_reg(ops[1])
            if dst_reg is not None:
                if src_const is not None:
                    reg_consts[dst_reg] = src_const
                else:
                    reg_consts.pop(dst_reg, None)
                if src_reg is not None and src_reg in zeroed_by_xor:
                    zeroed_by_xor.add(dst_reg)
                else:
                    zeroed_by_xor.discard(dst_reg)
                origins[dst_reg] = src_orig
            elif dst_slot is not None:
                mem_origins[dst_slot] = src_orig
            continue

        if mnem in ("movz", "movn", "movk") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            imm = _parse_imm(ops[1])
            if dst_reg is not None and imm is not None:
                shift = _parse_arm_shift(ops, 2)
                bits = _REG_BITS.get(ops[0].strip().lower(), 32)
                mask = (1 << bits) - 1
                if mnem == "movz":
                    reg_consts[dst_reg] = (imm << shift) & mask
                elif mnem == "movn":
                    reg_consts[dst_reg] = (~(imm << shift)) & mask
                else:
                    prev = reg_consts.get(dst_reg, 0)
                    reg_consts[dst_reg] = ((prev & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)) & mask
                zeroed_by_xor.discard(dst_reg)
                origins.pop(dst_reg, None)
            elif dst_reg is not None:
                _invalidate_reg(dst_reg)
            continue

        # LEA: detect `[reg - 1]` / `[reg + 1]` for OLLVM even-product predicate
        if mnem in ("lea", "leaq", "leal") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            if dst_reg is not None:
                _invalidate_reg(dst_reg)
                m = _MEM_OP_RE.match(ops[1].strip())
                if m:
                    m_bd = _X86_BASE_DISP_RE.match(m.group(1).strip())
                    if m_bd and m_bd.group(2) and m_bd.group(3):
                        base_reg = _canon_reg(m_bd.group(1))
                        disp = _parse_imm(m_bd.group(3))
                        if base_reg is not None and disp is not None:
                            delta = -disp if m_bd.group(2) == "-" else disp
                            if delta in (-1, 1):
                                base_orig = origins.get(base_reg, ("var", base_reg))
                                origins[dst_reg] = ("pm1", base_orig, delta)
            continue

        # XOR / EOR
        if mnem in ("xor", "xorl", "xorq", "eor") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            if len(ops) == 2:
                lhs_op, rhs_op = ops[0], ops[1]
            else:
                lhs_op, rhs_op = ops[1], ops[2]
            l_reg = _canon_reg(lhs_op)
            r_reg = _canon_reg(rhs_op)
            if l_reg is not None and l_reg == r_reg and lhs_op.strip().lower() == rhs_op.strip().lower():
                if dst_reg is not None:
                    reg_consts[dst_reg] = 0
                    zeroed_by_xor.add(dst_reg)
                    origins[dst_reg] = ("zero_xor", dst_reg)
                if mnem != "eor":
                    last_flags = _FlagState(
                        kind="zero_reg", lhs=0, rhs=0, bits=_infer_op_bits(lhs_op, rhs_op)
                    )
                continue
            lc = _resolve_const(lhs_op)
            rc = _resolve_const(rhs_op)
            if dst_reg is not None:
                _invalidate_reg(dst_reg)
                if lc is not None and rc is not None:
                    reg_consts[dst_reg] = lc ^ rc
            if mnem != "eor":
                last_flags = None
            continue

        # SUB / SUBS / DEC / ADD / INC
        if mnem in ("sub", "subl", "subq", "subs", "add", "addl", "addq", "adds") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            if len(ops) >= 3:
                lhs_op, rhs_op = ops[1], ops[2]
            else:
                lhs_op, rhs_op = ops[0], ops[1]
            sets_flags = mnem in ("sub", "subl", "subq", "subs", "add", "addl", "addq", "adds") and (
                len(ops) == 2 or mnem in ("subs", "adds")
            )
            is_sub = mnem.startswith("sub")
            l_reg = _canon_reg(lhs_op)
            r_reg = _canon_reg(rhs_op)
            lhs_orig = _get_origin(lhs_op)
            rc = _resolve_const(rhs_op)
            lc = _resolve_const(lhs_op)

            # Self-subtraction: `sub reg, reg` / `subs dst, reg, reg`
            if is_sub and l_reg is not None and l_reg == r_reg and lhs_op.strip().lower() == rhs_op.strip().lower():
                if dst_reg is not None and dst_reg != "xzr":
                    reg_consts[dst_reg] = 0
                    zeroed_by_xor.discard(dst_reg)
                    origins[dst_reg] = ("const", 0)
                if sets_flags:
                    last_flags = _FlagState(
                        kind="self_cmp", lhs=0, rhs=0, bits=_infer_op_bits(lhs_op, rhs_op)
                    )
                continue

            if dst_reg is not None and dst_reg != "xzr":
                _invalidate_reg(dst_reg)
                if lc is not None and rc is not None:
                    reg_consts[dst_reg] = (lc - rc) if is_sub else (lc + rc)
                elif rc in (1, -1):
                    delta = -rc if is_sub else rc
                    if delta in (-1, 1):
                        origins[dst_reg] = ("pm1", lhs_orig, delta)
            if sets_flags:
                if is_sub and lc is not None and rc is not None:
                    last_flags = _FlagState(
                        kind="const_cmp", lhs=lc, rhs=rc, bits=_infer_op_bits(lhs_op, rhs_op)
                    )
                else:
                    last_flags = None
            continue

        if mnem in ("dec", "inc") and len(ops) == 1:
            dst_reg = _canon_reg(ops[0])
            if dst_reg is not None:
                prev_orig = _get_origin(ops[0])
                prev_c = reg_consts.get(dst_reg)
                _invalidate_reg(dst_reg)
                delta = -1 if mnem == "dec" else 1
                if prev_c is not None:
                    reg_consts[dst_reg] = prev_c + delta
                else:
                    origins[dst_reg] = ("pm1", prev_orig, delta)
            last_flags = None
            continue

        # IMUL / MUL: detect x * (x +/- 1) -> always even!
        if mnem in ("imul", "mul") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            if len(ops) >= 3:
                lhs_op, rhs_op = ops[1], ops[2]
            else:
                lhs_op, rhs_op = ops[0], ops[1]
            o1 = _get_origin(lhs_op)
            o2 = _get_origin(rhs_op)
            lc = _resolve_const(lhs_op)
            rc = _resolve_const(rhs_op)
            if dst_reg is not None:
                _invalidate_reg(dst_reg)
                if lc is not None and rc is not None:
                    reg_consts[dst_reg] = lc * rc
                elif o1[0] == "pm1" and o1[1] == o2:
                    origins[dst_reg] = ("even_prod", o2)
                elif o2[0] == "pm1" and o2[1] == o1:
                    origins[dst_reg] = ("even_prod", o1)
            last_flags = None
            continue

        # AND / ANDS: `(even_prod) & 1 == 0`
        if mnem in ("and", "andl", "andq", "ands") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            if len(ops) >= 3:
                lhs_op, rhs_op = ops[1], ops[2]
            else:
                lhs_op, rhs_op = ops[0], ops[1]
            sets_flags = len(ops) == 2 or mnem == "ands"
            o1 = _get_origin(lhs_op)
            o2 = _get_origin(rhs_op)
            lc = _resolve_const(lhs_op)
            rc = _resolve_const(rhs_op)

            is_even_and_1 = (o1[0] == "even_prod" and rc == 1) or (o2[0] == "even_prod" and lc == 1)
            if is_even_and_1:
                base = o1[1] if o1[0] == "even_prod" else o2[1]
                if dst_reg is not None and dst_reg != "xzr":
                    _invalidate_reg(dst_reg)
                    origins[dst_reg] = ("even_bit0", base)
                    reg_consts[dst_reg] = 0
                if sets_flags:
                    last_flags = _FlagState(
                        kind="even_zero", lhs=0, rhs=0, bits=_infer_op_bits(lhs_op, rhs_op)
                    )
                continue

            if dst_reg is not None and dst_reg != "xzr":
                _invalidate_reg(dst_reg)
                if lc is not None and rc is not None:
                    reg_consts[dst_reg] = lc & rc
            if sets_flags:
                if lc is not None and rc is not None:
                    last_flags = _FlagState(
                        kind="const_test", lhs=lc, rhs=rc, bits=_infer_op_bits(lhs_op, rhs_op)
                    )
                else:
                    last_flags = None
            continue

        # TEST / TST
        if mnem in ("test", "testl", "testq", "testw", "testb", "tst") and len(ops) >= 2:
            o1 = _get_origin(ops[0])
            o2 = _get_origin(ops[1])
            lc = _resolve_const(ops[0])
            rc = _resolve_const(ops[1])
            l_reg = _canon_reg(ops[0])
            r_reg = _canon_reg(ops[1])
            bits = _infer_op_bits(ops[0], ops[1])

            if (o1[0] == "even_prod" and rc == 1) or (o2[0] == "even_prod" and lc == 1):
                last_flags = _FlagState(kind="even_zero", lhs=0, rhs=0, bits=bits)
                continue
            if l_reg is not None and l_reg == r_reg and o1[0] == "even_bit0":
                last_flags = _FlagState(kind="even_zero", lhs=0, rhs=0, bits=bits)
                continue
            if l_reg is not None and l_reg == r_reg and l_reg in zeroed_by_xor:
                last_flags = _FlagState(kind="zero_reg", lhs=0, rhs=0, bits=bits)
                continue
            if lc is not None and rc is not None:
                last_flags = _FlagState(kind="const_test", lhs=lc, rhs=rc, bits=bits)
                continue
            last_flags = None
            continue

        # CMP
        if mnem in ("cmp", "cmpl", "cmpq", "cmpw", "cmpb") and len(ops) >= 2:
            o1 = _get_origin(ops[0])
            o2 = _get_origin(ops[1])
            l_reg = _canon_reg(ops[0])
            r_reg = _canon_reg(ops[1])
            lc = _resolve_const(ops[0])
            rc = _resolve_const(ops[1])
            bits = _infer_op_bits(ops[0], ops[1])

            if (
                l_reg is not None
                and l_reg == r_reg
                and ops[0].strip().lower() == ops[1].strip().lower()
            ):
                last_flags = _FlagState(kind="self_cmp", lhs=0, rhs=0, bits=bits)
                continue
            if o1[0] == "even_bit0" and rc is not None:
                last_flags = _FlagState(kind="even_cmp", lhs=0, rhs=rc, bits=bits)
                continue
            if o2[0] == "even_bit0" and lc is not None:
                last_flags = _FlagState(kind="even_cmp", lhs=lc, rhs=0, bits=bits)
                continue
            if lc is not None and rc is not None:
                last_flags = _FlagState(kind="const_cmp", lhs=lc, rhs=rc, bits=bits)
                continue
            last_flags = None
            continue

        # Other instruction: conservatively invalidate destination register & flags
        if ops:
            dst_reg = _canon_reg(ops[0])
            if dst_reg is not None and mnem not in ("push", "cmp", "test", "tst"):
                _invalidate_reg(dst_reg)
        if mnem not in ("push", "pop", "stp", "ldp"):
            last_flags = None

    return None


def prune_opaque_predicates(
    cfg: CfgResult,
) -> tuple[CfgResult, list[OpaquePredicateHit]]:
    """Detect and rewrite static opaque predicates in `cfg`."""
    is_arm = _is_arm64_cfg(cfg)
    hits: list[OpaquePredicateHit] = []
    new_blocks: list[BasicBlock] = []

    for blk in cfg.blocks:
        insns = [parse_instruction(line) for line in blk.instructions]
        res = _analyze_block_opaque_predicate(blk, insns)
        if res is None:
            new_blocks.append(blk.model_copy(deep=True))
            continue

        pattern, always_taken, branch_idx = res
        live_target = blk.jump_target if always_taken else blk.fail_target
        dead_target = (
            None
            if pattern == "identical_targets"
            else (blk.fail_target if always_taken else blk.jump_target)
        )

        hits.append(
            OpaquePredicateHit(
                block_addr=blk.address,
                block_hex=f"0x{blk.address:x}",
                pattern=pattern,
                always_taken=always_taken,
                live_target=live_target,
                dead_target=dead_target,
            )
        )

        new_insns = list(blk.instructions)
        if branch_idx is not None and live_target is not None:
            use_prefix = _block_uses_addr_prefix(insns)
            jmp_mnem = "b" if is_arm else "jmp"
            new_insns[branch_idx] = _format_insn(
                insns[branch_idx].address,
                f"{jmp_mnem} 0x{live_target:x}",
                use_addr_prefix=use_prefix,
            )

        new_blocks.append(
            BasicBlock(
                address=blk.address,
                size=blk.size,
                instructions=new_insns,
                jump_target=live_target,
                fail_target=None,
            )
        )

    cleaned = CfgResult(
        backend=cfg.backend,
        address=cfg.address,
        name=cfg.name,
        blocks=new_blocks,
    )
    return cleaned, hits


def prune_unreachable_blocks(cfg: CfgResult) -> tuple[CfgResult, list[int]]:
    """Run BFS from entry block and remove unreachable blocks."""
    if not cfg.blocks:
        return cfg, []
    blocks_by_addr = {b.address: b for b in cfg.blocks}
    entry_addr = cfg.address if cfg.address in blocks_by_addr else cfg.blocks[0].address

    reachable: set[int] = set()
    queue: deque[int] = deque([entry_addr])
    while queue:
        cur = queue.popleft()
        if cur in reachable or cur not in blocks_by_addr:
            continue
        reachable.add(cur)
        blk = blocks_by_addr[cur]
        for nxt in (blk.jump_target, blk.fail_target):
            if nxt is not None and nxt in blocks_by_addr and nxt not in reachable:
                queue.append(nxt)

    removed = sorted(b.address for b in cfg.blocks if b.address not in reachable)
    kept = [b for b in cfg.blocks if b.address in reachable]
    return (
        CfgResult(backend=cfg.backend, address=cfg.address, name=cfg.name, blocks=kept),
        removed,
    )


# ---------------------------------------------------------------------------
# Step 2: OLLVM Control-Flow Flattening (CFF) Detector & Unflattener
# ---------------------------------------------------------------------------


@dataclass
class _DispatchCmpInfo:
    """Parsed comparison from a pure dispatch spine/BST block."""

    state_var_canon: str
    state_var_display: str
    backing_slot: str | None
    cmp_kind: str  # "cmp", "sub", "cbz", "cbnz"
    const_val: int
    branch_mnem: str
    reloaded_from_slot: bool = False
    local_consts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class _SharedLatch:
    """Pure pre-dispatcher trampoline or shared latch storing a state reg into a stack slot."""

    addr: int
    target: int
    src_reg: str | None
    dst_slot: str | None


@dataclass
class _CondVal:
    """Symbolic conditional selection produced by `cmov<cc>` or `csel`."""

    branch_mnem: str
    true_const: int
    false_const: int
    insn_indices: frozenset[int]
    select_insn_idx: int


@dataclass
class _ConstVal:
    """Concrete constant value together with the instruction indices producing it."""

    value: int
    insn_indices: frozenset[int]


_StateExpr = _ConstVal | _CondVal


def _single_successor(blk: BasicBlock) -> int | None:
    """Return the sole outgoing target of `blk` (either jump or fallthrough), or `None`."""
    if blk.jump_target is not None and blk.fail_target is None:
        return blk.jump_target
    if blk.fail_target is not None and blk.jump_target is None:
        return blk.fail_target
    return None


def _extract_block_written_regs(insns: list[ParsedInsn]) -> set[str]:
    """Return canonical registers written (or clobbered by calls) inside a block."""
    written: set[str] = set()
    for ins in insns:
        mnem = ins.mnemonic
        ops = ins.operands
        if not mnem or mnem in _NOP_MNEMS or mnem in _UNCOND_JMP_MNEMS or mnem in _ALL_COND_BRANCHES or mnem in _RET_MNEMS:
            continue
        if mnem in _CALL_MNEMS:
            written.update(_CALLER_SAVED_ARM64 if mnem in ("bl", "blr") else _CALLER_SAVED_X86)
            continue
        if mnem in ("cmp", "cmpl", "cmpq", "cmpw", "cmpb", "test", "testl", "testq", "testw", "testb", "tst", "str", "stur", "stp", "push"):
            continue
        if mnem == "ldp" and len(ops) >= 2:
            r1 = _canon_reg(ops[0])
            r2 = _canon_reg(ops[1])
            if r1 is not None and r1 != "xzr":
                written.add(r1)
            if r2 is not None and r2 != "xzr":
                written.add(r2)
            continue
        if ops:
            dst_reg = _canon_reg(ops[0])
            if dst_reg is not None and dst_reg != "xzr":
                written.add(dst_reg)
    return written


def _extract_prologue_consts(
    entry_addr: int,
    blocks_by_addr: dict[int, BasicBlock],
    parsed_blocks: dict[int, list[ParsedInsn]],
    preds: dict[int, set[int]],
) -> tuple[dict[str, int], set[int]]:
    """Collect constant registers defined in the straight-line function prologue."""
    consts: dict[str, int] = {}
    prologue_blocks: set[int] = set()
    cur: int | None = entry_addr

    while cur is not None and cur in blocks_by_addr and cur not in prologue_blocks:
        if cur != entry_addr and len(preds[cur]) != 1:
            break
        prologue_blocks.add(cur)
        for ins in parsed_blocks[cur]:
            mnem = ins.mnemonic
            ops = ins.operands
            if not mnem or mnem in _NOP_MNEMS or mnem in _UNCOND_JMP_MNEMS:
                continue
            if mnem in _CALL_MNEMS:
                clobbered = _CALLER_SAVED_ARM64 if mnem in ("bl", "blr") else _CALLER_SAVED_X86
                for r in clobbered:
                    consts.pop(r, None)
                continue
            if mnem in ("mov", "movl", "movq", "movw", "movb") and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0])
                if dst_reg is not None and dst_reg != "xzr":
                    imm = _parse_imm(ops[1])
                    src_reg = _canon_reg(ops[1])
                    if imm is not None:
                        consts[dst_reg] = _norm_state_const(imm)
                    elif src_reg is not None and src_reg in _ZERO_REGS:
                        consts[dst_reg] = 0
                    elif src_reg is not None and src_reg in consts:
                        consts[dst_reg] = consts[src_reg]
                    else:
                        consts.pop(dst_reg, None)
                continue
            if mnem in ("movz", "movn", "movk") and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0])
                imm = _parse_imm(ops[1])
                if dst_reg is not None and dst_reg != "xzr" and imm is not None:
                    shift = _parse_arm_shift(ops, 2)
                    bits = _REG_BITS.get(ops[0].strip().lower(), 32)
                    mask = (1 << bits) - 1
                    if mnem == "movz":
                        consts[dst_reg] = (imm << shift) & mask
                    elif mnem == "movn":
                        consts[dst_reg] = (~(imm << shift)) & mask
                    else:
                        prev = consts.get(dst_reg, 0)
                        consts[dst_reg] = (
                            (prev & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
                        ) & mask
                elif dst_reg is not None:
                    consts.pop(dst_reg, None)
                continue
            if mnem in ("xor", "xorl", "xorq", "eor") and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0])
                lhs_op, rhs_op = (ops[0], ops[1]) if len(ops) == 2 else (ops[1], ops[2])
                if dst_reg is not None and dst_reg != "xzr":
                    l_reg = _canon_reg(lhs_op)
                    r_reg = _canon_reg(rhs_op)
                    if (
                        l_reg is not None
                        and l_reg == r_reg
                        and lhs_op.strip().lower() == rhs_op.strip().lower()
                    ):
                        consts[dst_reg] = 0
                    else:
                        consts.pop(dst_reg, None)
                continue
            if mnem in ("orr", "or") and len(ops) >= 3:
                dst_reg = _canon_reg(ops[0])
                src_reg = _canon_reg(ops[1])
                imm = _parse_imm(ops[2])
                if dst_reg is not None and dst_reg != "xzr":
                    if src_reg is not None and src_reg in _ZERO_REGS and imm is not None:
                        consts[dst_reg] = _norm_state_const(imm)
                    elif src_reg is not None and src_reg in consts and imm is not None:
                        consts[dst_reg] = _norm_state_const(consts[src_reg] | imm)
                    else:
                        consts.pop(dst_reg, None)
                continue
            if mnem in ("cmp", "cmpl", "cmpq", "test", "testl", "testq", "tst", "str", "stur", "stp", "push"):
                continue
            if mnem == "ldp" and len(ops) >= 2:
                for op in ops[:2]:
                    ldp_reg = _canon_reg(op)
                    if ldp_reg is not None:
                        consts.pop(ldp_reg, None)
                continue
            if ops:
                dst_reg = _canon_reg(ops[0])
                if dst_reg is not None:
                    consts.pop(dst_reg, None)

        blk = blocks_by_addr[cur]
        cur = _single_successor(blk)

    return consts, prologue_blocks


def _compute_invariant_consts_for_hub(
    hub_addr: int,
    prologue_consts: Mapping[str, int],
    prologue_blocks: set[int],
    written_by_block: Mapping[int, set[str]],
    preds: Mapping[int, set[int]],
) -> dict[str, int]:
    """Return prologue constants never overwritten on any path reaching `hub_addr`."""
    if not prologue_consts:
        return {}
    can_reach_hub: set[int] = set()
    queue: deque[int] = deque([hub_addr])
    while queue:
        cur = queue.popleft()
        if cur in can_reach_hub or cur in prologue_blocks:
            continue
        can_reach_hub.add(cur)
        for p in preds.get(cur, ()):
            if p not in can_reach_hub and p not in prologue_blocks:
                queue.append(p)

    loop_written: set[str] = set()
    for b_addr in can_reach_hub:
        loop_written.update(written_by_block.get(b_addr, ()))

    return {reg: val for reg, val in prologue_consts.items() if reg not in loop_written}


def _parse_shared_latch(
    blk: BasicBlock,
    insns: list[ParsedInsn],
) -> _SharedLatch | None:
    """Detect a pure pre-dispatcher jump/load or shared state-store latch (`str reg, [slot]; b disp`)."""
    target = _single_successor(blk)
    if target is None:
        return None
    if _parse_dispatch_header_load(blk, insns) is not None:
        return _SharedLatch(addr=blk.address, target=target, src_reg=None, dst_slot=None)

    reg_origin: dict[str, str] = {}
    stored_reg: str | None = None
    stored_slot: str | None = None

    for ins in insns:
        mnem = ins.mnemonic
        ops = ins.operands
        if not mnem or mnem in _NOP_MNEMS or mnem in _UNCOND_JMP_MNEMS:
            continue
        if mnem in ("str", "stur") and len(ops) >= 2:
            src_reg = _canon_reg(ops[0])
            dst_slot = _canon_mem_slot(ops[1])
            if src_reg is None or dst_slot is None or stored_slot is not None:
                return None
            stored_reg = reg_origin.get(src_reg, src_reg)
            stored_slot = dst_slot
            continue
        if mnem in ("mov", "movl", "movq") and len(ops) >= 2:
            dst_slot = _canon_mem_slot(ops[0])
            dst_reg = _canon_reg(ops[0])
            src_reg = _canon_reg(ops[1])
            if dst_slot is not None and src_reg is not None and stored_slot is None:
                stored_reg = reg_origin.get(src_reg, src_reg)
                stored_slot = dst_slot
                continue
            if dst_reg is not None and src_reg is not None and stored_slot is None:
                reg_origin[dst_reg] = reg_origin.get(src_reg, src_reg)
                continue
        return None

    if stored_reg is not None and stored_slot is not None:
        return _SharedLatch(
            addr=blk.address,
            target=target,
            src_reg=stored_reg,
            dst_slot=stored_slot,
        )
    return None


def _parse_dispatch_header_load(
    blk: BasicBlock,
    insns: list[ParsedInsn],
) -> tuple[str, str, int] | None:
    """Check if `blk` is a pure header block that only loads state var (or jumps) to 1 target.

    Returns `(loaded_reg_canon, backing_slot, next_addr)` or `("", "", next_addr)` for pure jump.
    """
    target = _single_successor(blk)
    if target is None:
        return None
    loaded_reg = ""
    backing_slot = ""
    for ins in insns:
        mnem = ins.mnemonic
        ops = ins.operands
        if not mnem or mnem in _NOP_MNEMS or mnem in _UNCOND_JMP_MNEMS:
            continue
        if mnem in ("mov", "movl", "movq", "ldr", "ldur") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            src_slot = _canon_mem_slot(ops[1])
            if dst_reg is not None and src_slot is not None and not loaded_reg:
                loaded_reg = dst_reg
                backing_slot = src_slot
                continue
        return None
    return (loaded_reg, backing_slot, target)


def _parse_dispatch_compare_block(
    blk: BasicBlock,
    insns: list[ParsedInsn],
    *,
    allowed_vars: set[str] | None = None,
    known_backing_slot: str | None = None,
    seeded_consts: Mapping[str, int] | None = None,
) -> _DispatchCmpInfo | None:
    """Parse a pure dispatch compare block (linear cascade, sub-chain, or BST node)."""
    if blk.jump_target is None and blk.fail_target is None:
        return None

    scratch_consts: dict[str, int] = dict(seeded_consts) if seeded_consts else {}
    loaded_from_slot: dict[str, str] = {}
    aliased_state_regs: set[str] = set()
    cmp_var_canon: str | None = None
    cmp_var_display: str | None = None
    cmp_kind: str | None = None
    cmp_const: int | None = None
    branch_mnem: str | None = None
    reloaded = False

    for ins in insns:
        mnem = ins.mnemonic
        ops = ins.operands
        if not mnem or mnem in _NOP_MNEMS:
            continue
        if mnem in _CALL_MNEMS or mnem in _RET_MNEMS:
            return None

        # Pure constant load into scratch register (for ARM64 movz/movk or x86 mov reg, imm)
        if mnem in ("mov", "movl", "movq") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            if dst_reg is None:
                return None  # dispatch blocks do not store to memory
            imm = _parse_imm(ops[1])
            src_slot = _canon_mem_slot(ops[1])
            src_reg = _canon_reg(ops[1])
            if imm is not None:
                scratch_consts[dst_reg] = _norm_state_const(imm)
                loaded_from_slot.pop(dst_reg, None)
                aliased_state_regs.discard(dst_reg)
                continue
            if src_slot is not None:
                if known_backing_slot is not None and src_slot != known_backing_slot:
                    return None
                loaded_from_slot[dst_reg] = src_slot
                scratch_consts.pop(dst_reg, None)
                aliased_state_regs.discard(dst_reg)
                reloaded = True
                continue
            if src_reg is not None:
                if src_reg in scratch_consts:
                    scratch_consts[dst_reg] = scratch_consts[src_reg]
                    loaded_from_slot.pop(dst_reg, None)
                    aliased_state_regs.discard(dst_reg)
                    continue
                if allowed_vars is None or src_reg in allowed_vars or src_reg in loaded_from_slot or src_reg in aliased_state_regs:
                    scratch_consts.pop(dst_reg, None)
                    if src_reg in loaded_from_slot:
                        loaded_from_slot[dst_reg] = loaded_from_slot[src_reg]
                    else:
                        aliased_state_regs.add(dst_reg)
                    continue
            return None

        if mnem in ("ldr", "ldur") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            src_slot = _canon_mem_slot(ops[1])
            if dst_reg is None or src_slot is None:
                return None
            if known_backing_slot is not None and src_slot != known_backing_slot:
                return None
            loaded_from_slot[dst_reg] = src_slot
            scratch_consts.pop(dst_reg, None)
            aliased_state_regs.discard(dst_reg)
            reloaded = True
            continue

        if mnem in ("movz", "movn", "movk") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            imm = _parse_imm(ops[1])
            if dst_reg is None or imm is None:
                return None
            shift = _parse_arm_shift(ops, 2)
            bits = _REG_BITS.get(ops[0].strip().lower(), 32)
            mask = (1 << bits) - 1
            if mnem == "movz":
                scratch_consts[dst_reg] = (imm << shift) & mask
            elif mnem == "movn":
                scratch_consts[dst_reg] = (~(imm << shift)) & mask
            else:
                prev = scratch_consts.get(dst_reg, 0)
                scratch_consts[dst_reg] = (
                    (prev & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
                ) & mask
            loaded_from_slot.pop(dst_reg, None)
            aliased_state_regs.discard(dst_reg)
            continue

        if mnem in ("orr", "or") and len(ops) >= 3:
            dst_reg = _canon_reg(ops[0])
            src_reg = _canon_reg(ops[1])
            imm = _parse_imm(ops[2])
            if dst_reg is not None and src_reg in scratch_consts and imm is not None:
                scratch_consts[dst_reg] = scratch_consts[src_reg] | imm
                continue
            return None

        # Comparison: `cmp var, imm/scratch` or `sub reg, imm` or `subs wzr, reg, imm`
        if mnem in ("cmp", "cmpl", "cmpq", "sub", "subl", "subq", "subs") and len(ops) >= 2:
            shift = 0
            if mnem == "subs" and len(ops) >= 3:
                lhs_op, rhs_op = ops[1], ops[2]
                kind = "cmp" if ops[0].strip().lower() in _ZERO_REGS else "sub"
                shift = _parse_arm_shift(ops, 3)
            elif mnem in ("sub", "subl", "subq"):
                if len(ops) >= 3 and _ARM_LSL_RE.match(ops[2].strip()) is None:
                    lhs_op, rhs_op = ops[1], ops[2]
                    shift = _parse_arm_shift(ops, 3)
                else:
                    lhs_op, rhs_op = ops[0], ops[1]
                    shift = _parse_arm_shift(ops, 2)
                kind = "sub"
            else:
                lhs_op, rhs_op = ops[0], ops[1]
                kind = "cmp"
                shift = _parse_arm_shift(ops, 2)

            lhs_loc = _canon_loc(lhs_op)
            rhs_loc = _canon_loc(rhs_op)
            lhs_imm = _parse_imm(lhs_op)
            rhs_imm = _parse_imm(rhs_op)
            if rhs_imm is not None and shift:
                rhs_imm <<= shift
            if rhs_imm is None and rhs_loc is not None and rhs_loc in scratch_consts:
                rhs_imm = scratch_consts[rhs_loc]
            if lhs_imm is None and lhs_loc is not None and lhs_loc in scratch_consts:
                lhs_imm = scratch_consts[lhs_loc]

            if lhs_loc is not None and rhs_imm is not None and lhs_loc not in scratch_consts:
                cmp_var_canon = lhs_loc
                cmp_var_display = (
                    lhs_loc if lhs_loc.startswith("[") else lhs_op.strip().lower()
                )
                cmp_const = _norm_state_const(rhs_imm)
                cmp_kind = kind
                continue
            if kind == "cmp" and rhs_loc is not None and lhs_imm is not None and rhs_loc not in scratch_consts:
                cmp_var_canon = rhs_loc
                cmp_var_display = (
                    rhs_loc if rhs_loc.startswith("[") else rhs_op.strip().lower()
                )
                cmp_const = _norm_state_const(lhs_imm)
                cmp_kind = kind
                continue
            return None

        # Zero-comparison branches (`cbz`/`cbnz`)
        if mnem in ("cbz", "cbnz") and ops:
            reg = _canon_reg(ops[0])
            if reg is None:
                return None
            cmp_var_canon = reg
            cmp_var_display = ops[0].strip().lower()
            cmp_const = 0
            cmp_kind = mnem
            branch_mnem = mnem
            continue

        if mnem in _EQ_BRANCHES or mnem in _NE_BRANCHES or mnem in _ORDER_BRANCHES:
            branch_mnem = mnem
            continue

        if mnem in _UNCOND_JMP_MNEMS:
            continue

        # Any other instruction means this block does real work, not pure dispatch
        return None

    if cmp_var_canon is None or cmp_const is None or cmp_kind is None or branch_mnem is None:
        return None

    backing = loaded_from_slot.get(cmp_var_canon) or (
        cmp_var_canon if cmp_var_canon.startswith("[") else known_backing_slot
    )

    if allowed_vars is not None:
        matches_var = (
            cmp_var_canon in allowed_vars
            or cmp_var_canon in aliased_state_regs
            or (backing is not None and backing in allowed_vars)
        )
        if not matches_var:
            return None

    return _DispatchCmpInfo(
        state_var_canon=cmp_var_canon,
        state_var_display=backing or cmp_var_display or cmp_var_canon,
        backing_slot=backing,
        cmp_kind=cmp_kind,
        const_val=cmp_const,
        branch_mnem=branch_mnem,
        reloaded_from_slot=reloaded,
        local_consts=scratch_consts,
    )


@dataclass
class _CandidateDispatcher:
    dispatcher_addr: int
    in_degree: int
    state_var_display: str
    tracked_vars: set[str]
    backing_slot: str | None
    dispatch_blocks: list[int]
    state_map: dict[int, int]  # state_const -> worker_addr
    default_worker: int | None
    pre_dispatcher: int | None = None
    shared_latches: dict[int, _SharedLatch] = field(default_factory=dict)
    seeded_consts: dict[str, int] = field(default_factory=dict)
    worker_entry_consts: dict[int, dict[str, int]] = field(default_factory=dict)


def _parse_inherited_branch_block(
    insns: list[ParsedInsn],
) -> str | None:
    """Detect a pure flag-reusing BST branch block containing only a conditional jump (e.g. `je`)."""
    branch_mnem: str | None = None
    for ins in insns:
        mnem = ins.mnemonic
        if not mnem or mnem in _NOP_MNEMS or mnem in _UNCOND_JMP_MNEMS:
            continue
        if (mnem in _EQ_BRANCHES or mnem in _NE_BRANCHES or mnem in _ORDER_BRANCHES) and branch_mnem is None:
            branch_mnem = mnem
            continue
        return None
    return branch_mnem


def _explore_dispatch_tree(
    hub_addr: int,
    blocks_by_addr: dict[int, BasicBlock],
    parsed_blocks: dict[int, list[ParsedInsn]],
    in_degree: int,
    pre_dispatcher: int | None = None,
    *,
    pre_dispatchers: set[int] | None = None,
    seeded_consts: Mapping[str, int] | None = None,
) -> _CandidateDispatcher | None:
    """Attempt to traverse a dispatch spine / BST starting at `hub_addr`."""
    hub_blk = blocks_by_addr[hub_addr]
    hub_insns = parsed_blocks[hub_addr]

    excluded_latches: set[int] = set(pre_dispatchers or ())
    if pre_dispatcher is not None:
        excluded_latches.add(pre_dispatcher)
    base_seeded = dict(seeded_consts) if seeded_consts else {}

    dispatch_blocks: list[int] = []
    visited: set[int] = set()
    tracked_vars: set[str] = set()
    backing_slot: str | None = None
    state_var_display: str | None = None

    first_cmp_addr = hub_addr
    header_info = _parse_dispatch_header_load(hub_blk, hub_insns)
    if header_info is not None:
        loaded_reg, hdr_slot, nxt = header_info
        if nxt not in blocks_by_addr:
            return None
        dispatch_blocks.append(hub_addr)
        visited.add(hub_addr)
        if loaded_reg:
            tracked_vars.add(loaded_reg)
        if hdr_slot:
            tracked_vars.add(hdr_slot)
            backing_slot = hdr_slot
            state_var_display = hdr_slot
        first_cmp_addr = nxt

    first_blk = blocks_by_addr[first_cmp_addr]
    first_cmp = _parse_dispatch_compare_block(
        first_blk,
        parsed_blocks[first_cmp_addr],
        allowed_vars=tracked_vars if tracked_vars else None,
        known_backing_slot=backing_slot,
        seeded_consts=base_seeded,
    )
    if first_cmp is None:
        return None

    tracked_vars.add(first_cmp.state_var_canon)
    if first_cmp.backing_slot is not None:
        backing_slot = first_cmp.backing_slot
        tracked_vars.add(backing_slot)
    if state_var_display is None:
        state_var_display = first_cmp.backing_slot or first_cmp.state_var_display

    state_map: dict[int, int] = {}
    worker_entry_consts: dict[int, dict[str, int]] = {}
    default_candidates: list[int] = []

    # BFS over dispatch spine/BST: (block_addr, sub_delta_offset, inherited_cmp_const, path_consts)
    worklist: deque[tuple[int, int, int | None, dict[str, int]]] = deque(
        [(first_cmp_addr, 0, None, base_seeded)]
    )
    while worklist:
        cur_addr, delta, inherited_const, cur_consts = worklist.popleft()
        if cur_addr in visited or cur_addr not in blocks_by_addr:
            continue
        cur_blk = blocks_by_addr[cur_addr]
        cmp_info = _parse_dispatch_compare_block(
            cur_blk,
            parsed_blocks[cur_addr],
            allowed_vars=tracked_vars,
            known_backing_slot=backing_slot,
            seeded_consts=cur_consts,
        )
        if cmp_info is not None:
            visited.add(cur_addr)
            dispatch_blocks.append(cur_addr)
            tracked_vars.add(cmp_info.state_var_canon)
            if cmp_info.backing_slot is not None:
                tracked_vars.add(cmp_info.backing_slot)

            cur_delta = 0 if cmp_info.reloaded_from_slot else delta
            if cmp_info.cmp_kind == "sub":
                eff_const = _norm_state_const((cur_delta + cmp_info.const_val) & 0xFFFFFFFF)
                next_delta = eff_const
            else:
                eff_const = _norm_state_const((cur_delta + cmp_info.const_val) & 0xFFFFFFFF)
                next_delta = cur_delta
            mnem = cmp_info.branch_mnem
            next_consts = cmp_info.local_consts
        elif inherited_const is not None:
            inh_branch = _parse_inherited_branch_block(parsed_blocks[cur_addr])
            if inh_branch is None:
                continue
            visited.add(cur_addr)
            dispatch_blocks.append(cur_addr)
            eff_const = inherited_const
            next_delta = delta
            mnem = inh_branch
            next_consts = cur_consts
        else:
            continue

        jmp = cur_blk.jump_target
        fail = cur_blk.fail_target

        def _is_child_dispatch(
            tgt: int | None,
            child_consts: Mapping[str, int],
            *,
            allow_inherited: bool = False,
        ) -> bool:
            if tgt is None or tgt not in blocks_by_addr:
                return False
            if tgt in visited:
                return True
            if (
                _parse_dispatch_compare_block(
                    blocks_by_addr[tgt],
                    parsed_blocks[tgt],
                    allowed_vars=tracked_vars,
                    known_backing_slot=backing_slot,
                    seeded_consts=child_consts,
                )
                is not None
            ):
                return True
            return bool(
                allow_inherited and _parse_inherited_branch_block(parsed_blocks[tgt]) is not None
            )

        if mnem in _EQ_BRANCHES or mnem == "cbz":
            if jmp is not None and jmp in blocks_by_addr and jmp != hub_addr and jmp not in visited:
                state_map[eff_const] = jmp
                worker_entry_consts.setdefault(jmp, dict(next_consts))
            if fail is not None and fail in blocks_by_addr:
                if _is_child_dispatch(fail, next_consts, allow_inherited=True):
                    if fail not in visited:
                        worklist.append((fail, next_delta, eff_const, dict(next_consts)))
                elif fail != hub_addr and fail not in excluded_latches:
                    default_candidates.append(fail)
        elif mnem in _NE_BRANCHES or mnem == "cbnz":
            if fail is not None and fail in blocks_by_addr and fail != hub_addr and fail not in visited:
                state_map[eff_const] = fail
                worker_entry_consts.setdefault(fail, dict(next_consts))
            if jmp is not None and jmp in blocks_by_addr:
                if _is_child_dispatch(jmp, next_consts, allow_inherited=True):
                    if jmp not in visited:
                        worklist.append((jmp, next_delta, eff_const, dict(next_consts)))
                elif jmp != hub_addr and jmp not in excluded_latches:
                    default_candidates.append(jmp)
        elif mnem in _ORDER_BRANCHES:
            # BST split node: traverse whichever children are dispatch nodes
            for child in (jmp, fail):
                if child is not None and child in blocks_by_addr:
                    if _is_child_dispatch(child, next_consts, allow_inherited=True):
                        if child not in visited:
                            worklist.append((child, next_delta, eff_const, dict(next_consts)))
                    elif child != hub_addr and child not in excluded_latches:
                        default_candidates.append(child)

    if len(state_map) < 2:
        return None

    # Require hub in-degree >= 3, OR in-degree >= 2 with dispatch spine >= 3 compare/dispatch blocks
    if in_degree < 3 and not (in_degree >= 2 and (len(dispatch_blocks) >= 3 or len(state_map) >= 3)):
        return None

    unique_defaults = [
        c for c in dict.fromkeys(default_candidates) if c not in visited and c not in state_map.values()
    ]
    default_worker = unique_defaults[0] if len(unique_defaults) == 1 else None

    return _CandidateDispatcher(
        dispatcher_addr=hub_addr,
        in_degree=in_degree,
        state_var_display=state_var_display or first_cmp.state_var_display,
        tracked_vars=tracked_vars,
        backing_slot=backing_slot,
        dispatch_blocks=dispatch_blocks,
        state_map=state_map,
        default_worker=default_worker,
        pre_dispatcher=pre_dispatcher,
        seeded_consts=base_seeded,
        worker_entry_consts=worker_entry_consts,
    )


def _trace_block_state_write(
    insns: list[ParsedInsn],
    tracked_vars: set[str],
    backing_slot: str | None,
    *,
    seeded_consts: Mapping[str, int] | None = None,
) -> _StateExpr | None:
    """Trace final constant or conditional (`cmov`/`csel`) value written to `state_var`."""
    reg_vals: dict[str, _StateExpr] = {
        reg: _ConstVal(_norm_state_const(val), frozenset())
        for reg, val in (seeded_consts or {}).items()
    }
    mem_vals: dict[str, _StateExpr] = {}

    def _get_val(op: str) -> _StateExpr | None:
        low = op.strip().lower()
        if low in _ZERO_REGS:
            return _ConstVal(0, frozenset())
        imm = _parse_imm(op)
        if imm is not None:
            return _ConstVal(_norm_state_const(imm), frozenset())
        reg = _canon_reg(op)
        if reg is not None:
            return reg_vals.get(reg)
        slot = _canon_mem_slot(op)
        if slot is not None:
            return mem_vals.get(slot)
        return None

    for idx, ins in enumerate(insns):
        mnem = ins.mnemonic
        ops = ins.operands
        if not mnem or mnem in _NOP_MNEMS:
            continue

        if mnem in _CALL_MNEMS:
            clobbered = _CALLER_SAVED_ARM64 if mnem in ("bl", "blr") else _CALLER_SAVED_X86
            for r in clobbered:
                reg_vals.pop(r, None)
            continue

        # MOV / LDR / STR
        if mnem in ("mov", "movl", "movq", "movw", "movb", "ldr", "ldur") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            dst_slot = _canon_mem_slot(ops[0])
            src_val = _get_val(ops[1])
            if dst_reg is not None:
                if src_val is not None:
                    if isinstance(src_val, _ConstVal):
                        reg_vals[dst_reg] = _ConstVal(
                            src_val.value, src_val.insn_indices | {idx}
                        )
                    else:
                        reg_vals[dst_reg] = _CondVal(
                            branch_mnem=src_val.branch_mnem,
                            true_const=src_val.true_const,
                            false_const=src_val.false_const,
                            insn_indices=src_val.insn_indices | {idx},
                            select_insn_idx=src_val.select_insn_idx,
                        )
                else:
                    reg_vals.pop(dst_reg, None)
            elif dst_slot is not None:
                if src_val is not None:
                    if isinstance(src_val, _ConstVal):
                        mem_vals[dst_slot] = _ConstVal(
                            src_val.value, src_val.insn_indices | {idx}
                        )
                    else:
                        mem_vals[dst_slot] = _CondVal(
                            branch_mnem=src_val.branch_mnem,
                            true_const=src_val.true_const,
                            false_const=src_val.false_const,
                            insn_indices=src_val.insn_indices | {idx},
                            select_insn_idx=src_val.select_insn_idx,
                        )
                else:
                    mem_vals.pop(dst_slot, None)
            continue

        if mnem in ("str", "stur") and len(ops) >= 2:
            src_val = _get_val(ops[0])
            dst_slot = _canon_mem_slot(ops[1])
            if dst_slot is not None:
                if src_val is not None:
                    if isinstance(src_val, _ConstVal):
                        mem_vals[dst_slot] = _ConstVal(
                            src_val.value, src_val.insn_indices | {idx}
                        )
                    else:
                        mem_vals[dst_slot] = _CondVal(
                            branch_mnem=src_val.branch_mnem,
                            true_const=src_val.true_const,
                            false_const=src_val.false_const,
                            insn_indices=src_val.insn_indices | {idx},
                            select_insn_idx=src_val.select_insn_idx,
                        )
                else:
                    mem_vals.pop(dst_slot, None)
            continue

        # ARM64 multi-instruction 32-bit immediate loads (`movz` / `movn` / `movk`)
        if mnem in ("movz", "movn", "movk") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            imm = _parse_imm(ops[1])
            if dst_reg is not None and imm is not None:
                shift = _parse_arm_shift(ops, 2)
                bits = _REG_BITS.get(ops[0].strip().lower(), 32)
                mask = (1 << bits) - 1
                if mnem == "movz":
                    reg_vals[dst_reg] = _ConstVal((imm << shift) & mask, frozenset({idx}))
                elif mnem == "movn":
                    reg_vals[dst_reg] = _ConstVal((~(imm << shift)) & mask, frozenset({idx}))
                else:
                    prev = reg_vals.get(dst_reg)
                    if isinstance(prev, _ConstVal):
                        new_val = (
                            (prev.value & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
                        ) & mask
                        reg_vals[dst_reg] = _ConstVal(new_val, prev.insn_indices | {idx})
                    else:
                        reg_vals[dst_reg] = _ConstVal((imm << shift) & mask, frozenset({idx}))
            elif dst_reg is not None:
                reg_vals.pop(dst_reg, None)
            continue

        # Self-zeroing (`xor eax, eax` / `eor w8, w8, w8`)
        if mnem in ("xor", "xorl", "xorq", "eor") and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            lhs_op, rhs_op = (ops[0], ops[1]) if len(ops) == 2 else (ops[1], ops[2])
            if dst_reg is not None:
                l_reg = _canon_reg(lhs_op)
                r_reg = _canon_reg(rhs_op)
                if l_reg is not None and l_reg == r_reg and lhs_op.strip().lower() == rhs_op.strip().lower():
                    reg_vals[dst_reg] = _ConstVal(0, frozenset({idx}))
                else:
                    reg_vals.pop(dst_reg, None)
            continue

        # x86_64 conditional move: `cmov<cc> dst, src` -> if cc: dst = src else dst
        if mnem in _CMOV_TO_JCC and len(ops) >= 2:
            dst_reg = _canon_reg(ops[0])
            if dst_reg is not None:
                false_val = _get_val(ops[0])
                true_val = _get_val(ops[1])
                if isinstance(true_val, _ConstVal) and isinstance(false_val, _ConstVal):
                    reg_vals[dst_reg] = _CondVal(
                        branch_mnem=_CMOV_TO_JCC[mnem],
                        true_const=true_val.value,
                        false_const=false_val.value,
                        insn_indices=true_val.insn_indices | false_val.insn_indices | {idx},
                        select_insn_idx=idx,
                    )
                else:
                    reg_vals.pop(dst_reg, None)
            continue

        # ARM64 conditional select: `csel dst, src_true, src_false, cc`
        if mnem == "csel" and len(ops) >= 4:
            dst_reg = _canon_reg(ops[0])
            cc = ops[3].strip().lower()
            branch_mnem = _ARM_CC_TO_BRANCH.get(cc)
            if dst_reg is not None and branch_mnem is not None:
                true_val = _get_val(ops[1])
                false_val = _get_val(ops[2])
                if isinstance(true_val, _ConstVal) and isinstance(false_val, _ConstVal):
                    reg_vals[dst_reg] = _CondVal(
                        branch_mnem=branch_mnem,
                        true_const=true_val.value,
                        false_const=false_val.value,
                        insn_indices=true_val.insn_indices | false_val.insn_indices | {idx},
                        select_insn_idx=idx,
                    )
                else:
                    reg_vals.pop(dst_reg, None)
            elif dst_reg is not None:
                reg_vals.pop(dst_reg, None)
            continue

        # Other instruction writing to a register/slot invalidates its tracked constant
        if ops and mnem not in ("cmp", "cmpl", "cmpq", "test", "testl", "testq", "tst", "push"):
            dst_reg = _canon_reg(ops[0])
            if dst_reg is not None:
                reg_vals.pop(dst_reg, None)
            dst_slot = _canon_mem_slot(ops[0])
            if dst_slot is not None:
                mem_vals.pop(dst_slot, None)

    # Prefer backing stack slot if written, otherwise any tracked state register
    if backing_slot is not None and backing_slot in mem_vals:
        return mem_vals[backing_slot]
    for var in tracked_vars:
        if var.startswith("[") and var in mem_vals:
            return mem_vals[var]
    for var in tracked_vars:
        if not var.startswith("[") and var in reg_vals:
            return reg_vals[var]
    return None


def _is_pure_trampoline_to_dispatcher(
    blk: BasicBlock,
    insns: list[ParsedInsn],
    dispatcher_addr: int,
    tracked_vars: set[str],
    backing_slot: str | None,
    *,
    seeded_consts: Mapping[str, int] | None = None,
) -> tuple[bool, int | None]:
    """Check if `blk` is a pure trampoline/state-setter flowing solely into `dispatcher_addr`.

    Returns `(is_pure, const_state_or_None)`.
    """
    if _single_successor(blk) != dispatcher_addr:
        return (False, None)

    has_side_effect = False
    for ins in insns:
        mnem = ins.mnemonic
        ops = ins.operands
        if not mnem or mnem in _NOP_MNEMS or mnem in _UNCOND_JMP_MNEMS:
            continue
        if mnem in ("mov", "movl", "movq", "movz", "movn", "movk", "ldr", "ldur", "str", "stur"):
            if mnem in ("str", "stur") and len(ops) >= 2:
                slot = _canon_mem_slot(ops[1])
                if slot is not None and slot not in tracked_vars:
                    has_side_effect = True
                    break
            elif len(ops) >= 2:
                dst_slot = _canon_mem_slot(ops[0])
                if dst_slot is not None and dst_slot not in tracked_vars:
                    has_side_effect = True
                    break
            continue
        has_side_effect = True
        break

    if has_side_effect:
        return (False, None)

    expr = _trace_block_state_write(
        insns,
        tracked_vars,
        backing_slot,
        seeded_consts=seeded_consts,
    )
    if isinstance(expr, _ConstVal):
        return (True, expr.value)
    return (True, None)


def _strip_state_tail_instructions(
    insns: list[ParsedInsn],
    strip_indices: set[int],
    *,
    replacement_body: str | None,
    replacement_addr: int | None,
) -> list[str]:
    """Remove state-variable setup/dispatch jump instructions safely without losing live defs."""
    # Ensure we do not strip a register load that is also read by a kept instruction after it
    kept_indices = [i for i in range(len(insns)) if i not in strip_indices]
    safe_strip = set(strip_indices)
    for s_idx in sorted(strip_indices):
        ins = insns[s_idx]
        if not ins.operands or ins.mnemonic in _UNCOND_JMP_MNEMS or ins.mnemonic in _CMOV_TO_JCC or ins.mnemonic == "csel":
            continue
        dst_reg = _canon_reg(ins.operands[0])
        if dst_reg is None:
            continue
        # Check if any kept instruction after s_idx reads dst_reg before dst_reg is redefined
        for k_idx in kept_indices:
            if k_idx <= s_idx:
                continue
            k_ins = insns[k_idx]
            # Check reads in operands (for 2-op mov/lea, op[1] is read; for cmp/test/str, all ops read)
            read_ops = (
                k_ins.operands[1:]
                if k_ins.mnemonic in ("mov", "movl", "movq", "movz", "movn", "lea", "ldr", "ldur")
                else k_ins.operands
            )
            if any(
                _canon_reg(op) == dst_reg or (dst_reg in (_canon_mem_slot(op) or ""))
                for op in read_ops
            ):
                safe_strip.discard(s_idx)
                break
            if k_ins.operands and _canon_reg(k_ins.operands[0]) == dst_reg and k_ins.mnemonic in (
                "mov", "movl", "movq", "movz", "movn", "lea", "ldr", "ldur"
            ):
                break

    out = [insns[i].raw for i in range(len(insns)) if i not in safe_strip]
    if replacement_body is not None:
        use_prefix = _block_uses_addr_prefix(insns)
        out.append(_format_insn(replacement_addr, replacement_body, use_addr_prefix=use_prefix))
    return out


def _rewrite_last_branch_target(
    insns: list[ParsedInsn],
    new_insns_raw: list[str],
    target_addr: int,
) -> None:
    """Rewrite the target operand of the trailing branch/jump instruction in `new_insns_raw`."""
    for idx in range(len(insns) - 1, -1, -1):
        if insns[idx].mnemonic in (_ALL_COND_BRANCHES | _UNCOND_JMP_MNEMS):
            use_prefix = _block_uses_addr_prefix(insns)
            if insns[idx].mnemonic in ("cbz", "cbnz") and insns[idx].operands:
                body = f"{insns[idx].mnemonic} {insns[idx].operands[0]}, 0x{target_addr:x}"
            else:
                body = f"{insns[idx].mnemonic} 0x{target_addr:x}"
            new_insns_raw[idx] = _format_insn(
                insns[idx].address, body, use_addr_prefix=use_prefix
            )
            break


def detect_and_unflatten_cff(
    cfg: CfgResult,
) -> tuple[CfgResult, FlatteningDispatcherInfo | None]:
    """Detect OLLVM control-flow flattening and reconstruct the original CFG."""
    if len(cfg.blocks) < 4:
        return cfg, None

    is_arm = _is_arm64_cfg(cfg)
    blocks_by_addr = {b.address: b for b in cfg.blocks}
    parsed_blocks = {b.address: [parse_instruction(line) for line in b.instructions] for b in cfg.blocks}
    entry_addr = cfg.address if cfg.address in blocks_by_addr else cfg.blocks[0].address

    # Compute predecessor sets and per-block written register sets
    preds: dict[int, set[int]] = defaultdict(set)
    for blk in cfg.blocks:
        for tgt in (blk.jump_target, blk.fail_target):
            if tgt is not None and tgt in blocks_by_addr:
                preds[tgt].add(blk.address)

    written_by_block = {
        b.address: _extract_block_written_regs(parsed_blocks[b.address]) for b in cfg.blocks
    }
    prologue_consts, prologue_blocks = _extract_prologue_consts(
        entry_addr, blocks_by_addr, parsed_blocks, preds
    )

    # Identify pure pre-dispatcher jump trampolines and shared state-store latches
    raw_latches_for: dict[int, list[_SharedLatch]] = defaultdict(list)
    for blk in cfg.blocks:
        if blk.address == entry_addr or _single_successor(blk) is None:
            continue
        latch = _parse_shared_latch(blk, parsed_blocks[blk.address])
        if latch is not None:
            raw_latches_for[latch.target].append(latch)

    # Discover candidate dispatchers
    candidates: list[_CandidateDispatcher] = []
    for blk in cfg.blocks:
        addr = blk.address
        cand_latches = raw_latches_for.get(addr, [])
        high_deg_latches = [
            latch for latch in cand_latches if len(preds[latch.addr]) >= 2
        ]
        eff_preds = set(preds[addr])
        for latch in high_deg_latches:
            eff_preds.discard(latch.addr)
            eff_preds |= preds[latch.addr]
        in_deg = len(eff_preds)
        if in_deg < 2:
            continue

        inv_consts = _compute_invariant_consts_for_hub(
            addr, prologue_consts, prologue_blocks, written_by_block, preds
        )
        cand = _explore_dispatch_tree(
            addr,
            blocks_by_addr,
            parsed_blocks,
            in_deg,
            pre_dispatcher=high_deg_latches[0].addr if high_deg_latches else None,
            pre_dispatchers={latch.addr for latch in cand_latches},
            seeded_consts=inv_consts,
        )
        if cand is None:
            continue

        # Attach only shared latches whose target slot matches this dispatcher's backing slot
        disp_block_set = set(cand.dispatch_blocks)
        worker_targets = set(cand.state_map.values())
        matched_latches: dict[int, _SharedLatch] = {}
        for latch in cand_latches:
            if latch.addr in disp_block_set or latch.addr in worker_targets:
                continue
            if latch.dst_slot is None:
                if len(preds[latch.addr]) >= 2:
                    matched_latches[latch.addr] = latch
            elif (
                latch.dst_slot == cand.backing_slot
                or latch.dst_slot in cand.tracked_vars
            ):
                matched_latches[latch.addr] = latch

        # Recompute effective in-degree using only validated shared latches
        final_preds = set(preds[addr])
        for latch_addr in matched_latches:
            final_preds.discard(latch_addr)
            final_preds |= preds[latch_addr]
        final_in_deg = len(final_preds)
        if final_in_deg < 3 and not (
            final_in_deg >= 2 and (len(cand.dispatch_blocks) >= 3 or len(cand.state_map) >= 3)
        ):
            continue

        cand.in_degree = final_in_deg
        cand.shared_latches = matched_latches
        cand.pre_dispatcher = next(iter(matched_latches), None)
        candidates.append(cand)

    if not candidates:
        return cfg, None

    def _trace_for_target(
        blk_addr: int,
        target_addr: int,
        cand: _CandidateDispatcher,
    ) -> _StateExpr | None:
        seeded: dict[str, int]
        if blk_addr == entry_addr:
            seeded = {}
        else:
            seeded = dict(cand.seeded_consts)
            worker_consts = cand.worker_entry_consts.get(blk_addr)
            if worker_consts:
                seeded.update(worker_consts)

        latch = cand.shared_latches.get(target_addr)
        if latch is not None and latch.src_reg is not None:
            return _trace_block_state_write(
                parsed_blocks[blk_addr],
                {latch.src_reg},
                None,
                seeded_consts=seeded,
            )
        return _trace_block_state_write(
            parsed_blocks[blk_addr],
            cand.tracked_vars,
            cand.backing_slot,
            seeded_consts=seeded,
        )

    def _trampoline_trace_vars(
        target_addr: int,
        cand: _CandidateDispatcher,
    ) -> tuple[set[str], str | None]:
        latch = cand.shared_latches.get(target_addr)
        if latch is not None and latch.src_reg is not None:
            return {latch.src_reg}, None
        return cand.tracked_vars, cand.backing_slot

    # Score candidates: require at least one valid transition from a non-dispatch block
    best_cand: _CandidateDispatcher | None = None
    best_score: tuple[int, int, int, int] = (-1, -1, -1, -1)

    for cand in candidates:
        disp_set = set(cand.dispatch_blocks) | set(cand.shared_latches.keys())
        cand_hub_targets = {cand.dispatcher_addr} | set(cand.shared_latches.keys())
        valid_transitions = 0
        for blk in cfg.blocks:
            if blk.address in disp_set:
                continue
            direct_hub = (
                blk.jump_target
                if blk.jump_target in cand_hub_targets
                else (blk.fail_target if blk.fail_target in cand_hub_targets else None)
            )
            if direct_hub is None:
                # Check 1-hop pure state-setter trampoline
                for tgt in (blk.jump_target, blk.fail_target):
                    if tgt is not None and tgt in blocks_by_addr and tgt not in disp_set:
                        tgt_blk = blocks_by_addr[tgt]
                        tgt_next = _single_successor(tgt_blk)
                        if tgt_next in cand_hub_targets:
                            t_vars, t_slot = _trampoline_trace_vars(tgt_next, cand)
                            is_tramp, cval = _is_pure_trampoline_to_dispatcher(
                                tgt_blk,
                                parsed_blocks[tgt],
                                tgt_next,
                                t_vars,
                                t_slot,
                                seeded_consts=cand.seeded_consts,
                            )
                            if is_tramp and cval is not None and cval in cand.state_map:
                                valid_transitions += 1
                continue
            expr = _trace_for_target(blk.address, direct_hub, cand)
            if isinstance(expr, _ConstVal) and expr.value in cand.state_map:
                valid_transitions += 1
            elif isinstance(expr, _CondVal) and (
                expr.true_const in cand.state_map or expr.false_const in cand.state_map
            ):
                valid_transitions += 2

        if valid_transitions < 1:
            continue
        score = (valid_transitions, len(cand.state_map), cand.in_degree, len(cand.dispatch_blocks))
        if score > best_score:
            best_score = score
            best_cand = cand

    if best_cand is None:
        return cfg, None

    # Step B & C: Trace transitions for all non-dispatcher blocks and rewire edges
    disp_set = set(best_cand.dispatch_blocks) | set(best_cand.shared_latches.keys())
    hub_targets = {best_cand.dispatcher_addr} | set(best_cand.shared_latches.keys())

    def _resolve_state_target(const_val: int) -> int | None:
        norm = _norm_state_const(const_val)
        if norm in best_cand.state_map:
            return best_cand.state_map[norm]
        return best_cand.default_worker

    # Detect pure state-setter trampolines (single-purpose blocks setting state_var and jumping to dispatcher/latch)
    trampoline_consts: dict[int, int | None] = {}
    for blk in cfg.blocks:
        if blk.address in disp_set or blk.address == entry_addr:
            continue
        sole_next = _single_successor(blk)
        if sole_next in hub_targets:
            t_vars, t_slot = _trampoline_trace_vars(sole_next, best_cand)
            is_tramp, cval = _is_pure_trampoline_to_dispatcher(
                blk,
                parsed_blocks[blk.address],
                sole_next,
                t_vars,
                t_slot,
                seeded_consts=best_cand.seeded_consts,
            )
            if (
                is_tramp
                and (cval is None or _resolve_state_target(cval) is not None)
                and blk.address not in best_cand.state_map.values()
            ):
                trampoline_consts[blk.address] = cval

    consumed_trampolines: set[int] = set()
    recovered_edges: list[dict[str, Any]] = []
    rewired_blocks: list[BasicBlock] = []
    jmp_mnem = "b" if is_arm else "jmp"

    for blk in cfg.blocks:
        if blk.address in disp_set:
            continue

        insns = parsed_blocks[blk.address]
        new_jmp = blk.jump_target
        new_fail = blk.fail_target
        new_insns_raw = list(blk.instructions)

        # Case 1: Block directly flows to dispatcher/shared-latch (or through a pure no-op trampoline)
        sole_tgt = _single_successor(blk)
        direct_to_disp = sole_tgt in hub_targets
        via_empty_tramp = sole_tgt in trampoline_consts and trampoline_consts[sole_tgt] is None

        if direct_to_disp or via_empty_tramp:
            if via_empty_tramp and sole_tgt is not None:
                consumed_trampolines.add(sole_tgt)
                flow_target = _single_successor(blocks_by_addr[sole_tgt]) or best_cand.dispatcher_addr
            else:
                flow_target = sole_tgt if sole_tgt in hub_targets else best_cand.dispatcher_addr

            expr = _trace_for_target(blk.address, flow_target, best_cand)
            tail_jmp_indices = {
                i for i, ins in enumerate(insns) if ins.mnemonic in _UNCOND_JMP_MNEMS
            }

            if isinstance(expr, _ConstVal):
                tgt = _resolve_state_target(expr.value)
                if tgt is not None:
                    new_jmp = tgt
                    new_fail = None
                    cond_label = "init" if blk.address == entry_addr else "unconditional"
                    recovered_edges.append(
                        {
                            "from_addr": blk.address,
                            "to_addr": tgt,
                            "condition": cond_label,
                            "state_value": f"0x{expr.value:x}",
                        }
                    )
                    strip_ids = set(expr.insn_indices) | tail_jmp_indices
                    rep_addr = insns[max(strip_ids)].address if strip_ids else blk.address
                    new_insns_raw = _strip_state_tail_instructions(
                        insns,
                        strip_ids,
                        replacement_body=f"{jmp_mnem} 0x{tgt:x}",
                        replacement_addr=rep_addr,
                    )

            elif isinstance(expr, _CondVal):
                t_tgt = _resolve_state_target(expr.true_const)
                f_tgt = _resolve_state_target(expr.false_const)
                if t_tgt is not None and f_tgt is not None:
                    new_jmp = t_tgt
                    new_fail = f_tgt
                    recovered_edges.append(
                        {
                            "from_addr": blk.address,
                            "to_addr": t_tgt,
                            "condition": expr.branch_mnem,
                            "state_value": f"0x{expr.true_const:x}",
                        }
                    )
                    recovered_edges.append(
                        {
                            "from_addr": blk.address,
                            "to_addr": f_tgt,
                            "condition": f"!{expr.branch_mnem}",
                            "state_value": f"0x{expr.false_const:x}",
                        }
                    )
                    strip_ids = set(expr.insn_indices) | tail_jmp_indices
                    rep_addr = insns[expr.select_insn_idx].address
                    new_insns_raw = _strip_state_tail_instructions(
                        insns,
                        strip_ids,
                        replacement_body=f"{expr.branch_mnem} 0x{t_tgt:x}",
                        replacement_addr=rep_addr,
                    )

        # Case 2: Worker branches to pure state-setter trampoline block(s) or conditionally to a hub/latch
        elif (
            blk.jump_target in trampoline_consts
            or blk.fail_target in trampoline_consts
            or blk.jump_target in hub_targets
            or blk.fail_target in hub_targets
        ):
            cond_mnem = "branch"
            for ins in reversed(insns):
                if ins.mnemonic in _ALL_COND_BRANCHES:
                    cond_mnem = ins.mnemonic
                    break

            if blk.jump_target in trampoline_consts:
                tramp_addr = blk.jump_target
                cval = trampoline_consts[tramp_addr]
                if cval is not None:
                    tgt = _resolve_state_target(cval)
                    if tgt is not None:
                        new_jmp = tgt
                        consumed_trampolines.add(tramp_addr)
                        recovered_edges.append(
                            {
                                "from_addr": blk.address,
                                "to_addr": tgt,
                                "condition": cond_mnem if blk.fail_target is not None else "unconditional",
                                "state_value": f"0x{cval:x}",
                            }
                        )
                        _rewrite_last_branch_target(insns, new_insns_raw, tgt)
            elif blk.jump_target in hub_targets:
                expr = _trace_for_target(blk.address, blk.jump_target, best_cand)
                if isinstance(expr, _ConstVal):
                    tgt = _resolve_state_target(expr.value)
                    if tgt is not None:
                        new_jmp = tgt
                        recovered_edges.append(
                            {
                                "from_addr": blk.address,
                                "to_addr": tgt,
                                "condition": cond_mnem if blk.fail_target is not None else "unconditional",
                                "state_value": f"0x{expr.value:x}",
                            }
                        )
                        _rewrite_last_branch_target(insns, new_insns_raw, tgt)

            if blk.fail_target in trampoline_consts:
                tramp_addr = blk.fail_target
                cval = trampoline_consts[tramp_addr]
                if cval is not None:
                    tgt = _resolve_state_target(cval)
                    if tgt is not None:
                        new_fail = tgt
                        consumed_trampolines.add(tramp_addr)
                        recovered_edges.append(
                            {
                                "from_addr": blk.address,
                                "to_addr": tgt,
                                "condition": f"!{cond_mnem}",
                                "state_value": f"0x{cval:x}",
                            }
                        )
            elif blk.fail_target in hub_targets:
                expr = _trace_for_target(blk.address, blk.fail_target, best_cand)
                if isinstance(expr, _ConstVal):
                    tgt = _resolve_state_target(expr.value)
                    if tgt is not None:
                        new_fail = tgt
                        recovered_edges.append(
                            {
                                "from_addr": blk.address,
                                "to_addr": tgt,
                                "condition": f"!{cond_mnem}",
                                "state_value": f"0x{expr.value:x}",
                            }
                        )

        rewired_blocks.append(
            BasicBlock(
                address=blk.address,
                size=blk.size,
                instructions=new_insns_raw,
                jump_target=new_jmp,
                fail_target=new_fail,
            )
        )

    if not recovered_edges:
        return cfg, None

    # Drop consumed trampoline blocks
    final_blocks = [b for b in rewired_blocks if b.address not in consumed_trampolines]
    all_dispatch_blocks = list(best_cand.dispatch_blocks)
    for latch_addr in sorted(best_cand.shared_latches):
        if latch_addr not in all_dispatch_blocks:
            all_dispatch_blocks.append(latch_addr)
    for t_addr in sorted(consumed_trampolines):
        if t_addr not in all_dispatch_blocks:
            all_dispatch_blocks.append(t_addr)

    disp_info = FlatteningDispatcherInfo(
        dispatcher_addr=best_cand.dispatcher_addr,
        dispatcher_hex=f"0x{best_cand.dispatcher_addr:x}",
        state_var=best_cand.state_var_display,
        in_degree=best_cand.in_degree,
        dispatch_blocks=all_dispatch_blocks,
        state_map={f"0x{k:x}": v for k, v in best_cand.state_map.items()},
        recovered_edges=recovered_edges,
    )

    clean_cfg = CfgResult(
        backend=cfg.backend,
        address=cfg.address,
        name=cfg.name,
        blocks=final_blocks,
    )
    return clean_cfg, disp_info


# ---------------------------------------------------------------------------
# Step 4: MBA (Mixed Boolean-Arithmetic) Simplifier
# ---------------------------------------------------------------------------

# Split code from comments & string literals so we never rewrite inside comments/strings
_COMMENT_OR_STRING_RE = re.compile(
    r'(//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')'
)

# Expression atom: identifier/field/number OR single-level balanced parenthesized expr
_SIMPLE_ATOM = r"(?:[A-Za-z_][A-Za-z0-9_]*(?:(?:->|\.)[A-Za-z_][A-Za-z0-9_]*)*|0x[0-9a-fA-F]+|\d+)"
_EXPR_ATOM = rf"(?:\([^()]+\)|{_SIMPLE_ATOM})"

# 1. (X ^ Y) + 2 * (X & Y)  or  (X ^ Y) + ((X & Y) << 1)  or  (X ^ Y) + (X & Y) * 2
_MBA_ADD_XOR_AND_FWD_RE = re.compile(
    rf"\(\s*(?P<x1>{_EXPR_ATOM})\s*\^\s*(?P<y1>{_EXPR_ATOM})\s*\)\s*\+\s*"
    rf"(?:"
    rf"\(\s*2\s*\*\s*\(\s*(?P<x2>{_EXPR_ATOM})\s*&(?!&)\s*(?P<y2>{_EXPR_ATOM})\s*\)\s*\)"
    rf"|2\s*\*\s*\(\s*(?P<x3>{_EXPR_ATOM})\s*&(?!&)\s*(?P<y3>{_EXPR_ATOM})\s*\)"
    rf"|\(\s*\(\s*(?P<x4>{_EXPR_ATOM})\s*&(?!&)\s*(?P<y4>{_EXPR_ATOM})\s*\)\s*(?:\*\s*2|<<\s*1)\s*\)"
    rf"|\(\s*(?P<x5>{_EXPR_ATOM})\s*&(?!&)\s*(?P<y5>{_EXPR_ATOM})\s*\)\s*(?:\*\s*2|<<\s*1)"
    rf")"
)
_MBA_ADD_XOR_AND_REV_RE = re.compile(
    rf"(?:"
    rf"\(\s*2\s*\*\s*\(\s*(?P<x2>{_EXPR_ATOM})\s*&(?!&)\s*(?P<y2>{_EXPR_ATOM})\s*\)\s*\)"
    rf"|2\s*\*\s*\(\s*(?P<x3>{_EXPR_ATOM})\s*&(?!&)\s*(?P<y3>{_EXPR_ATOM})\s*\)"
    rf"|\(\s*\(\s*(?P<x4>{_EXPR_ATOM})\s*&(?!&)\s*(?P<y4>{_EXPR_ATOM})\s*\)\s*(?:\*\s*2|<<\s*1)\s*\)"
    rf"|\(\s*(?P<x5>{_EXPR_ATOM})\s*&(?!&)\s*(?P<y5>{_EXPR_ATOM})\s*\)\s*(?:\*\s*2|<<\s*1)"
    rf")\s*\+\s*\(\s*(?P<x1>{_EXPR_ATOM})\s*\^\s*(?P<y1>{_EXPR_ATOM})\s*\)"
)

# 2. (X | Y) + (X & Y)  or  (X & Y) + (X | Y)  ->  (X + Y)
_MBA_ADD_OR_AND_FWD_RE = re.compile(
    rf"\(\s*(?P<x1>{_EXPR_ATOM})\s*(?<!\|)\|(?!\|)\s*(?P<y1>{_EXPR_ATOM})\s*\)\s*\+\s*"
    rf"\(\s*(?P<x2>{_EXPR_ATOM})\s*(?<!&)&(?!&)\s*(?P<y2>{_EXPR_ATOM})\s*\)"
)
_MBA_ADD_OR_AND_REV_RE = re.compile(
    rf"\(\s*(?P<x1>{_EXPR_ATOM})\s*(?<!&)&(?!&)\s*(?P<y1>{_EXPR_ATOM})\s*\)\s*\+\s*"
    rf"\(\s*(?P<x2>{_EXPR_ATOM})\s*(?<!\|)\|(?!\|)\s*(?P<y2>{_EXPR_ATOM})\s*\)"
)

# 3. (X ^ Y) - 2 * (~X & Y)  or  (X ^ Y) - ((~X & Y) << 1)  ->  (X - Y)
_NEG_AND_INNER = (
    rf"(?:"
    rf"~\s*(?P<nx1>{_EXPR_ATOM})\s*(?<!&)&(?!&)\s*(?P<py1>{_EXPR_ATOM})"
    rf"|(?P<py2>{_EXPR_ATOM})\s*(?<!&)&(?!&)\s*~\s*(?P<nx2>{_EXPR_ATOM})"
    rf")"
)
_MBA_SUB_XOR_NAND_RE = re.compile(
    rf"\(\s*(?P<x1>{_EXPR_ATOM})\s*\^\s*(?P<y1>{_EXPR_ATOM})\s*\)\s*-\s*"
    rf"(?:"
    rf"\(\s*2\s*\*\s*\(\s*(?P<inner1>[^()]+)\s*\)\s*\)"
    rf"|2\s*\*\s*\(\s*(?P<inner2>[^()]+)\s*\)"
    rf"|\(\s*\(\s*(?P<inner3>[^()]+)\s*\)\s*(?:\*\s*2|<<\s*1)\s*\)"
    rf"|\(\s*(?P<inner4>[^()]+)\s*\)\s*(?:\*\s*2|<<\s*1)"
    rf")"
)
_NEG_AND_INNER_RE = re.compile(rf"^\s*{_NEG_AND_INNER}\s*$")

# 4. (X | Y) - (X & Y)  ->  (X ^ Y)
_MBA_XOR_OR_SUB_AND_RE = re.compile(
    rf"\(\s*(?P<x1>{_EXPR_ATOM})\s*(?<!\|)\|(?!\|)\s*(?P<y1>{_EXPR_ATOM})\s*\)\s*-\s*"
    rf"\(\s*(?P<x2>{_EXPR_ATOM})\s*(?<!&)&(?!&)\s*(?P<y2>{_EXPR_ATOM})\s*\)"
)

# 5. ~(~X | ~Y)  ->  (X & Y)
_MBA_DEMORGAN_AND_RE = re.compile(
    rf"~\s*\(\s*~\s*(?P<x>{_EXPR_ATOM})\s*(?<!\|)\|(?!\|)\s*~\s*(?P<y>{_EXPR_ATOM})\s*\)"
)

# 6. ~(~X & ~Y)  ->  (X | Y)
_MBA_DEMORGAN_OR_RE = re.compile(
    rf"~\s*\(\s*~\s*(?P<x>{_EXPR_ATOM})\s*(?<!&)&(?!&)\s*~\s*(?P<y>{_EXPR_ATOM})\s*\)"
)

# 7. (X ^ 0), (0 ^ X), (X + 0), (0 + X), (X | 0), (0 | X)  ->  X
_ZERO_LIT = r"(?:0x0+|0)(?![0-9a-fA-FxX.])"
_MBA_IDENT_ZERO_R_RE = re.compile(
    rf"\(\s*(?P<x>{_EXPR_ATOM})\s*(?:\^|\+|(?<!\|)\|(?!\|))\s*{_ZERO_LIT}\s*\)"
)
_MBA_IDENT_ZERO_L_RE = re.compile(
    rf"\(\s*{_ZERO_LIT}\s*(?:\^|\+|(?<!\|)\|(?!\|))\s*(?P<x>{_EXPR_ATOM})\s*\)"
)

# 8. (X ^ X)  ->  0
_MBA_SELF_XOR_RE = re.compile(
    rf"\(\s*(?P<x>{_EXPR_ATOM})\s*\^\s*(?P<y>{_EXPR_ATOM})\s*\)"
)

# Prefix check: do not drop outer parens belonging to `if (`, `while (`, or `func(`
_KEEP_PARENS_BEFORE_RE = re.compile(
    r"(?:[A-Za-z0-9_]$|\b(?:if|while|for|switch|catch|sizeof)\s+$)"
)
_REDUNDANT_DOUBLE_PAREN_RE = re.compile(r"\(\s*(\([^()]+\))\s*\)")


def _norm_expr(expr: str) -> str:
    return re.sub(r"\s+", "", expr.strip())


def _extract_pair(m: re.Match[str], *pairs: tuple[str, str]) -> tuple[str, str]:
    for a, b in pairs:
        va = m.group(a)
        vb = m.group(b)
        if va is not None and vb is not None:
            return va.strip(), vb.strip()
    return "", ""


def _simplify_code_segment(segment: str) -> tuple[str, int]:
    """Iteratively apply semantics-preserving MBA algebraic identities to a code segment."""
    total_count = 0
    text = segment

    for _ in range(20):
        pass_count = 0

        # Rule 1a/1b: (X ^ Y) + 2*(X & Y) / ((X & Y) << 1) -> (X + Y)
        for pat in (_MBA_ADD_XOR_AND_FWD_RE, _MBA_ADD_XOR_AND_REV_RE):
            def _sub_add_xor_and(m: re.Match[str]) -> str:
                nonlocal pass_count
                x1, y1 = m.group("x1").strip(), m.group("y1").strip()
                x2, y2 = _extract_pair(m, ("x2", "y2"), ("x3", "y3"), ("x4", "y4"), ("x5", "y5"))
                if {_norm_expr(x1), _norm_expr(y1)} == {_norm_expr(x2), _norm_expr(y2)}:
                    pass_count += 1
                    return f"({x1} + {y1})"
                return m.group(0)

            text = pat.sub(_sub_add_xor_and, text)

        # Rule 2a/2b: (X | Y) + (X & Y) -> (X + Y)
        for pat in (_MBA_ADD_OR_AND_FWD_RE, _MBA_ADD_OR_AND_REV_RE):
            def _sub_add_or_and(m: re.Match[str]) -> str:
                nonlocal pass_count
                x1, y1 = m.group("x1").strip(), m.group("y1").strip()
                x2, y2 = m.group("x2").strip(), m.group("y2").strip()
                if {_norm_expr(x1), _norm_expr(y1)} == {_norm_expr(x2), _norm_expr(y2)}:
                    pass_count += 1
                    return f"({x1} + {y1})"
                return m.group(0)

            text = pat.sub(_sub_add_or_and, text)

        # Rule 3: (X ^ Y) - 2*(~X & Y) / ((~X & Y) << 1) -> (X - Y)
        def _sub_xor_nand(m: re.Match[str]) -> str:
            nonlocal pass_count
            x1, y1 = m.group("x1").strip(), m.group("y1").strip()
            inner = next(
                (m.group(k) for k in ("inner1", "inner2", "inner3", "inner4") if m.group(k) is not None),
                None,
            )
            if inner is None:
                return m.group(0)
            im = _NEG_AND_INNER_RE.match(inner)
            if im is None:
                return m.group(0)
            nx, py = _extract_pair(im, ("nx1", "py1"), ("nx2", "py2"))
            if {_norm_expr(x1), _norm_expr(y1)} == {_norm_expr(nx), _norm_expr(py)}:
                pass_count += 1
                return f"({nx} - {py})"
            return m.group(0)

        text = _MBA_SUB_XOR_NAND_RE.sub(_sub_xor_nand, text)

        # Rule 4: (X | Y) - (X & Y) -> (X ^ Y)
        def _sub_or_minus_and(m: re.Match[str]) -> str:
            nonlocal pass_count
            x1, y1 = m.group("x1").strip(), m.group("y1").strip()
            x2, y2 = m.group("x2").strip(), m.group("y2").strip()
            if {_norm_expr(x1), _norm_expr(y1)} == {_norm_expr(x2), _norm_expr(y2)}:
                pass_count += 1
                return f"({x1} ^ {y1})"
            return m.group(0)

        text = _MBA_XOR_OR_SUB_AND_RE.sub(_sub_or_minus_and, text)

        # Rule 5: ~(~X | ~Y) -> (X & Y)
        def _sub_demorgan_and(m: re.Match[str]) -> str:
            nonlocal pass_count
            pass_count += 1
            return f"({m.group('x').strip()} & {m.group('y').strip()})"

        text = _MBA_DEMORGAN_AND_RE.sub(_sub_demorgan_and, text)

        # Rule 6: ~(~X & ~Y) -> (X | Y)
        def _sub_demorgan_or(m: re.Match[str]) -> str:
            nonlocal pass_count
            pass_count += 1
            return f"({m.group('x').strip()} | {m.group('y').strip()})"

        text = _MBA_DEMORGAN_OR_RE.sub(_sub_demorgan_or, text)

        # Rule 7: (X ^ 0), (X + 0), (X | 0) and reversed -> X (preserving call/if parens)
        for pat in (_MBA_IDENT_ZERO_R_RE, _MBA_IDENT_ZERO_L_RE):
            def _sub_ident_zero(m: re.Match[str]) -> str:
                nonlocal pass_count
                x = m.group("x").strip()
                prefix = m.string[: m.start()]
                pass_count += 1
                if _KEEP_PARENS_BEFORE_RE.search(prefix):
                    return f"({x})"
                return x

            text = pat.sub(_sub_ident_zero, text)

        # Rule 8: (X ^ X) -> 0 (preserving call/if parens)
        def _sub_self_xor(m: re.Match[str]) -> str:
            nonlocal pass_count
            x, y = m.group("x").strip(), m.group("y").strip()
            if _norm_expr(x) == _norm_expr(y):
                prefix = m.string[: m.start()]
                pass_count += 1
                if _KEEP_PARENS_BEFORE_RE.search(prefix):
                    return "(0)"
                return "0"
            return m.group(0)

        text = _MBA_SELF_XOR_RE.sub(_sub_self_xor, text)

        total_count += pass_count
        if pass_count == 0:
            break

        # Collapse redundant double parens introduced by nested rewrites, e.g. `((a & b))` -> `(a & b)`
        def _unwrap_double_paren(m: re.Match[str]) -> str:
            prefix = m.string[: m.start()]
            if _KEEP_PARENS_BEFORE_RE.search(prefix):
                return m.group(0)
            return m.group(1)

        text = _REDUNDANT_DOUBLE_PAREN_RE.sub(_unwrap_double_paren, text)

    return text, total_count


def simplify_mba_pseudocode(code: str) -> tuple[str, int]:
    """Simplify Mixed Boolean-Arithmetic (MBA) expressions in pseudocode.

    Returns `(simplified_code, replacement_count)`. Comments and string literals
    are preserved untouched.
    """
    if not code:
        return code, 0

    parts = _COMMENT_OR_STRING_RE.split(code)
    out_parts: list[str] = []
    total = 0
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            # Matched comment or string literal
            out_parts.append(part)
        else:
            simplified, count = _simplify_code_segment(part)
            out_parts.append(simplified)
            total += count
    return "".join(out_parts), total


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------


def deobfuscate_cfg(
    cfg: CfgResult,
    *,
    annotations: list[AnnotationRecord] | None = None,
    known_functions: list[FunctionInfo] | None = None,
    raw_disasm: str | None = None,
) -> DeobfCfgResult:
    """Run opaque predicate pruning, OLLVM CFF unflattening, dead-block pruning, and MBA simplification."""
    original_count = len(cfg.blocks)
    summary: list[str] = []
    removed_dead: list[int] = []

    # Step 1: Opaque predicate pruning
    work_cfg, opaque_hits = prune_opaque_predicates(cfg)
    if opaque_hits:
        summary.append(
            f"Pruned {len(opaque_hits)} opaque predicate(s): "
            + ", ".join(f"{h.block_hex} ({h.pattern})" for h in opaque_hits[:6])
        )
        work_cfg, dead_after_opaque = prune_unreachable_blocks(work_cfg)
        removed_dead.extend(dead_after_opaque)

    # Step 2: OLLVM CFF detection & unflattening
    work_cfg, dispatcher = detect_and_unflatten_cff(work_cfg)
    flattening_detected = dispatcher is not None
    if dispatcher is not None:
        summary.append(
            f"Unflattened OLLVM CFF dispatcher @ {dispatcher.dispatcher_hex} "
            f"(state={dispatcher.state_var}, {len(dispatcher.state_map)} states, "
            f"{len(dispatcher.recovered_edges)} recovered edges, "
            f"{len(dispatcher.dispatch_blocks)} dispatch blocks removed)"
        )

    # Step 3: Unreachable dead-block pruning (only when deobfuscation rewired the CFG)
    if opaque_hits or flattening_detected:
        work_cfg, dead_after_cff = prune_unreachable_blocks(work_cfg)
        removed_dead.extend(dead_after_cff)

    removed_dead = sorted(set(removed_dead))
    if removed_dead:
        summary.append(
            f"Removed {len(removed_dead)} unreachable dead block(s): "
            + ", ".join(f"0x{a:x}" for a in removed_dead[:8])
        )

    # Step 4: Lift cleaned CFG to structured pseudocode
    lifted = lift_cfg_to_pseudocode(
        work_cfg,
        annotations=annotations,
        known_functions=known_functions,
        raw_disasm=raw_disasm,
    )

    # Step 5: MBA algebraic simplification
    lifted_clean, mba_count = simplify_mba_pseudocode(lifted)
    if mba_count > 0:
        summary.append(f"Simplified {mba_count} MBA expression(s) in lifted pseudocode")

    if not summary:
        summary.append("No obfuscation patterns detected; CFG preserved intact")

    return DeobfCfgResult(
        function_name=cfg.name,
        function_addr=cfg.address,
        original_block_count=original_count,
        deobfuscated_block_count=len(work_cfg.blocks),
        flattening_detected=flattening_detected,
        dispatcher=dispatcher,
        opaque_predicates=opaque_hits,
        removed_dead_blocks=removed_dead,
        mba_simplifications=mba_count,
        deobfuscated_cfg=work_cfg,
        lifted_pseudocode=lifted_clean,
        summary=summary,
    )
