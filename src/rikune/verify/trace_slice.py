"""Execution-trace VM dispatcher detector and backward dependency trace slicer."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, Field

_IMM_RE = re.compile(r"^[+-]?(?:0x[0-9a-fA-F]+|\d+)$")
_TOKEN_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9._]*\b")
_MEM_BRACKET_RE = re.compile(r"\[([^\]]+)\]")
_RISCV_MEM_RE = re.compile(r"^\s*([+-]?(?:0x[0-9a-fA-F]+|\d+))?\s*\(\s*([a-zA-Z0-9]+)\s*\)\s*$")
_DISP_RE = re.compile(r"([+-])\s*(0x[0-9a-fA-F]+|\d+)")

# ---------------------------------------------------------------------------
# Register normalization tables
# ---------------------------------------------------------------------------

_X64_REG_ALIASES: dict[str, str] = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "rip": "rip", "eip": "rip",
}
for _i in range(8, 16):
    _X64_REG_ALIASES[f"r{_i}"] = f"r{_i}"
    _X64_REG_ALIASES[f"r{_i}d"] = f"r{_i}"
    _X64_REG_ALIASES[f"r{_i}w"] = f"r{_i}"
    _X64_REG_ALIASES[f"r{_i}b"] = f"r{_i}"
for _i in range(16):
    _X64_REG_ALIASES[f"xmm{_i}"] = f"xmm{_i}"
    _X64_REG_ALIASES[f"ymm{_i}"] = f"xmm{_i}"
    _X64_REG_ALIASES[f"zmm{_i}"] = f"xmm{_i}"

_X86_PARTIAL_REGS: frozenset[str] = frozenset(
    {
        "ax", "al", "ah",
        "bx", "bl", "bh",
        "cx", "cl", "ch",
        "dx", "dl", "dh",
        "si", "sil",
        "di", "dil",
        "bp", "bpl",
        "sp", "spl",
        *(f"r{i}w" for i in range(8, 16)),
        *(f"r{i}b" for i in range(8, 16)),
    }
)

_X86_32_REG_ALIASES: dict[str, str] = {
    "eax": "eax", "ax": "eax", "al": "eax", "ah": "eax",
    "ebx": "ebx", "bx": "ebx", "bl": "ebx", "bh": "ebx",
    "ecx": "ecx", "cx": "ecx", "cl": "ecx", "ch": "ecx",
    "edx": "edx", "dx": "edx", "dl": "edx", "dh": "edx",
    "esi": "esi", "si": "esi",
    "edi": "edi", "di": "edi",
    "ebp": "ebp", "bp": "ebp",
    "esp": "esp", "sp": "esp",
    "eip": "eip",
    **{f"xmm{i}": f"xmm{i}" for i in range(8)},
}

_ARM64_REG_ALIASES: dict[str, str] = {
    "sp": "sp",
    "wsp": "sp",
    "fp": "x29",
    "lr": "x30",
}
for _i in range(31):
    _ARM64_REG_ALIASES[f"x{_i}"] = f"x{_i}"
    _ARM64_REG_ALIASES[f"w{_i}"] = f"x{_i}"
for _i in range(32):
    for _p in ("v", "q", "d", "s", "h", "b"):
        _ARM64_REG_ALIASES[f"{_p}{_i}"] = f"v{_i}"

_ARM64_ZERO_REGS: frozenset[str] = frozenset({"xzr", "wzr"})

_RISCV_ABI_NAMES: tuple[str, ...] = (
    "zero", "ra", "sp", "gp", "tp",
    "t0", "t1", "t2",
    "s0", "s1",
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
    "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
    "t3", "t4", "t5", "t6",
)
_RISCV_REG_ALIASES: dict[str, str] = {"fp": "s0"}
for _idx, _name in enumerate(_RISCV_ABI_NAMES):
    if _name == "zero":
        continue
    _RISCV_REG_ALIASES[_name] = _name
    _RISCV_REG_ALIASES[f"x{_idx}"] = _name

_RISCV_ZERO_REGS: frozenset[str] = frozenset({"zero", "x0"})

# ---------------------------------------------------------------------------
# Instruction classification tables
# ---------------------------------------------------------------------------

_X86_PURE_WRITE_MNEMS: frozenset[str] = frozenset(
    {
        "mov", "movzx", "movsx", "movsxd", "movabs", "movq", "movd",
        "movaps", "movups", "movdqa", "movdqu", "movss", "movsd",
        "lea", "popcnt", "lzcnt", "tzcnt", "bsf", "bsr",
        "sete", "setne", "setz", "setnz", "setg", "setge", "setl", "setle",
        "seta", "setae", "setb", "setbe", "sets", "setns", "seto", "setno",
    }
)
_X86_RMW_MNEMS: frozenset[str] = frozenset(
    {
        "add", "sub", "adc", "sbb", "xor", "and", "or",
        "shl", "shr", "sal", "sar", "rol", "ror", "rcl", "rcr",
        "imul", "xadd", "bts", "btr", "btc",
        "cmove", "cmovne", "cmovz", "cmovnz", "cmovg", "cmovge",
        "cmovl", "cmovle", "cmova", "cmovae", "cmovb", "cmovbe",
        "cmovs", "cmovns", "cmovo", "cmovno",
        "pxor", "pand", "por", "paddb", "paddw", "paddd", "paddq",
        "psubb", "psubw", "psubd", "psubq", "xorps", "xorpd",
    }
)
_X86_UNARY_RMW_MNEMS: frozenset[str] = frozenset({"inc", "dec", "neg", "not", "bswap"})
_X86_NO_WRITE_MNEMS: frozenset[str] = frozenset(
    {
        "cmp", "test", "nop", "endbr64", "endbr32", "pause", "ud2", "hlt",
        "jmp", "jmpq", "ret", "retq", "retn", "call", "callq",
        "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
        "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno", "jp", "jnp",
        "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne",
    }
)

_ARM64_LOAD_MNEMS: frozenset[str] = frozenset(
    {"ldr", "ldrb", "ldrh", "ldrsw", "ldrsh", "ldrsb", "ldur", "ldurb", "ldurh", "ldp", "ldxr", "ldar"}
)
_ARM64_STORE_MNEMS: frozenset[str] = frozenset(
    {"str", "strb", "strh", "stur", "sturb", "sturh", "stp", "stxr", "stlr"}
)
_ARM64_NO_WRITE_MNEMS: frozenset[str] = frozenset(
    {
        "b", "bl", "br", "blr", "braa", "braaz", "brab", "brabz",
        "blraa", "blraaz", "blrab", "blrabz", "ret", "retaa", "retab",
        "cbz", "cbnz", "tbz", "tbnz", "cmp", "cmn", "tst", "nop", "svc",
    }
)

_RISCV_LOAD_MNEMS: frozenset[str] = frozenset({"lb", "lh", "lw", "ld", "lbu", "lhu", "lwu"})
_RISCV_STORE_MNEMS: frozenset[str] = frozenset({"sb", "sh", "sw", "sd"})
_RISCV_NO_WRITE_MNEMS: frozenset[str] = frozenset(
    {
        "beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez",
        "bltz", "bgez", "bgtz", "blez", "j", "jr", "ret", "nop", "ecall", "ebreak",
    }
)

_SEMANTIC_CORE_MNEMS: frozenset[str] = frozenset(
    {
        "xor", "xori", "eor", "pxor", "xorps", "xorpd",
        "add", "addi", "addw", "addiw", "adds", "adc",
        "sub", "subw", "subs", "sbb",
        "and", "andi", "ands", "bic", "or", "ori", "orr", "orn", "eon",
        "shl", "shr", "sal", "sar", "rol", "ror", "lsl", "lsr", "asr",
        "sll", "slli", "srl", "srli", "sra", "srai",
        "mul", "imul", "madd", "msub", "div", "idiv", "udiv", "sdiv",
        "not", "neg", "mvn", "bswap", "rbit", "rev", "lea", "inc", "dec",
    }
)


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class TraceStep(BaseModel):
    """Single executed instruction in an emulation trace."""

    step_index: int = 0
    address: int
    mnemonic: str
    op_str: str = ""
    size: int = 0
    registers: dict[str, int] = Field(default_factory=dict)
    mem_read_addr: int | None = None
    mem_write_addr: int | None = None


class VmDispatcherCandidate(BaseModel):
    """Detected indirect-branch VM bytecode dispatcher site."""

    address: int
    address_hex: str
    hit_count: int
    distinct_targets: int
    indirect_mnemonic: str
    sample_targets: list[str]


class SlicedTraceStep(BaseModel):
    """Instruction retained by backward dependency slicing."""

    step_index: int
    address: int
    address_hex: str
    mnemonic: str
    op_str: str
    regs_written: list[str]
    regs_read: list[str]


class TraceSliceReport(BaseModel):
    """Combined VM dispatcher analysis and backward dependency trace slice."""

    total_steps: int
    sliced_steps: int
    reduction_ratio: float
    target_register: str
    vm_detected: bool
    vm_dispatchers: list[VmDispatcherCandidate]
    hot_handlers: list[dict[str, Any]]
    sliced_instructions: list[SlicedTraceStep]
    semantic_summary: list[str]


# ---------------------------------------------------------------------------
# Architecture & operand helpers
# ---------------------------------------------------------------------------


def _arch_family(arch: str) -> str:
    a = arch.lower().strip()
    if a in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if a in ("x86", "i386", "ia32"):
        return "x86"
    if a in ("arm64", "aarch64"):
        return "arm64"
    if a in ("riscv", "riscv64", "riscv32", "rv64", "rv32"):
        return "riscv"
    if a in ("mips", "mips32", "mips64"):
        return "mips"
    return "x86_64"


def normalize_reg(reg: str, arch: str = "x86_64") -> str | None:
    """Normalize a register name (including sub-registers) to its canonical name."""
    tok = reg.strip().lower().lstrip("$%")
    if not tok:
        return None
    family = _arch_family(arch)
    if family == "x86_64":
        return _X64_REG_ALIASES.get(tok)
    if family == "x86":
        return _X86_32_REG_ALIASES.get(tok)
    if family == "arm64":
        if tok in _ARM64_ZERO_REGS:
            return None
        return _ARM64_REG_ALIASES.get(tok)
    if family == "riscv":
        if tok in _RISCV_ZERO_REGS:
            return None
        return _RISCV_REG_ALIASES.get(tok)
    return tok


def _split_operands(op_str: str) -> list[str]:
    """Split comma-separated assembly operands while respecting [...] brackets."""
    s = op_str.strip()
    if not s:
        return []
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in s:
        if ch in "[({":
            depth += 1
            cur.append(ch)
        elif ch in "])}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_regs(expr: str, family: str) -> set[str]:
    """Extract all normalized general/vector registers referenced in an operand expression."""
    regs: set[str] = set()
    for match in _TOKEN_RE.finditer(expr):
        raw = match.group(0).lower()
        if raw.startswith("0x"):
            continue
        norm = normalize_reg(raw, family)
        if norm is not None:
            regs.add(norm)
    return regs


def _is_mem_operand(op: str, family: str) -> bool:
    if "[" in op and "]" in op:
        return True
    return family == "riscv" and _RISCV_MEM_RE.match(op) is not None


def _is_indirect_branch(mnemonic: str, op_str: str, family: str) -> bool:
    mnem = mnemonic.strip().lower()
    ops = op_str.strip().lower()
    if family in ("x86_64", "x86"):
        if mnem not in ("jmp", "jmpq") or not ops:
            return False
        return not _IMM_RE.match(ops)
    if family == "arm64":
        return mnem in ("br", "braa", "braaz", "brab", "brabz")
    if family in ("riscv", "mips"):
        if mnem == "jr":
            return ops not in ("ra", "$ra", "x1")
        if mnem == "jalr":
            parts = _split_operands(ops)
            # Exclude canonical function return: jalr zero, ra, 0 / jalr x0, x1, 0
            return not (
                len(parts) >= 2 and parts[0] in ("zero", "x0") and parts[1] in ("ra", "x1")
            )
    return False


def _canonical_mem_expr(op: str, family: str, reg_gen: dict[str, int]) -> tuple[Any, ...] | None:
    """Build a generation-tagged symbolic memory key for a memory operand."""
    if family == "riscv":
        m = _RISCV_MEM_RE.match(op)
        if not m:
            return None
        disp_str, base_raw = m.group(1), m.group(2)
        base = normalize_reg(base_raw, family)
        disp = int(disp_str, 0) if disp_str else 0
        if base is None:
            return ("sym_abs", disp)
        return ("sym_rv", (base, reg_gen[base]), disp)

    m_br = _MEM_BRACKET_RE.search(op)
    if not m_br:
        return None
    inner = m_br.group(1).strip().lower()
    regs = sorted(_extract_regs(inner, family))
    disp = 0
    if not regs and _IMM_RE.match(inner):
        return ("sym_abs", int(inner, 0))
    for sign, num_s in _DISP_RE.findall(inner):
        val = int(num_s, 0)
        disp += val if sign == "+" else -val
    reg_tags = tuple((r, reg_gen[r]) for r in regs)
    compact = re.sub(r"\s+", "", inner)
    return ("sym_mem", reg_tags, disp, compact)


def _eval_concrete_mem_addr(op: str, family: str, regs_state: dict[str, int]) -> int | None:
    """Attempt concrete evaluation of simple [reg +/- disp] or imm(reg) when regs are available."""
    if not regs_state:
        return None
    norm_state: dict[str, int] = {}
    for k, v in regs_state.items():
        nk = normalize_reg(k, family)
        if nk is not None:
            norm_state[nk] = int(v)

    if family == "riscv":
        m = _RISCV_MEM_RE.match(op)
        if not m:
            return None
        disp = int(m.group(1), 0) if m.group(1) else 0
        base = normalize_reg(m.group(2), family)
        if base is not None and base in norm_state:
            return norm_state[base] + disp
        return None

    m_br = _MEM_BRACKET_RE.search(op)
    if not m_br:
        return None
    inner = m_br.group(1).strip().lower()
    if _IMM_RE.match(inner):
        return int(inner, 0)
    # Match simple [reg] or [reg + disp] or [reg - disp]
    m_simple = re.fullmatch(
        r"([a-z][a-z0-9]*)\s*(?:([+-])\s*(0x[0-9a-f]+|\d+))?", inner
    )
    if m_simple:
        base = normalize_reg(m_simple.group(1), family)
        if base is not None and base in norm_state:
            disp = 0
            if m_simple.group(2) and m_simple.group(3):
                val = int(m_simple.group(3), 0)
                disp = val if m_simple.group(2) == "+" else -val
            return norm_state[base] + disp
    return None


class _ParsedStep:
    __slots__ = (
        "step_index",
        "step",
        "writes",
        "reads",
        "partial_writes",
        "mem_read_key",
        "mem_write_key",
    )

    def __init__(
        self,
        step_index: int,
        step: TraceStep,
        writes: set[str],
        reads: set[str],
        partial_writes: set[str],
        mem_read_key: Any | None,
        mem_write_key: Any | None,
    ) -> None:
        self.step_index = step_index
        self.step = step
        self.writes = writes
        self.reads = reads
        self.partial_writes = partial_writes
        self.mem_read_key = mem_read_key
        self.mem_write_key = mem_write_key


def _parse_x86_step(
    mnem: str,
    ops: list[str],
    family: str,
) -> tuple[set[str], set[str], set[str], str | None, str | None, bool, bool]:
    """Return (writes, reads, partial_writes, mem_read_op, mem_write_op, is_push, is_pop)."""
    writes: set[str] = set()
    reads: set[str] = set()
    partial_writes: set[str] = set()
    mem_read_op: str | None = None
    mem_write_op: str | None = None

    if mnem in _X86_NO_WRITE_MNEMS or mnem.startswith("j"):
        return writes, reads, partial_writes, None, None, False, False

    if mnem in ("push", "pushq", "pushl"):
        if ops:
            if _is_mem_operand(ops[0], family):
                mem_read_op = ops[0]
            reads |= _extract_regs(ops[0], family)
        return writes, reads, partial_writes, mem_read_op, None, True, False

    if mnem in ("pop", "popq", "popl"):
        if ops:
            if _is_mem_operand(ops[0], family):
                mem_write_op = ops[0]
                reads |= _extract_regs(ops[0], family)
            else:
                dst = normalize_reg(ops[0], family)
                if dst:
                    writes.add(dst)
        return writes, reads, partial_writes, None, mem_write_op, False, True

    if mnem in ("cdqe", "cwde", "cbw"):
        acc = "rax" if family == "x86_64" else "eax"
        return {acc}, {acc}, set(), None, None, False, False

    if mnem in ("cdq", "cqo", "cwd"):
        acc = "rax" if family == "x86_64" else "eax"
        hi = "rdx" if family == "x86_64" else "edx"
        return {hi}, {acc}, set(), None, None, False, False

    if mnem in ("mul", "div", "idiv") or (mnem == "imul" and len(ops) == 1):
        acc = "rax" if family == "x86_64" else "eax"
        hi = "rdx" if family == "x86_64" else "edx"
        writes = {acc, hi}
        reads = {acc} | ({hi} if mnem in ("div", "idiv") else set())
        if ops:
            reads |= _extract_regs(ops[0], family)
            if _is_mem_operand(ops[0], family):
                mem_read_op = ops[0]
        return writes, reads, partial_writes, mem_read_op, None, False, False

    if mnem == "xchg" and len(ops) == 2:
        for op in ops:
            if _is_mem_operand(op, family):
                reads |= _extract_regs(op, family)
                mem_read_op = op
                mem_write_op = op
            else:
                r = normalize_reg(op, family)
                if r:
                    writes.add(r)
                    reads.add(r)
        return writes, reads, partial_writes, mem_read_op, mem_write_op, False, False

    if mnem in _X86_UNARY_RMW_MNEMS and ops:
        op0 = ops[0]
        if _is_mem_operand(op0, family):
            reads |= _extract_regs(op0, family)
            mem_read_op = op0
            mem_write_op = op0
        else:
            r = normalize_reg(op0, family)
            if r:
                writes.add(r)
                reads.add(r)
        return writes, reads, partial_writes, mem_read_op, mem_write_op, False, False

    if mnem == "imul" and len(ops) == 3:
        dst = normalize_reg(ops[0], family)
        if dst:
            writes.add(dst)
        reads |= _extract_regs(ops[1], family) | _extract_regs(ops[2], family)
        if _is_mem_operand(ops[1], family):
            mem_read_op = ops[1]
        return writes, reads, partial_writes, mem_read_op, None, False, False

    if mnem in ("shld", "shrd") and len(ops) == 3:
        dst = normalize_reg(ops[0], family)
        if dst:
            writes.add(dst)
            reads.add(dst)
        reads |= _extract_regs(ops[1], family) | _extract_regs(ops[2], family)
        return writes, reads, partial_writes, None, None, False, False

    if mnem in _X86_PURE_WRITE_MNEMS and ops:
        op0 = ops[0]
        raw0 = op0.strip().lower()
        if _is_mem_operand(op0, family):
            mem_write_op = op0
            reads |= _extract_regs(op0, family)
        else:
            dst = normalize_reg(op0, family)
            if dst:
                writes.add(dst)
                if raw0 in _X86_PARTIAL_REGS:
                    partial_writes.add(dst)
                    reads.add(dst)
        for src in ops[1:]:
            reads |= _extract_regs(src, family)
            if mnem != "lea" and _is_mem_operand(src, family):
                mem_read_op = src
        return writes, reads, partial_writes, mem_read_op, mem_write_op, False, False

    if mnem in _X86_RMW_MNEMS and len(ops) >= 2:
        op0, op1 = ops[0], ops[1]
        raw0, raw1 = op0.strip().lower(), op1.strip().lower()
        # Zeroing idiom: xor reg, reg / sub reg, reg (for full 32/64-bit register)
        if (
            mnem in ("xor", "sub", "pxor", "xorps", "xorpd")
            and not _is_mem_operand(op0, family)
            and not _is_mem_operand(op1, family)
            and raw0 == raw1
            and raw0 not in _X86_PARTIAL_REGS
        ):
            dst = normalize_reg(op0, family)
            if dst:
                writes.add(dst)
            return writes, set(), set(), None, None, False, False

        if _is_mem_operand(op0, family):
            mem_write_op = op0
            mem_read_op = op0
            reads |= _extract_regs(op0, family)
        else:
            dst = normalize_reg(op0, family)
            if dst:
                writes.add(dst)
                reads.add(dst)
        for src in ops[1:]:
            reads |= _extract_regs(src, family)
            if _is_mem_operand(src, family):
                mem_read_op = src
        return writes, reads, partial_writes, mem_read_op, mem_write_op, False, False

    # Generic 2-op fallback: assume op0 written+read, op1.. read
    if ops:
        op0 = ops[0]
        if _is_mem_operand(op0, family):
            mem_write_op = op0
            reads |= _extract_regs(op0, family)
        else:
            dst = normalize_reg(op0, family)
            if dst:
                writes.add(dst)
        for src in ops[1:]:
            reads |= _extract_regs(src, family)
            if _is_mem_operand(src, family):
                mem_read_op = src
    return writes, reads, partial_writes, mem_read_op, mem_write_op, False, False


def _parse_arm64_step(
    mnem: str,
    ops: list[str],
) -> tuple[set[str], set[str], set[str], str | None, str | None]:
    writes: set[str] = set()
    reads: set[str] = set()
    partial_writes: set[str] = set()
    mem_read_op: str | None = None
    mem_write_op: str | None = None

    if mnem in _ARM64_NO_WRITE_MNEMS or mnem.startswith("b."):
        return writes, reads, partial_writes, None, None

    if mnem in _ARM64_STORE_MNEMS:
        mem_ops = [op for op in ops if _is_mem_operand(op, "arm64")]
        if mem_ops:
            mem_write_op = mem_ops[0]
        for op in ops:
            reads |= _extract_regs(op, "arm64")
        return writes, reads, partial_writes, None, mem_write_op

    if mnem in _ARM64_LOAD_MNEMS:
        mem_idx = next((i for i, op in enumerate(ops) if _is_mem_operand(op, "arm64")), len(ops))
        for dst_op in ops[:mem_idx]:
            r = normalize_reg(dst_op, "arm64")
            if r:
                writes.add(r)
        for addr_op in ops[mem_idx:]:
            reads |= _extract_regs(addr_op, "arm64")
            if _is_mem_operand(addr_op, "arm64"):
                mem_read_op = addr_op
        return writes, reads, partial_writes, mem_read_op, None

    if ops:
        dst = normalize_reg(ops[0], "arm64")
        if dst:
            writes.add(dst)
            if mnem == "movk":
                partial_writes.add(dst)
                reads.add(dst)
        for src in ops[1:]:
            reads |= _extract_regs(src, "arm64")
    return writes, reads, partial_writes, mem_read_op, mem_write_op


def _parse_riscv_step(
    mnem: str,
    ops: list[str],
) -> tuple[set[str], set[str], set[str], str | None, str | None]:
    writes: set[str] = set()
    reads: set[str] = set()
    mem_read_op: str | None = None
    mem_write_op: str | None = None

    if mnem in _RISCV_NO_WRITE_MNEMS:
        return writes, reads, set(), None, None

    if mnem in _RISCV_STORE_MNEMS:
        for op in ops:
            reads |= _extract_regs(op, "riscv")
            if _is_mem_operand(op, "riscv"):
                mem_write_op = op
        return writes, reads, set(), None, mem_write_op

    if mnem in _RISCV_LOAD_MNEMS and ops:
        dst = normalize_reg(ops[0], "riscv")
        if dst:
            writes.add(dst)
        for src in ops[1:]:
            reads |= _extract_regs(src, "riscv")
            if _is_mem_operand(src, "riscv"):
                mem_read_op = src
        return writes, reads, set(), mem_read_op, None

    if ops:
        dst = normalize_reg(ops[0], "riscv")
        if dst:
            writes.add(dst)
        for src in ops[1:]:
            reads |= _extract_regs(src, "riscv")
    return writes, reads, set(), mem_read_op, mem_write_op


def _annotate_steps(steps: Sequence[TraceStep], family: str) -> list[_ParsedStep]:
    """Forward pass annotating register reads/writes and memory/stack keys."""
    annotated: list[_ParsedStep] = []
    reg_gen: dict[str, int] = defaultdict(int)
    stack_depth = 0

    for idx, step in enumerate(steps):
        mnem = step.mnemonic.strip().lower()
        ops = _split_operands(step.op_str)
        is_push = False
        is_pop = False

        if family in ("x86_64", "x86"):
            writes, reads, partial, mem_r_op, mem_w_op, is_push, is_pop = _parse_x86_step(
                mnem, ops, family
            )
        elif family == "arm64":
            writes, reads, partial, mem_r_op, mem_w_op = _parse_arm64_step(mnem, ops)
        elif family == "riscv":
            writes, reads, partial, mem_r_op, mem_w_op = _parse_riscv_step(mnem, ops)
        else:
            writes, reads, partial, mem_r_op, mem_w_op, is_push, is_pop = _parse_x86_step(
                mnem, ops, family
            )

        mem_read_key: Any | None = None
        mem_write_key: Any | None = None

        if is_push:
            stack_depth += 1
            if step.mem_write_addr is not None:
                mem_write_key = ("addr", step.mem_write_addr)
            else:
                mem_write_key = ("stack", stack_depth)
        elif is_pop:
            if step.mem_read_addr is not None:
                mem_read_key = ("addr", step.mem_read_addr)
            else:
                mem_read_key = ("stack", stack_depth)
            stack_depth -= 1

        if mem_read_key is None:
            if step.mem_read_addr is not None:
                mem_read_key = ("addr", step.mem_read_addr)
            elif mem_r_op is not None:
                concrete = _eval_concrete_mem_addr(mem_r_op, family, step.registers)
                mem_read_key = (
                    ("addr", concrete)
                    if concrete is not None
                    else _canonical_mem_expr(mem_r_op, family, reg_gen)
                )

        if mem_write_key is None:
            if step.mem_write_addr is not None:
                mem_write_key = ("addr", step.mem_write_addr)
            elif mem_w_op is not None:
                concrete = _eval_concrete_mem_addr(mem_w_op, family, step.registers)
                mem_write_key = (
                    ("addr", concrete)
                    if concrete is not None
                    else _canonical_mem_expr(mem_w_op, family, reg_gen)
                )

        annotated.append(
            _ParsedStep(
                step_index=idx,
                step=step,
                writes=writes,
                reads=reads,
                partial_writes=partial,
                mem_read_key=mem_read_key,
                mem_write_key=mem_write_key,
            )
        )

        # Advance register generations after recording reads/memory keys of this instruction.
        for w in writes:
            reg_gen[w] += 1

    return annotated


def _detect_vm_dispatchers(
    steps: Sequence[TraceStep],
    family: str,
) -> tuple[list[VmDispatcherCandidate], list[dict[str, Any]]]:
    """Identify indirect branch sites acting as VM bytecode dispatchers and hot handlers."""
    branch_targets: dict[int, Counter[int]] = defaultdict(Counter)
    branch_mnemonics: dict[int, str] = {}

    for i in range(len(steps) - 1):
        step = steps[i]
        if _is_indirect_branch(step.mnemonic, step.op_str, family):
            next_addr = steps[i + 1].address
            branch_targets[step.address][next_addr] += 1
            branch_mnemonics[step.address] = step.mnemonic.strip().lower()

    dispatchers: list[VmDispatcherCandidate] = []
    handler_hits: Counter[int] = Counter()

    for addr, target_counter in branch_targets.items():
        hit_count = sum(target_counter.values())
        distinct = len(target_counter)
        if hit_count >= 3 and distinct >= 2:
            sample = [hex(t) for t, _ in target_counter.most_common(10)]
            dispatchers.append(
                VmDispatcherCandidate(
                    address=addr,
                    address_hex=hex(addr),
                    hit_count=hit_count,
                    distinct_targets=distinct,
                    indirect_mnemonic=branch_mnemonics[addr],
                    sample_targets=sample,
                )
            )
            handler_hits.update(target_counter)

    dispatchers.sort(key=lambda d: (-d.hit_count, -d.distinct_targets, d.address))

    # Fallback: if no dispatcher met the threshold, still report any indirect targets seen.
    if not handler_hits and branch_targets:
        for target_counter in branch_targets.values():
            handler_hits.update(target_counter)

    hot_handlers = [
        {"address": addr, "address_hex": hex(addr), "hits": count}
        for addr, count in sorted(handler_hits.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
    ]
    return dispatchers, hot_handlers


def _build_semantic_summary(
    sliced: list[SlicedTraceStep],
    *,
    total_steps: int,
    reduction_ratio: float,
    target_reg: str,
    vm_detected: bool,
) -> list[str]:
    summary: list[str] = []
    pct = reduction_ratio * 100.0
    vm_tag = " (VM dispatcher detected)" if vm_detected else ""
    summary.append(
        f"Reduced {total_steps} steps to {len(sliced)} dependency steps "
        f"({pct:.1f}% reduction) for target '{target_reg}'{vm_tag}"
    )

    core_ops = [
        item for item in sliced if item.mnemonic.strip().lower() in _SEMANTIC_CORE_MNEMS
    ]
    if core_ops:
        op_counts = Counter(item.mnemonic.strip().lower() for item in core_ops)
        counts_str = ", ".join(f"{m} x{c}" for m, c in op_counts.most_common(8))
        summary.append(f"Core semantic operations: {counts_str}")
        for item in core_ops[:24]:
            op_part = f" {item.op_str}" if item.op_str else ""
            summary.append(f"{item.address_hex}: {item.mnemonic}{op_part}")
    return summary


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------


def analyze_and_slice_trace(
    steps: list[TraceStep],
    *,
    target_reg: str = "rax",
    arch: str = "x86_64",
    max_sliced: int = 200,
) -> TraceSliceReport:
    """Detect VM dispatchers and backward-slice a trace to instructions computing `target_reg`."""
    family = _arch_family(arch)
    norm_target = normalize_reg(target_reg, family) or target_reg.strip().lower()
    total_steps = len(steps)

    if total_steps == 0:
        return TraceSliceReport(
            total_steps=0,
            sliced_steps=0,
            reduction_ratio=0.0,
            target_register=norm_target,
            vm_detected=False,
            vm_dispatchers=[],
            hot_handlers=[],
            sliced_instructions=[],
            semantic_summary=[],
        )

    dispatchers, hot_handlers = _detect_vm_dispatchers(steps, family)
    annotated = _annotate_steps(steps, family)

    # Locate the last write to target_reg so trailing teardown is skipped immediately.
    last_write_idx = -1
    for i in range(len(annotated) - 1, -1, -1):
        if norm_target in annotated[i].writes:
            last_write_idx = i
            break

    needed_regs: set[str] = {norm_target}
    needed_mem: set[Any] = set()
    kept_rev: list[SlicedTraceStep] = []

    if last_write_idx >= 0:
        for i in range(last_write_idx, -1, -1):
            parsed = annotated[i]
            reg_hit = bool(parsed.writes & needed_regs)
            mem_hit = parsed.mem_write_key is not None and parsed.mem_write_key in needed_mem

            if not reg_hit and not mem_hit:
                continue

            kept_rev.append(
                SlicedTraceStep(
                    step_index=parsed.step_index,
                    address=parsed.step.address,
                    address_hex=hex(parsed.step.address),
                    mnemonic=parsed.step.mnemonic,
                    op_str=parsed.step.op_str,
                    regs_written=sorted(parsed.writes),
                    regs_read=sorted(parsed.reads),
                )
            )

            # Kill fully overwritten registers before adding source reads.
            for w in parsed.writes:
                if w not in parsed.partial_writes:
                    needed_regs.discard(w)
            needed_regs.update(parsed.reads)

            if mem_hit and parsed.mem_write_key is not None:
                needed_mem.discard(parsed.mem_write_key)
            if parsed.mem_read_key is not None:
                needed_mem.add(parsed.mem_read_key)

            if not needed_regs and not needed_mem:
                break

    kept = list(reversed(kept_rev))
    if max_sliced >= 0 and len(kept) > max_sliced:
        kept = kept[-max_sliced:] if max_sliced > 0 else []

    sliced_steps = len(kept)
    reduction_ratio = round(1.0 - (sliced_steps / max(1, total_steps)), 6)
    vm_detected = len(dispatchers) > 0
    semantic_summary = _build_semantic_summary(
        kept,
        total_steps=total_steps,
        reduction_ratio=reduction_ratio,
        target_reg=norm_target,
        vm_detected=vm_detected,
    )

    return TraceSliceReport(
        total_steps=total_steps,
        sliced_steps=sliced_steps,
        reduction_ratio=reduction_ratio,
        target_register=norm_target,
        vm_detected=vm_detected,
        vm_dispatchers=dispatchers,
        hot_handlers=hot_handlers,
        sliced_instructions=kept,
        semantic_summary=semantic_summary,
    )
