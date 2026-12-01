"""Zero-dependency structured control-flow lifter for Rikune CFG results."""

from __future__ import annotations

import re
from collections import defaultdict

from pydantic import BaseModel, Field

from rikune.core.models import AnnotationRecord, BasicBlock, CfgResult, FunctionInfo

# ---------------------------------------------------------------------------
# Instruction parsing & architecture tables
# ---------------------------------------------------------------------------

_ADDR_PREFIX_RE = re.compile(r"^(?:0x([0-9a-fA-F]+)\s*[:\s]+|([0-9a-fA-F]{6,16})\s+)")
_HEX_TOKEN_RE = re.compile(r"^-?#?0x([0-9a-fA-F]+)$")
_SYM_ADDR_RE = re.compile(r"^(?:sub_|fcn\.|FUN_|loc_|bb_)([0-9a-fA-F]+)$")
_QUOTED_STR_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')
_RIZIN_STR_RE = re.compile(r"\bstr\.([A-Za-z0-9_.\-]+)")
_COMMENT_SYM_RE = re.compile(r"\b((?:sym\.imp\.|sym\.|imp\.|plt\.)?[A-Za-z_][A-Za-z0-9_.$@]*)\b")
_IMM_CONST_RE = re.compile(r"(?<![A-Za-z0-9_])(-?0x[0-9a-fA-F]+)(?![A-Za-z0-9_])")

_CALL_MNEMONICS = frozenset({"call", "callq", "bl", "blr", "jal", "jalr", "blx"})
_UNCOND_JMP_MNEMONICS = frozenset({"jmp", "jmpq", "b", "br", "j"})
_RET_MNEMONICS = frozenset({"ret", "retq", "retn", "iret", "iretq", "bx", "retaa", "retab"})

# Conditional branch mnemonic -> (operator_for_cmp, operator_for_zero_test, is_unsigned)
_COND_BRANCH_OPS: dict[str, tuple[str, str, bool]] = {
    # x86 / x86-64
    "je": ("==", "== 0", False),
    "jz": ("==", "== 0", False),
    "jne": ("!=", "!= 0", False),
    "jnz": ("!=", "!= 0", False),
    "jg": (">", "> 0", False),
    "jnle": (">", "> 0", False),
    "jge": (">=", ">= 0", False),
    "jnl": (">=", ">= 0", False),
    "jl": ("<", "< 0", False),
    "jnge": ("<", "< 0", False),
    "jle": ("<=", "<= 0", False),
    "jng": ("<=", "<= 0", False),
    "ja": (">", "!= 0", True),
    "jnbe": (">", "!= 0", True),
    "jae": (">=", ">= 0", True),
    "jnb": (">=", ">= 0", True),
    "jnc": (">=", ">= 0", True),
    "jb": ("<", "< 0", True),
    "jnae": ("<", "< 0", True),
    "jc": ("<", "< 0", True),
    "jbe": ("<=", "== 0", True),
    "jna": ("<=", "== 0", True),
    "js": ("<", "< 0", False),
    "jns": (">=", ">= 0", False),
    "jo": ("overflow", "overflow", False),
    "jno": ("!overflow", "!overflow", False),
    # ARM64 / ARM
    "b.eq": ("==", "== 0", False),
    "beq": ("==", "== 0", False),
    "b.ne": ("!=", "!= 0", False),
    "bne": ("!=", "!= 0", False),
    "b.gt": (">", "> 0", False),
    "bgt": (">", "> 0", False),
    "b.ge": (">=", ">= 0", False),
    "bge": (">=", ">= 0", False),
    "b.lt": ("<", "< 0", False),
    "blt": ("<", "< 0", False),
    "b.le": ("<=", "<= 0", False),
    "ble": ("<=", "<= 0", False),
    "b.hi": (">", "!= 0", True),
    "bhi": (">", "!= 0", True),
    "b.hs": (">=", ">= 0", True),
    "b.cs": (">=", ">= 0", True),
    "bhs": (">=", ">= 0", True),
    "b.lo": ("<", "< 0", True),
    "b.cc": ("<", "< 0", True),
    "blo": ("<", "< 0", True),
    "b.ls": ("<=", "== 0", True),
    "bls": ("<=", "== 0", True),
    "b.mi": ("<", "< 0", False),
    "bmi": ("<", "< 0", False),
    "b.pl": (">=", ">= 0", False),
    "bpl": (">=", ">= 0", False),
}

# Register normalization to canonical base name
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
    "r0": "r0", "r1": "r1", "r2": "r2", "r3": "r3",
    "r4": "r4", "r5": "r5", "r6": "r6", "r7": "r7",
}

_SYSV_ARG_ORDER = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_WIN64_ARG_ORDER = ("rcx", "rdx", "r8", "r9")
_ARM64_ARG_ORDER = ("x0", "x1", "x2", "x3", "x4", "x5")
_ARM32_ARG_ORDER = ("r0", "r1", "r2", "r3")
_RET_REGS = frozenset({"rax", "eax", "ax", "al", "x0", "w0", "r0"})
_STACK_BASE_REGS = frozenset({"rbp", "ebp", "rsp", "esp", "sp", "x29", "fp"})
_PC_BASE_REGS = frozenset({"rip", "eip", "pc"})
_ZERO_REGS = frozenset({"xzr", "wzr"})

_ABI_PARAM_MAPS: dict[str, dict[str, str]] = {
    "sysv": {"rdi": "arg1", "rsi": "arg2", "rdx": "arg3", "rcx": "arg4", "r8": "arg5", "r9": "arg6"},
    "win64": {"rcx": "arg1", "rdx": "arg2", "r8": "arg3", "r9": "arg4"},
    "arm64": {"x0": "arg1", "x1": "arg2", "x2": "arg3", "x3": "arg4"},
    "arm32": {"r0": "arg1", "r1": "arg2", "r2": "arg3", "r3": "arg4"},
}

_CALLER_SAVED_X86 = frozenset({"rax", "rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11"})
_CALLER_SAVED_ARM64 = frozenset({f"x{i}" for i in range(19)})
_CALLER_SAVED_ARM32 = frozenset({"r0", "r1", "r2", "r3"})

_BINOP_MNEMS: dict[str, str] = {
    "add": "+",
    "sub": "-",
    "xor": "^",
    "eor": "^",
    "and": "&",
    "or": "|",
    "orr": "|",
    "shl": "<<",
    "sal": "<<",
    "lsl": "<<",
    "shr": ">>",
    "sar": ">>",
    "lsr": ">>",
    "asr": ">>",
}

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
_ARM64_INDICATOR_MNEMS = frozenset({
    "bl", "blr", "cbz", "cbnz", "tbz", "tbnz", "adr", "adrp",
    "ldr", "ldrb", "ldrh", "ldrsw", "ldur", "str", "strb", "strh", "stur",
    "stp", "ldp", "eor", "orr", "lsl", "lsr", "asr", "subs", "ands",
})
_ARM64_REG_RE = re.compile(r"\b(?:[xw](?:[12]\d|30|\d)|sp|xzr|wzr)\b", re.IGNORECASE)
_SIMPLE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:->field_0x[0-9a-fA-F]+)*$")

# Utility / logging / allocator functions that routinely appear in multiple branches
_COMMON_MULTI_BRANCH_CALLEES = frozenset({
    "free", "m_free", "malloc", "calloc", "realloc", "memset", "memcpy", "memmove",
    "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "snprintf", "vsnprintf",
    "printf", "fprintf", "sprintf", "puts", "fputs", "log", "syslog", "dropbear_log",
    "trace", "debug", "abort", "exit", "_exit", "__stack_chk_fail", "___stack_chk_fail",
    "__errno_location", "__error", "getlasterror", "setlasterror", "close", "closesocket",
    "closehandle", "operator_delete", "buf_free",
})


class LiftedBlockSummary(BaseModel):
    """Structured summary of a single basic block extracted during lifting."""

    address: int
    label: str
    calls: list[str] = Field(default_factory=list)
    call_targets: list[int] = Field(default_factory=list)
    strings: list[str] = Field(default_factory=list)
    constants: list[str] = Field(default_factory=list)
    comments: list[str] = Field(default_factory=list)
    condition: str | None = None
    branch_mnemonic: str | None = None
    is_return: bool = False
    return_expr: str | None = None
    tail_call: str | None = None
    jump_target: int | None = None
    fail_target: int | None = None
    statements: list[str] = Field(default_factory=list)
    struct_accesses: list[str] = Field(default_factory=list)
    stack_locals: list[str] = Field(default_factory=list)
    is_loop_header: bool = False
    back_edge_targets: list[int] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Symbol & instruction helpers
# ---------------------------------------------------------------------------


def _clean_symbol_prefix(name: str) -> str:
    for prefix in ("sym.imp.", "sym._", "sym.", "imp.", "plt."):
        if name.startswith(prefix) and len(name) > len(prefix):
            return name[len(prefix) :]
    return name


def _build_symbol_maps(
    annotations: list[AnnotationRecord] | None,
    known_functions: list[FunctionInfo] | None,
) -> tuple[dict[int, str], dict[str, str], dict[int, list[AnnotationRecord]]]:
    """Build address->name, alias->name, and address->annotations lookup tables."""
    addr_to_name: dict[int, str] = {}
    alias_to_name: dict[str, str] = {}
    anns_by_addr: dict[int, list[AnnotationRecord]] = defaultdict(list)

    if known_functions:
        for fn in known_functions:
            chosen = fn.display_name or fn.name
            addr_to_name[fn.address] = chosen

    if annotations:
        for ann in annotations:
            anns_by_addr[ann.address].append(ann)
            if ann.kind == "rename" and ann.value.strip():
                addr_to_name[ann.address] = ann.value.strip()

    def _register_aliases(addr: int, resolved: str, raw_name: str | None = None) -> None:
        hex_plain = f"{addr:x}"
        for alias in (
            f"sub_{hex_plain}",
            f"FUN_{hex_plain}",
            f"FUN_{addr:08x}",
            f"fcn.{hex_plain}",
            f"fcn.{addr:08x}",
        ):
            alias_to_name[alias] = resolved
            alias_to_name[alias.lower()] = resolved
        if raw_name:
            alias_to_name[raw_name] = resolved
            alias_to_name[raw_name.lower()] = resolved
            cleaned = _clean_symbol_prefix(raw_name)
            if cleaned != raw_name:
                alias_to_name[cleaned] = resolved

    if known_functions:
        for fn in known_functions:
            resolved = addr_to_name.get(fn.address, fn.display_name or fn.name)
            _register_aliases(fn.address, resolved, fn.name)

    for addr, resolved in addr_to_name.items():
        _register_aliases(addr, resolved)

    return addr_to_name, alias_to_name, anns_by_addr


def _split_inline_comment(line: str) -> tuple[str, str | None]:
    """Split an instruction line into (code, comment) without splitting inside quotes."""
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


def _parse_instruction(raw_line: str) -> tuple[int | None, str, str, str | None]:
    """Parse a disassembly line into (address, mnemonic_lower, operands, comment)."""
    code, comment = _split_inline_comment(raw_line.strip())
    if not code:
        return None, "", "", comment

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
        return addr, "", "", comment

    parts = code.split(None, 1)
    mnemonic = parts[0].lower()
    op_str = parts[1].strip() if len(parts) > 1 else ""
    return addr, mnemonic, op_str, comment


def _split_operands(op_str: str) -> list[str]:
    """Split comma-separated assembly operands while respecting brackets."""
    if not op_str:
        return []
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
    return out


def _parse_hex_operand(token: str) -> int | None:
    cleaned = token.strip().lstrip("#")
    m = _HEX_TOKEN_RE.match(cleaned)
    if m:
        val = int(m.group(1), 16)
        return -val if cleaned.startswith("-") else val
    m_sym = _SYM_ADDR_RE.match(cleaned)
    if m_sym:
        return int(m_sym.group(1), 16)
    return None


def resolve_symbol_name(
    operand: str,
    comment: str | None,
    addr_to_name: dict[int, str],
    alias_to_name: dict[str, str],
) -> tuple[str, int | None]:
    """Resolve a call or branch target operand into (display_name, numeric_addr)."""
    tok = operand.strip().lstrip("#")
    if not tok:
        return "unknown_target", None

    # 1. Exact alias hit (e.g. sub_1e33a, fcn.0001e33a, sym.foo)
    direct = alias_to_name.get(tok) or alias_to_name.get(tok.lower())
    if direct:
        return direct, _parse_hex_operand(tok)

    # 2. Numeric address or sub_/fcn. address
    addr = _parse_hex_operand(tok)
    if addr is not None and addr >= 0:
        if addr in addr_to_name:
            return addr_to_name[addr], addr
        if comment:
            cm_name = _extract_symbol_from_comment(comment, addr_to_name, alias_to_name)
            if cm_name:
                return cm_name, addr
        return f"sub_{addr:x}", addr

    # 3. Indirect / memory operand (e.g. qword ptr [rip + 0x2000] ; sym.imp.puts)
    if "[" in tok or " " in tok:
        if comment:
            cm_name = _extract_symbol_from_comment(comment, addr_to_name, alias_to_name)
            if cm_name:
                cm_addr = _parse_hex_operand(cm_name)
                return cm_name, cm_addr
        return f"(*{tok})", None

    # 4. Bare register indirect call (e.g. call rax, blr x8)
    if tok.lower() in _REG_CANON or re.fullmatch(r"[er]?[abcd]x|[er]?[sd]i|[er]?[sb]p|r\d+[dwb]?|[xw]\d+", tok.lower()):
        if comment:
            cm_name = _extract_symbol_from_comment(comment, addr_to_name, alias_to_name)
            if cm_name:
                return cm_name, None
        return f"(*{tok})", None

    # 5. Symbolic name (e.g. sym.imp.strcmp or send_msg_userauth_success)
    cleaned = _clean_symbol_prefix(tok)
    if cleaned in alias_to_name:
        return alias_to_name[cleaned], None
    return cleaned, None


def _extract_symbol_from_comment(
    comment: str,
    addr_to_name: dict[int, str],
    alias_to_name: dict[str, str],
) -> str | None:
    if not comment or '"' in comment:
        return None
    for m in _COMMENT_SYM_RE.finditer(comment):
        cand = m.group(1)
        if cand in alias_to_name:
            return alias_to_name[cand]
        if cand.lower() in alias_to_name:
            return alias_to_name[cand.lower()]
        parsed = _parse_hex_operand(cand)
        if parsed is not None and parsed in addr_to_name:
            return addr_to_name[parsed]
        if cand.startswith(("sym.", "imp.", "plt.")):
            return _clean_symbol_prefix(cand)
        if not cand.lower().startswith("0x") and len(cand) >= 3:
            return cand
    return None


def _extract_strings_from_text(op_str: str, comment: str | None) -> list[str]:
    hits: list[str] = []
    if comment:
        for m in _QUOTED_STR_RE.finditer(comment):
            val = m.group(1)
            if val and val not in hits:
                hits.append(val)
    for src in (op_str, comment or ""):
        for m in _RIZIN_STR_RE.finditer(src):
            val = m.group(1)
            if val and val not in hits:
                hits.append(val)
    return hits


def _extract_notable_constants(op_str: str, *, is_branch_or_call: bool) -> list[str]:
    if is_branch_or_call:
        return []
    out: list[str] = []
    for m in _IMM_CONST_RE.finditer(op_str):
        tok = m.group(1)
        # Skip stack/rip-relative memory offsets like [rbp - 0x10] or [rip + 0x2000]
        start = m.start()
        prefix = op_str[:start]
        if "[" in prefix and "]" not in prefix[prefix.rfind("[") :]:
            continue
        try:
            val = int(tok, 16)
        except ValueError:
            continue
        if abs(val) >= 0x10 and tok not in out:
            out.append(tok)
    return out


def _format_imm_or_expr(expr: str) -> str:
    s = expr.strip()
    if s.startswith("#"):
        s = s[1:].strip()
    return s


def _is_compound_expr(expr: str) -> bool:
    s = expr.strip()
    if not s or (s.startswith("(") and s.endswith(")")):
        return False
    return " " in s and not (s.startswith('"') and s.endswith('"'))


def _wrap_if_compound(expr: str) -> str:
    return f"({expr})" if _is_compound_expr(expr) else expr


def _parse_int_literal(token: str) -> int | None:
    s = token.strip().lstrip("#")
    if not s:
        return None
    try:
        if s.startswith(("-0x", "+0x", "0x", "-0X", "+0X", "0X")):
            return int(s, 16)
        if re.fullmatch(r"[+-]?\d+", s):
            return int(s, 10)
    except ValueError:
        return None
    return None


def _extract_regs_from_operand(operand: str) -> list[str]:
    """Return canonical register names referenced inside an operand."""
    found: list[str] = []
    for tok in re.findall(r"[A-Za-z][A-Za-z0-9]*", operand):
        canon = _REG_CANON.get(tok.lower())
        if canon and canon not in found:
            found.append(canon)
    return found


def infer_abi_from_instructions(instructions: list[str]) -> str:
    """Infer calling convention ('sysv', 'win64', 'arm64', or 'arm32') from assembly lines."""
    has_arm32 = False
    has_x86 = False
    written: set[str] = set()
    read_before_write: set[str] = set()

    for raw in instructions:
        _, mnem, op_str, _ = _parse_instruction(raw)
        if not mnem:
            continue
        if mnem in _ARM64_INDICATOR_MNEMS or _ARM64_REG_RE.search(op_str):
            return "arm64"
        if mnem in ("bx", "blx"):
            has_arm32 = True

        ops = _split_operands(op_str)
        low_ops = [o.strip().lower() for o in ops]
        for o in low_ops:
            if re.search(r"\b(?:r[abcd]x|r[sd]i|r[sb]p|e[abcd]x|e[sd]i|e[sb]p|r(?:8|9|1[0-5])[dwb]?)\b", o):
                has_x86 = True
            elif re.search(r"\br[0-3]\b", o):
                has_arm32 = True

        # Track read-before-write for x86-64 SysV vs Win64 disambiguation
        if mnem in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea") and len(ops) >= 2:
            dst_raw = ops[0].strip()
            src_raw = ops[1].strip()
            for r in _extract_regs_from_operand(src_raw):
                if r not in written:
                    read_before_write.add(r)
            if "[" in dst_raw:
                for r in _extract_regs_from_operand(dst_raw):
                    if r not in written:
                        read_before_write.add(r)
            else:
                dst_canon = _REG_CANON.get(dst_raw.lower())
                if dst_canon:
                    written.add(dst_canon)
        elif mnem in ("xor", "sub") and len(ops) >= 2 and ops[0].strip().lower() == ops[1].strip().lower():
            dst_canon = _REG_CANON.get(ops[0].strip().lower())
            if dst_canon:
                written.add(dst_canon)
        elif (
            mnem in ("cmp", "cmpl", "cmpq", "cmpw", "cmpb", "test", "testl", "testq", "testw", "testb")
            or (mnem in _BINOP_MNEMS and len(ops) >= 2)
        ):
            for op in ops:
                for r in _extract_regs_from_operand(op):
                    if r not in written:
                        read_before_write.add(r)

    if has_arm32 and not has_x86:
        return "arm32"
    if "rdi" in read_before_write or "rsi" in read_before_write:
        return "sysv"
    if any(r in read_before_write for r in ("rcx", "r8", "r9")):
        return "win64"
    return "sysv"


def infer_abi_from_cfg(cfg: CfgResult) -> str:
    """Infer ABI from a CfgResult, prioritizing the entry block for x86 SysV vs Win64."""
    if not cfg.blocks:
        return "sysv"
    all_insns = [line for blk in cfg.blocks for line in blk.instructions]
    # Check ARM64 / ARM32 across all blocks first
    for raw in all_insns:
        _, mnem, op_str, _ = _parse_instruction(raw)
        if mnem in _ARM64_INDICATOR_MNEMS or _ARM64_REG_RE.search(op_str):
            return "arm64"
    blocks_by_addr = {b.address: b for b in cfg.blocks}
    entry_blk = blocks_by_addr.get(cfg.address, cfg.blocks[0])
    abi = infer_abi_from_instructions(entry_blk.instructions)
    if abi == "sysv" and len(cfg.blocks) > 1:
        # If entry block didn't reveal Win64 vs SysV, inspect all instructions
        full_abi = infer_abi_from_instructions(all_insns)
        return full_abi
    return abi


def _resolve_memory_operand(
    operand: str,
    reg_env: dict[str, str],
    struct_accesses: list[str],
    stack_locals: list[str],
) -> str | None:
    """Format a memory operand into a stack local (`local_20`/`stack_18`) or struct field (`arg1->field_0x58`)."""
    m = _MEM_OP_RE.match(operand.strip())
    if not m:
        return None
    inner = m.group(1).strip()

    base_raw: str | None = None
    offset: int | None = None

    m_arm = _ARM_BASE_DISP_RE.match(inner)
    if m_arm:
        base_raw = m_arm.group(1).strip()
        offset = _parse_int_literal(m_arm.group(2))
    else:
        m_x86 = _X86_BASE_DISP_RE.match(inner)
        if m_x86:
            base_raw = m_x86.group(1).strip()
            sign = m_x86.group(2)
            disp_tok = m_x86.group(3)
            if disp_tok is None:
                offset = 0
            else:
                parsed = _parse_int_literal(disp_tok)
                if parsed is not None:
                    offset = -parsed if sign == "-" else parsed

    if base_raw is None or offset is None:
        return None

    base_low = base_raw.lower()
    if base_low in _PC_BASE_REGS:
        return None

    # Stack locals / stack slots
    if base_low in _STACK_BASE_REGS:
        name = f"local_{abs(offset):x}" if offset < 0 else f"stack_{offset:x}"
        if name not in stack_locals:
            stack_locals.append(name)
        return name

    # Struct field / pointer dereference
    base_canon = _REG_CANON.get(base_low)
    base_expr = reg_env.get(base_canon, base_raw) if base_canon else base_raw
    if offset > 0:
        prefix = base_expr if _SIMPLE_IDENT_RE.match(base_expr) else f"({base_expr})"
        field_expr = f"{prefix}->field_0x{offset:x}"
        if field_expr not in struct_accesses:
            struct_accesses.append(field_expr)
        return field_expr
    if offset == 0:
        return f"*{_wrap_if_compound(base_expr)}"
    return f"*({_wrap_if_compound(base_expr)} - 0x{abs(offset):x})"


def _resolve_operand(
    operand: str,
    reg_env: dict[str, str],
    struct_accesses: list[str],
    stack_locals: list[str],
    *,
    line_strings: list[str] | None = None,
) -> str:
    """Resolve an operand (string, memory, register, or immediate) using current register tracking."""
    if line_strings:
        return f'"{line_strings[0]}"'
    cleaned = _format_imm_or_expr(operand)
    low = cleaned.lower()
    if low in _ZERO_REGS:
        return "0"
    if "[" in cleaned:
        mem_expr = _resolve_memory_operand(cleaned, reg_env, struct_accesses, stack_locals)
        if mem_expr is not None:
            return mem_expr
        return cleaned
    canon = _REG_CANON.get(low)
    if canon and canon in reg_env:
        return reg_env[canon]
    return cleaned


def _build_condition_expr(
    branch_mnem: str,
    branch_ops: list[str],
    last_cmp: tuple[str, str, str] | None,
    reg_env: dict[str, str] | None = None,
) -> str:
    """Build a human-readable C predicate from a branch and its preceding flag-setter."""
    def _resolve_branch_reg(tok: str) -> str:
        raw = _format_imm_or_expr(tok)
        if reg_env:
            canon = _REG_CANON.get(raw.lower())
            if canon and canon in reg_env:
                return reg_env[canon]
        return raw

    # ARM64 compare-and-branch instructions embed their own operand
    if branch_mnem == "cbz" and branch_ops:
        return f"{_resolve_branch_reg(branch_ops[0])} == 0"
    if branch_mnem == "cbnz" and branch_ops:
        return f"{_resolve_branch_reg(branch_ops[0])} != 0"
    if branch_mnem == "tbz" and len(branch_ops) >= 2:
        reg = _resolve_branch_reg(branch_ops[0])
        bit = _format_imm_or_expr(branch_ops[1])
        return f"(({reg} >> {bit}) & 1) == 0"
    if branch_mnem == "tbnz" and len(branch_ops) >= 2:
        reg = _resolve_branch_reg(branch_ops[0])
        bit = _format_imm_or_expr(branch_ops[1])
        return f"(({reg} >> {bit}) & 1) != 0"

    spec = _COND_BRANCH_OPS.get(branch_mnem)
    if spec is None:
        return f"cond_{branch_mnem}"

    cmp_op, zero_op, is_unsigned = spec
    if last_cmp is None:
        return f"flags /* {branch_mnem} */"

    kind, lhs, rhs = last_cmp
    if kind == "test_self":
        return f"{lhs} {zero_op}"
    if kind == "test_mask":
        return f"({lhs} & {rhs}) {zero_op}"
    if kind == "cmp":
        if is_unsigned and rhs not in ("0", "0x0"):
            return f"(unsigned){_wrap_if_compound(lhs)} {cmp_op} {rhs}"
        return f"{lhs} {cmp_op} {rhs}"
    return f"{lhs} {cmp_op} {rhs}"


# ---------------------------------------------------------------------------
# Block summarization
# ---------------------------------------------------------------------------


def _summarize_block_with_env(
    block: BasicBlock,
    *,
    addr_to_name: dict[int, str],
    alias_to_name: dict[str, str],
    anns_by_addr: dict[int, list[AnnotationRecord]],
    cfg_block_addrs: set[int],
    abi: str | None = None,
    initial_reg_env: dict[str, str] | None = None,
) -> tuple[LiftedBlockSummary, dict[str, str]]:
    """Lift a single BasicBlock with intra-block expression, struct-field, and stack tracking."""
    label = f"bb_{block.address:x}"
    calls: list[str] = []
    call_targets: list[int] = []
    strings: list[str] = []
    constants: list[str] = []
    comments: list[str] = []
    statements: list[str] = []
    struct_accesses: list[str] = []
    stack_locals: list[str] = []

    detected_abi = abi or infer_abi_from_instructions(block.instructions)
    if initial_reg_env is not None:
        reg_env: dict[str, str] = dict(initial_reg_env)
    else:
        reg_env = dict(_ABI_PARAM_MAPS.get(detected_abi, _ABI_PARAM_MAPS["sysv"]))

    arg_regs: dict[str, str] = {}
    pushed_args: list[str] = []
    ret_reg_expr: str | None = None
    last_call_stmt_idx: int | None = None
    last_call_ret_reg: str = "eax"
    last_cmp: tuple[str, str, str] | None = None
    pending_arith: dict[str, tuple[str, str]] = {}

    condition: str | None = None
    branch_mnemonic: str | None = None
    is_return = False
    return_expr: str | None = None
    tail_call: str | None = None

    # Collect block-level annotations
    for ann in anns_by_addr.get(block.address, []):
        if ann.kind in ("comment", "decoded_value"):
            tag = "DECODED" if ann.kind == "decoded_value" else "NOTE"
            comments.append(f"{tag}: {ann.value}")
            if ann.kind == "decoded_value" and ann.value not in strings:
                strings.append(ann.value)

    seen_insn_addrs: set[int] = {block.address}

    def _is_arg_reg(canon: str) -> bool:
        return (
            canon in _SYSV_ARG_ORDER
            or canon in _WIN64_ARG_ORDER
            or canon in _ARM64_ARG_ORDER
            or canon in _ARM32_ARG_ORDER
        )

    def _maybe_bind_prev_call_if_used(operand: str) -> None:
        nonlocal last_call_stmt_idx
        if last_call_stmt_idx is None:
            return
        used_regs = _extract_regs_from_operand(operand)
        ret_canon = _REG_CANON.get(last_call_ret_reg.lower())
        if ret_canon and ret_canon in used_regs and ret_canon not in reg_env:
            _bind_call_return(statements, last_call_stmt_idx, last_call_ret_reg)
            last_call_stmt_idx = None

    def _assign_reg(dst_raw: str, dst_canon: str, expr: str, *, is_arith: bool = False) -> None:
        # Cap overly deep nested expressions by materializing into an assignment statement
        if len(expr) > 72:
            statements.append(f"{dst_raw} = {expr};")
            reg_env[dst_canon] = dst_raw
            pending_arith.pop(dst_canon, None)
        else:
            reg_env[dst_canon] = expr
            if is_arith:
                pending_arith[dst_canon] = (dst_raw, expr)
            else:
                pending_arith.pop(dst_canon, None)

        val = reg_env[dst_canon]
        if dst_canon in ("rax", "x0", "r0"):
            nonlocal ret_reg_expr
            ret_reg_expr = val
        if _is_arg_reg(dst_canon):
            arg_regs[dst_canon] = val

    for raw_line in block.instructions:
        insn_addr, mnem, op_str, inline_cmt = _parse_instruction(raw_line)
        if not mnem:
            continue

        # Instruction-level annotations
        if insn_addr is not None and insn_addr not in seen_insn_addrs:
            seen_insn_addrs.add(insn_addr)
            for ann in anns_by_addr.get(insn_addr, []):
                if ann.kind in ("comment", "decoded_value"):
                    tag = "DECODED" if ann.kind == "decoded_value" else "NOTE"
                    comments.append(f"0x{insn_addr:x} {tag}: {ann.value}")
                    if ann.kind == "decoded_value" and ann.value not in strings:
                        strings.append(ann.value)

        is_branch_or_call = (
            mnem in _CALL_MNEMONICS
            or mnem in _UNCOND_JMP_MNEMONICS
            or mnem in _COND_BRANCH_OPS
            or mnem in ("cbz", "cbnz", "tbz", "tbnz")
        )

        line_strings = _extract_strings_from_text(op_str, inline_cmt)
        for s in line_strings:
            if s not in strings:
                strings.append(s)

        for c in _extract_notable_constants(op_str, is_branch_or_call=is_branch_or_call):
            if c not in constants:
                constants.append(c)

        ops = _split_operands(op_str)

        # Ignore frame/stack boilerplate (stp/ldp prologue, mov rbp, rsp, sub/add rsp/sp)
        if mnem in ("stp", "ldp", "endbr64", "endbr32", "nop", "cdq", "cqo", "cltq"):
            continue

        # --- ARM64 memory stores: str src, [base, #off] ---
        if mnem in ("str", "strb", "strh", "stur") and len(ops) >= 2:
            src_raw = ops[0].strip()
            dst_raw = ops[1].strip()
            _maybe_bind_prev_call_if_used(src_raw)
            dst_expr = _resolve_operand(dst_raw, reg_env, struct_accesses, stack_locals)
            src_expr = _resolve_operand(
                src_raw, reg_env, struct_accesses, stack_locals, line_strings=line_strings
            )
            statements.append(f"{dst_expr} = {src_expr};")
            src_canon = _REG_CANON.get(src_raw.lower())
            if src_canon:
                pending_arith.pop(src_canon, None)
            continue

        # --- Track data movement (loads, stores, register copies, LEA/ADRP) ---
        if (
            mnem
            in (
                "mov",
                "movabs",
                "movzx",
                "movsx",
                "movsxd",
                "lea",
                "adr",
                "adrp",
                "ldr",
                "ldrb",
                "ldrh",
                "ldrsw",
                "ldur",
            )
            and len(ops) >= 2
        ):
            dst_raw = ops[0].strip()
            src_raw = ops[1].strip()
            dst_low = dst_raw.lower()
            src_low = src_raw.lower()

            # Skip frame pointer setup like `mov rbp, rsp` / `mov x29, sp`
            if dst_low in _STACK_BASE_REGS and src_low in _STACK_BASE_REGS:
                continue

            # Memory store on x86: `mov [rdi + 0x58], rax` or `mov [rbp - 0x20], eax`
            if "[" in dst_raw:
                _maybe_bind_prev_call_if_used(src_raw)
                dst_expr = _resolve_operand(dst_raw, reg_env, struct_accesses, stack_locals)
                src_expr = _resolve_operand(
                    src_raw, reg_env, struct_accesses, stack_locals, line_strings=line_strings
                )
                statements.append(f"{dst_expr} = {src_expr};")
                src_canon = _REG_CANON.get(src_low)
                if src_canon:
                    pending_arith.pop(src_canon, None)
                continue

            dst_canon = _REG_CANON.get(dst_low)
            _maybe_bind_prev_call_if_used(src_raw)
            src_expr = _resolve_operand(
                src_raw, reg_env, struct_accesses, stack_locals, line_strings=line_strings
            )
            src_canon = _REG_CANON.get(src_low)
            if src_canon:
                pending_arith.pop(src_canon, None)

            if dst_canon:
                if mnem == "adrp" and not line_strings:
                    reg_env[dst_canon] = f"page({src_expr})"
                    if _is_arg_reg(dst_canon):
                        arg_regs[dst_canon] = f"page({src_expr})"
                else:
                    _assign_reg(dst_raw, dst_canon, src_expr)
            continue

        # --- Arithmetic & bitwise operations (2-op x86 & 3-op ARM64) ---
        if mnem in _BINOP_MNEMS and len(ops) >= 2:
            dst_raw = ops[0].strip()
            dst_low = dst_raw.lower()
            dst_canon = _REG_CANON.get(dst_low)

            # Skip stack pointer adjustments (`sub rsp, 0x40`, `add sp, sp, #0x20`)
            if dst_low in _STACK_BASE_REGS:
                continue

            # ARM64 ADRP + ADD string resolution (`add x0, x0, #0x123 ; "str"`)
            if mnem == "add" and len(ops) >= 3 and dst_canon and line_strings:
                _assign_reg(dst_raw, dst_canon, f'"{line_strings[0]}"')
                continue

            # Self-zeroing idioms: `xor eax, eax`, `sub eax, eax`, `eor x0, x0, x0`
            if mnem in ("xor", "eor", "sub"):
                if len(ops) == 2 and ops[0].strip().lower() == ops[1].strip().lower():
                    if dst_canon:
                        _assign_reg(dst_raw, dst_canon, "0")
                    continue
                if len(ops) >= 3 and ops[1].strip().lower() == ops[2].strip().lower():
                    if dst_canon:
                        _assign_reg(dst_raw, dst_canon, "0")
                    continue

            # Self-test idioms: `or eax, eax`, `and eax, eax`
            if mnem in ("or", "and") and len(ops) == 2 and ops[0].strip().lower() == ops[1].strip().lower():
                lhs_raw = _format_imm_or_expr(ops[0])
                if lhs_raw.lower() in _RET_REGS and last_call_stmt_idx is not None:
                    _bind_call_return(statements, last_call_stmt_idx, lhs_raw)
                    last_call_stmt_idx = None
                lhs_expr = _resolve_operand(ops[0], reg_env, struct_accesses, stack_locals)
                last_cmp = ("test_self", lhs_expr, lhs_expr)
                continue

            sym_op = _BINOP_MNEMS[mnem]
            if len(ops) >= 3:
                lhs_op, rhs_op = ops[1], ops[2]
            else:
                lhs_op, rhs_op = ops[0], ops[1]

            _maybe_bind_prev_call_if_used(lhs_op)
            _maybe_bind_prev_call_if_used(rhs_op)
            lhs_expr = _resolve_operand(lhs_op, reg_env, struct_accesses, stack_locals)
            rhs_expr = _resolve_operand(rhs_op, reg_env, struct_accesses, stack_locals)

            for used in (lhs_op, rhs_op):
                u_canon = _REG_CANON.get(used.strip().lower())
                if u_canon and u_canon != dst_canon:
                    pending_arith.pop(u_canon, None)

            combined = f"{_wrap_if_compound(lhs_expr)} {sym_op} {_wrap_if_compound(rhs_expr)}"
            if "[" in dst_raw:
                dst_expr = _resolve_operand(dst_raw, reg_env, struct_accesses, stack_locals)
                statements.append(f"{dst_expr} = {combined};")
            elif dst_canon:
                # In-place update of a live-in / loop-carried register (e.g. `add rbx, 1`)
                if lhs_expr.lower() == dst_low and dst_canon not in _ABI_PARAM_MAPS.get(detected_abi, {}):
                    statements.append(f"{dst_raw} = {combined};")
                    reg_env[dst_canon] = dst_raw
                    pending_arith.pop(dst_canon, None)
                    if dst_canon in ("rax", "x0", "r0"):
                        ret_reg_expr = dst_raw
                    if _is_arg_reg(dst_canon):
                        arg_regs[dst_canon] = dst_raw
                else:
                    _assign_reg(dst_raw, dst_canon, combined, is_arith=True)
            continue

        # --- Simple unary register operations ---
        if mnem in ("inc", "dec", "neg", "not") and len(ops) == 1:
            dst_raw = ops[0].strip()
            dst_low = dst_raw.lower()
            dst_canon = _REG_CANON.get(dst_low)
            if dst_canon and "[" not in dst_raw:
                cur = _resolve_operand(dst_raw, reg_env, struct_accesses, stack_locals)
                if mnem == "inc":
                    expr = f"{_wrap_if_compound(cur)} + 1"
                elif mnem == "dec":
                    expr = f"{_wrap_if_compound(cur)} - 1"
                elif mnem == "neg":
                    expr = f"-{_wrap_if_compound(cur)}"
                else:
                    expr = f"~{_wrap_if_compound(cur)}"
                if cur.lower() == dst_low and dst_canon not in _ABI_PARAM_MAPS.get(detected_abi, {}):
                    statements.append(f"{dst_raw} = {expr};")
                    reg_env[dst_canon] = dst_raw
                    pending_arith.pop(dst_canon, None)
                else:
                    _assign_reg(dst_raw, dst_canon, expr, is_arith=True)
            continue

        if mnem == "push" and len(ops) == 1:
            tok = ops[0].strip()
            # Ignore standard prologue callee-saved register pushes
            if tok.lower() not in ("rbp", "ebp", "rbx", "ebx", "r12", "r13", "r14", "r15", "rsi", "rdi"):
                val = _resolve_operand(
                    tok, reg_env, struct_accesses, stack_locals, line_strings=line_strings
                )
                pushed_args.append(val)
            continue

        # --- Track comparisons / tests ---
        if mnem in ("cmp", "cmpl", "cmpq", "cmpw", "cmpb") and len(ops) >= 2:
            lhs_raw = _format_imm_or_expr(ops[0])
            if lhs_raw.lower() in _RET_REGS and last_call_stmt_idx is not None:
                _bind_call_return(statements, last_call_stmt_idx, lhs_raw)
                last_call_stmt_idx = None
            lhs_expr = _resolve_operand(ops[0], reg_env, struct_accesses, stack_locals)
            rhs_expr = _resolve_operand(ops[1], reg_env, struct_accesses, stack_locals)
            last_cmp = ("cmp", lhs_expr, rhs_expr)
            for used in (ops[0], ops[1]):
                u_canon = _REG_CANON.get(used.strip().lower())
                if u_canon:
                    pending_arith.pop(u_canon, None)
            continue

        if mnem in ("test", "testl", "testq", "testw", "testb", "tst") and len(ops) >= 2:
            lhs_raw = _format_imm_or_expr(ops[0])
            rhs_raw = _format_imm_or_expr(ops[1])
            if lhs_raw.lower() in _RET_REGS and last_call_stmt_idx is not None:
                _bind_call_return(statements, last_call_stmt_idx, lhs_raw)
                last_call_stmt_idx = None
            lhs_expr = _resolve_operand(ops[0], reg_env, struct_accesses, stack_locals)
            rhs_expr = _resolve_operand(ops[1], reg_env, struct_accesses, stack_locals)
            if lhs_raw.lower() == rhs_raw.lower():
                last_cmp = ("test_self", lhs_expr, lhs_expr)
            else:
                last_cmp = ("test_mask", lhs_expr, rhs_expr)
            for used in (ops[0], ops[1]):
                u_canon = _REG_CANON.get(used.strip().lower())
                if u_canon:
                    pending_arith.pop(u_canon, None)
            continue

        if mnem == "subs" and len(ops) >= 3:
            lhs_expr = _resolve_operand(ops[1], reg_env, struct_accesses, stack_locals)
            rhs_expr = _resolve_operand(ops[2], reg_env, struct_accesses, stack_locals)
            last_cmp = ("cmp", lhs_expr, rhs_expr)
            continue

        if mnem == "ands" and len(ops) >= 3:
            lhs_expr = _resolve_operand(ops[1], reg_env, struct_accesses, stack_locals)
            rhs_expr = _resolve_operand(ops[2], reg_env, struct_accesses, stack_locals)
            kind = "test_self" if ops[1].strip().lower() == ops[2].strip().lower() else "test_mask"
            last_cmp = (kind, lhs_expr, rhs_expr)
            continue

        # --- Function calls ---
        if mnem in _CALL_MNEMONICS:
            target_name, target_addr = resolve_symbol_name(op_str, inline_cmt, addr_to_name, alias_to_name)
            args_str = _collect_call_args(arg_regs, pushed_args, abi=detected_abi)
            call_expr = f"{target_name}({args_str})"
            calls.append(target_name)
            if target_addr is not None:
                call_targets.append(target_addr)
            last_call_stmt_idx = len(statements)
            last_call_ret_reg = "x0" if mnem in ("bl", "blr") else "eax"
            statements.append(f"{call_expr};")
            # Clear volatile arg state and clobber caller-saved regs in reg_env
            arg_regs.clear()
            pushed_args.clear()
            clobbered = (
                _CALLER_SAVED_ARM64
                if mnem in ("bl", "blr") or detected_abi == "arm64"
                else (_CALLER_SAVED_ARM32 if detected_abi == "arm32" else _CALLER_SAVED_X86)
            )
            for reg in clobbered:
                reg_env.pop(reg, None)
                pending_arith.pop(reg, None)
            ret_reg_expr = last_call_ret_reg
            last_cmp = None
            continue

        # --- Conditional branches ---
        if mnem in _COND_BRANCH_OPS or mnem in ("cbz", "cbnz", "tbz", "tbnz"):
            branch_mnemonic = mnem
            if mnem in ("cbz", "cbnz", "tbz", "tbnz") and ops:
                reg = _format_imm_or_expr(ops[0])
                if reg.lower() in _RET_REGS and last_call_stmt_idx is not None:
                    _bind_call_return(statements, last_call_stmt_idx, reg)
                    last_call_stmt_idx = None
                u_canon = _REG_CANON.get(reg.lower())
                if u_canon:
                    pending_arith.pop(u_canon, None)
            condition = _build_condition_expr(mnem, ops, last_cmp, reg_env=reg_env)
            continue

        # --- Unconditional jump (possible tail call) ---
        if mnem in _UNCOND_JMP_MNEMONICS:
            jmp_addr = _parse_hex_operand(op_str)
            is_internal = (
                (block.jump_target is not None and block.jump_target in cfg_block_addrs)
                or (jmp_addr is not None and jmp_addr in cfg_block_addrs)
            )
            if not is_internal:
                target_name, target_addr = resolve_symbol_name(
                    op_str, inline_cmt, addr_to_name, alias_to_name
                )
                args_str = _collect_call_args(arg_regs, pushed_args, abi=detected_abi)
                tail_call = f"{target_name}({args_str})"
                calls.append(target_name)
                if target_addr is not None:
                    call_targets.append(target_addr)
                statements.append(f"return {tail_call}; /* tail call */")
                is_return = True
                return_expr = tail_call
            continue

        # --- Return ---
        if mnem in _RET_MNEMONICS:
            if mnem == "bx" and ops and ops[0].strip().lower() != "lr":
                continue
            is_return = True
            if ret_reg_expr is not None:
                if ret_reg_expr == last_call_ret_reg and last_call_stmt_idx is not None:
                    _bind_call_return(statements, last_call_stmt_idx, last_call_ret_reg)
                    last_call_stmt_idx = None
                pending_arith.pop("rax", None)
                pending_arith.pop("x0", None)
                pending_arith.pop("r0", None)
                return_expr = ret_reg_expr
                statements.append(f"return {ret_reg_expr};")
            else:
                statements.append("return;")
            continue

    # Materialize any unconsumed arithmetic updates (e.g. loop counter increments like `r12 = r12 + 1;`)
    for dst_raw, expr in pending_arith.values():
        statements.append(f"{dst_raw} = {expr};")

    # If block has no statements but has notable strings/comments, preserve a compact hint
    if not statements and not condition and block.jump_target is None and block.fail_target is None:
        if strings:
            statements.append(f'/* refs: {", ".join(repr(s) for s in strings[:3])} */')
        elif block.instructions:
            statements.append("/* ... */")

    summary = LiftedBlockSummary(
        address=block.address,
        label=label,
        calls=calls,
        call_targets=call_targets,
        strings=strings,
        constants=constants,
        comments=comments,
        condition=condition,
        branch_mnemonic=branch_mnemonic,
        is_return=is_return,
        return_expr=return_expr,
        tail_call=tail_call,
        jump_target=block.jump_target,
        fail_target=block.fail_target,
        statements=statements,
        struct_accesses=struct_accesses,
        stack_locals=stack_locals,
    )
    return summary, reg_env


def summarize_block(
    block: BasicBlock,
    *,
    addr_to_name: dict[int, str],
    alias_to_name: dict[str, str],
    anns_by_addr: dict[int, list[AnnotationRecord]],
    cfg_block_addrs: set[int],
    abi: str | None = None,
    initial_reg_env: dict[str, str] | None = None,
) -> LiftedBlockSummary:
    """Lift a single BasicBlock into structured calls, predicates, strings, and statements."""
    summary, _ = _summarize_block_with_env(
        block,
        addr_to_name=addr_to_name,
        alias_to_name=alias_to_name,
        anns_by_addr=anns_by_addr,
        cfg_block_addrs=cfg_block_addrs,
        abi=abi,
        initial_reg_env=initial_reg_env,
    )
    return summary


def _bind_call_return(statements: list[str], idx: int, reg_name: str) -> None:
    if 0 <= idx < len(statements):
        stmt = statements[idx]
        if not stmt.startswith(f"{reg_name} = ") and not stmt.startswith("return "):
            statements[idx] = f"{reg_name} = {stmt}"


def _collect_call_args(
    arg_regs: dict[str, str],
    pushed_args: list[str],
    *,
    abi: str | None = None,
) -> str:
    if abi == "arm64" or any(r in arg_regs for r in ("x0", "x1", "x2", "x3", "x4", "x5")):
        order: tuple[str, ...] = _ARM64_ARG_ORDER
    elif abi == "win64" and not any(r in arg_regs for r in ("rdi", "rsi")):
        order = _WIN64_ARG_ORDER
    elif any(r in arg_regs for r in ("rdi", "rsi")):
        order = _SYSV_ARG_ORDER
    elif any(r in arg_regs for r in ("rcx", "rdx", "r8", "r9")):
        order = _WIN64_ARG_ORDER
    elif abi == "arm32" or any(r in arg_regs for r in ("r0", "r1", "r2", "r3")):
        order = _ARM32_ARG_ORDER
    else:
        order = ()

    args = [arg_regs[r] for r in order if r in arg_regs]
    if not args and pushed_args:
        # cdecl pushes right-to-left
        args = list(reversed(pushed_args[-4:]))
    return ", ".join(args[:6])


# ---------------------------------------------------------------------------
# Anomaly detection
# ---------------------------------------------------------------------------


def detect_cfg_anomalies(
    blocks: list[BasicBlock],
    summaries: dict[int, LiftedBlockSummary],
    entry_addr: int,
) -> list[str]:
    """Identify suspicious control-flow anomalies (duplicate branch calls, unreachable blocks)."""
    anomalies: list[str] = []
    blocks_by_addr = {b.address: b for b in blocks}

    # 1. Reachability from entry
    reachable: set[int] = set()
    stack = [entry_addr] if entry_addr in blocks_by_addr else []
    while stack:
        cur = stack.pop()
        if cur in reachable or cur not in blocks_by_addr:
            continue
        reachable.add(cur)
        blk = blocks_by_addr[cur]
        if blk.fail_target is not None and blk.fail_target in blocks_by_addr:
            stack.append(blk.fail_target)
        if blk.jump_target is not None and blk.jump_target in blocks_by_addr:
            stack.append(blk.jump_target)

    unreachable = [b.address for b in blocks if b.address not in reachable]
    if unreachable:
        labels = ", ".join(f"bb_{a:x}" for a in unreachable[:6])
        suffix = f" (+{len(unreachable) - 6} more)" if len(unreachable) > 6 else ""
        anomalies.append(f"Unreachable basic block(s): {labels}{suffix}")

    # 2. Same non-trivial callee called from multiple distinct blocks/branches
    callee_blocks: dict[str, list[str]] = defaultdict(list)
    for blk in blocks:
        summ = summaries[blk.address]
        for callee in dict.fromkeys(summ.calls):
            norm = _clean_symbol_prefix(callee).lower()
            if norm in _COMMON_MULTI_BRANCH_CALLEES or norm.startswith("(*"):
                continue
            callee_blocks[callee].append(summ.label)

    for callee, blk_labels in callee_blocks.items():
        if len(blk_labels) >= 2:
            shown = ", ".join(blk_labels[:6])
            anomalies.append(
                f"Duplicate call to '{callee}' across multiple branches: {shown}"
            )

    return anomalies


# ---------------------------------------------------------------------------
# CFG structuring & pseudocode emission
# ---------------------------------------------------------------------------


def _order_blocks(blocks: list[BasicBlock], entry_addr: int) -> list[int]:
    """Produce a deterministic traversal order starting at entry_addr."""
    blocks_by_addr = {b.address: b for b in blocks}
    order: list[int] = []
    visited: set[int] = set()

    def _visit(addr: int) -> None:
        if addr in visited or addr not in blocks_by_addr:
            return
        visited.add(addr)
        order.append(addr)
        blk = blocks_by_addr[addr]
        # Prefer fallthrough first, then branch target
        for nxt in (blk.fail_target, blk.jump_target):
            if nxt is not None and nxt in blocks_by_addr and nxt not in visited:
                _visit(nxt)

    if entry_addr in blocks_by_addr:
        _visit(entry_addr)
    for blk in sorted(blocks, key=lambda b: b.address):
        if blk.address not in visited:
            _visit(blk.address)
    return order


def _apply_renames_to_raw_disasm(
    raw_disasm: str,
    addr_to_name: dict[int, str],
    alias_to_name: dict[str, str],
) -> str:
    text = raw_disasm
    for alias, display in alias_to_name.items():
        if alias == display or len(alias) < 4:
            continue
        if not alias.startswith(("sub_", "fcn.", "FUN_")):
            continue
        pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(alias)}(?![A-Za-z0-9_])")
        text = pattern.sub(display, text)
    for addr, display in addr_to_name.items():
        hex_tok = f"0x{addr:x}"
        pattern = re.compile(rf"\b(callq?|bl)\s+#?{re.escape(hex_tok)}\b", re.IGNORECASE)
        text = pattern.sub(rf"\1 {display} /* {hex_tok} */", text)
    return text


def detect_natural_loops(
    blocks: list[BasicBlock],
    entry_addr: int,
) -> tuple[set[tuple[int, int]], dict[int, list[int]]]:
    """Detect natural CFG back-edges via dominators and address order (`target <= src`).

    Returns `(back_edges, loop_headers)` where:
    - `back_edges` is a set of `(src_addr, header_addr)` edges
    - `loop_headers` maps each `header_addr` to the sorted list of latch `src_addr`s
    """
    blocks_by_addr = {b.address: b for b in blocks}
    cfg_addrs = set(blocks_by_addr)
    if not cfg_addrs:
        return set(), {}

    preds: dict[int, set[int]] = defaultdict(set)
    succs: dict[int, list[int]] = defaultdict(list)
    for blk in blocks:
        for tgt in (blk.fail_target, blk.jump_target):
            if tgt is not None and tgt in cfg_addrs:
                preds[tgt].add(blk.address)
                if tgt not in succs[blk.address]:
                    succs[blk.address].append(tgt)

    # Reachable set from entry_addr
    reachable: set[int] = set()
    if entry_addr in blocks_by_addr:
        stack = [entry_addr]
        while stack:
            cur = stack.pop()
            if cur in reachable:
                continue
            reachable.add(cur)
            for nxt in succs.get(cur, ()):
                if nxt not in reachable:
                    stack.append(nxt)

    # Iterative dominator computation over reachable blocks
    dom: dict[int, set[int]] = {}
    if entry_addr in reachable:
        dom[entry_addr] = {entry_addr}
        for addr in reachable:
            if addr != entry_addr:
                dom[addr] = set(reachable)

        changed = True
        while changed:
            changed = False
            for addr in sorted(reachable):
                if addr == entry_addr:
                    continue
                reach_preds = [p for p in preds.get(addr, set()) if p in reachable]
                if not reach_preds:
                    new_dom = {addr}
                else:
                    common = set(dom[reach_preds[0]])
                    for p in reach_preds[1:]:
                        common &= dom[p]
                    new_dom = {addr} | common
                if new_dom != dom[addr]:
                    dom[addr] = new_dom
                    changed = True

    back_edges: set[tuple[int, int]] = set()
    headers_map: dict[int, list[int]] = defaultdict(list)
    for blk in blocks:
        for tgt in (blk.jump_target, blk.fail_target):
            if tgt is None or tgt not in cfg_addrs:
                continue
            is_dom_back = blk.address in dom and tgt in dom[blk.address]
            is_addr_back = tgt <= blk.address
            if is_dom_back or is_addr_back:
                edge = (blk.address, tgt)
                if edge not in back_edges:
                    back_edges.add(edge)
                    headers_map[tgt].append(blk.address)

    loop_headers = {hdr: sorted(set(srcs)) for hdr, srcs in sorted(headers_map.items())}
    return back_edges, loop_headers


def _summarize_cfg_blocks(
    cfg: CfgResult,
    *,
    addr_to_name: dict[int, str],
    alias_to_name: dict[str, str],
    anns_by_addr: dict[int, list[AnnotationRecord]],
) -> tuple[dict[int, LiftedBlockSummary], set[tuple[int, int]], dict[int, list[int]]]:
    """Summarize all blocks in a CFG with ABI inference, env propagation, and loop metadata."""
    blocks_by_addr = {b.address: b for b in cfg.blocks}
    cfg_block_addrs = set(blocks_by_addr)
    entry_addr = cfg.address if cfg.address in blocks_by_addr else cfg.blocks[0].address
    abi = infer_abi_from_cfg(cfg)
    entry_param_env = dict(_ABI_PARAM_MAPS.get(abi, _ABI_PARAM_MAPS["sysv"]))

    preds: dict[int, set[int]] = defaultdict(set)
    for blk in cfg.blocks:
        if blk.jump_target is not None and blk.jump_target in cfg_block_addrs:
            preds[blk.jump_target].add(blk.address)
        if blk.fail_target is not None and blk.fail_target in cfg_block_addrs:
            preds[blk.fail_target].add(blk.address)

    ordered_addrs = _order_blocks(cfg.blocks, entry_addr)
    out_envs: dict[int, dict[str, str]] = {}
    summaries: dict[int, LiftedBlockSummary] = {}

    for addr in ordered_addrs:
        blk = blocks_by_addr[addr]
        if addr == entry_addr:
            in_env = dict(entry_param_env)
        else:
            visited_preds = [p for p in preds.get(addr, set()) if p in out_envs]
            if not visited_preds:
                in_env = {}
            elif len(visited_preds) == 1:
                in_env = dict(out_envs[visited_preds[0]])
            else:
                first_env = out_envs[visited_preds[0]]
                in_env = {
                    k: v
                    for k, v in first_env.items()
                    if all(out_envs[p].get(k) == v for p in visited_preds[1:])
                }

        summ, out_env = _summarize_block_with_env(
            blk,
            addr_to_name=addr_to_name,
            alias_to_name=alias_to_name,
            anns_by_addr=anns_by_addr,
            cfg_block_addrs=cfg_block_addrs,
            abi=abi,
            initial_reg_env=in_env,
        )
        summaries[addr] = summ
        out_envs[addr] = out_env

    back_edges, loop_headers = detect_natural_loops(cfg.blocks, entry_addr)
    for hdr_addr in loop_headers:
        if hdr_addr in summaries:
            summaries[hdr_addr].is_loop_header = True
    for src_addr, hdr_addr in sorted(back_edges):
        if src_addr in summaries and hdr_addr not in summaries[src_addr].back_edge_targets:
            summaries[src_addr].back_edge_targets.append(hdr_addr)

    return summaries, back_edges, loop_headers


def lift_cfg_to_pseudocode(
    cfg: CfgResult,
    *,
    annotations: list[AnnotationRecord] | None = None,
    known_functions: list[FunctionInfo] | None = None,
    raw_disasm: str | None = None,
) -> str:
    """Lift a CfgResult into readable structured C-like pseudocode for analysts."""
    addr_to_name, alias_to_name, anns_by_addr = _build_symbol_maps(annotations, known_functions)
    func_name = addr_to_name.get(cfg.address) or _clean_symbol_prefix(cfg.name) or f"sub_{cfg.address:x}"

    header_lines: list[str] = [
        f"// Function: {func_name} @ 0x{cfg.address:x} ({len(cfg.blocks)} basic blocks, backend={cfg.backend})"
    ]
    for ann in anns_by_addr.get(cfg.address, []):
        badge = "[VERIFIED] " if ann.verified else ""
        if ann.kind == "comment":
            header_lines.append(f"// {badge}NOTE ({ann.source}): {ann.value}")
        elif ann.kind == "decoded_value":
            header_lines.append(f"// {badge}DECODED ({ann.source}): {ann.value}")
        elif ann.kind == "tag":
            header_lines.append(f"// {badge}TAG: {ann.value}")
        elif ann.kind == "type":
            header_lines.append(f"// {badge}TYPE ({ann.source}): {ann.value}")

    # Graceful empty-CFG fallback
    if not cfg.blocks:
        if raw_disasm and raw_disasm.strip():
            header_lines.append("// CFG empty; falling back to raw disassembly")
            resolved_disasm = _apply_renames_to_raw_disasm(
                raw_disasm.strip(), addr_to_name, alias_to_name
            )
            return "\n".join(header_lines) + "\n" + resolved_disasm
        header_lines.append("// CFG empty; no instructions available")
        return "\n".join(header_lines) + f"\nvoid {func_name}(void) {{\n    /* empty CFG */\n}}"

    blocks_by_addr = {b.address: b for b in cfg.blocks}
    cfg_block_addrs = set(blocks_by_addr)
    entry_addr = cfg.address if cfg.address in blocks_by_addr else cfg.blocks[0].address

    # Compute predecessors
    preds: dict[int, set[int]] = defaultdict(set)
    for blk in cfg.blocks:
        if blk.jump_target is not None and blk.jump_target in cfg_block_addrs:
            preds[blk.jump_target].add(blk.address)
        if blk.fail_target is not None and blk.fail_target in cfg_block_addrs:
            preds[blk.fail_target].add(blk.address)

    # Summarize all blocks with ABI tracking & natural loop detection
    summaries, back_edges, loop_headers = _summarize_cfg_blocks(
        cfg,
        addr_to_name=addr_to_name,
        alias_to_name=alias_to_name,
        anns_by_addr=anns_by_addr,
    )

    ordered_addrs = _order_blocks(cfg.blocks, entry_addr)
    pos_index = {addr: idx for idx, addr in enumerate(ordered_addrs)}

    # Collect inferred struct fields accessed across the function
    all_struct_fields: list[str] = []
    for addr in ordered_addrs:
        for field_ref in summaries[addr].struct_accesses:
            if field_ref not in all_struct_fields:
                all_struct_fields.append(field_ref)
    if all_struct_fields:
        header_lines.append(
            f"// Struct fields accessed: {', '.join(all_struct_fields[:16])}"
        )

    # Summarize recovered natural loops
    if loop_headers:
        loop_desc = ", ".join(
            f"bb_{hdr:x} (from {', '.join(f'bb_{s:x}' for s in srcs)})"
            for hdr, srcs in loop_headers.items()
        )
        header_lines.append(f"// Loops: {loop_desc}")

    # Highlight structural anomalies
    for anomaly in detect_cfg_anomalies(cfg.blocks, summaries, entry_addr):
        header_lines.append(f"// [ANOMALY] {anomaly}")

    inlined: set[int] = set()
    emitted: set[int] = set()

    def _is_inlineable_leaf(target: int | None) -> bool:
        if target is None or target == entry_addr or target not in summaries:
            return False
        if target in emitted or target in inlined:
            return False
        if len(preds.get(target, set())) != 1:
            return False
        s = summaries[target]
        if s.is_loop_header:
            return False
        is_leaf = s.jump_target is None and s.fail_target is None
        return is_leaf and len(s.statements) <= 4

    def _emit_block_meta(summ: LiftedBlockSummary, indent: str) -> list[str]:
        meta_parts: list[str] = []
        if summ.strings:
            meta_parts.append("strings: " + ", ".join(f'"{s}"' for s in summ.strings[:4]))
        if summ.constants:
            meta_parts.append("consts: " + ", ".join(summ.constants[:4]))
        if summ.comments:
            meta_parts.append(" | ".join(summ.comments[:3]))
        if not meta_parts:
            return []
        return [f"{indent}// {' | '.join(meta_parts)}"]

    def _emit_inline_leaf(target: int, indent: str) -> list[str]:
        s = summaries[target]
        out: list[str] = []
        meta_bits: list[str] = [f"{s.label} (0x{s.address:x})"]
        if s.strings:
            meta_bits.append("strings: " + ", ".join(f'"{x}"' for x in s.strings[:4]))
        if s.constants:
            meta_bits.append("consts: " + ", ".join(s.constants[:4]))
        if s.comments:
            meta_bits.append(" | ".join(s.comments[:2]))
        out.append(f"{indent}// {' | '.join(meta_bits)}")
        for stmt in s.statements:
            out.append(f"{indent}{stmt}")
        if not s.is_return and not s.statements:
            out.append(f"{indent}return;")
        return out

    def _goto_line(src_addr: int, target: int, indent: str) -> str:
        is_back_edge = (src_addr, target) in back_edges or (
            target in pos_index and pos_index[target] <= pos_index.get(src_addr, -1)
        )
        if is_back_edge:
            return f"{indent}goto bb_{target:x}; /* loop */ // continue; // back-edge to bb_{target:x}"
        return f"{indent}goto bb_{target:x};"

    body_lines: list[str] = []

    for idx, addr in enumerate(ordered_addrs):
        if addr in inlined:
            continue
        emitted.add(addr)
        blk = blocks_by_addr[addr]
        summ = summaries[addr]

        if body_lines:
            body_lines.append("")
        hdr_tag = " /* loop header */" if summ.is_loop_header else ""
        body_lines.append(f"{summ.label}: // 0x{blk.address:x} (+{blk.size}B){hdr_tag}")
        body_lines.extend(_emit_block_meta(summ, "    "))

        jmp = blk.jump_target if blk.jump_target in cfg_block_addrs else None
        fail = blk.fail_target if blk.fail_target in cfg_block_addrs else None

        # Structured self-loop emission (`while (1) { ... continue; // back-edge to bb_... }`)
        if jmp == addr and fail != addr:
            body_lines.append("    while (1) {")
            for stmt in summ.statements:
                body_lines.append(f"        {stmt}")
            if summ.condition and fail is not None:
                body_lines.append(f"        if ({summ.condition}) {{")
                body_lines.append(f"            continue; // back-edge to bb_{addr:x}")
                body_lines.append("        }")
                body_lines.append("        break;")
            else:
                body_lines.append(f"        continue; // back-edge to bb_{addr:x}")
            body_lines.append("    }")
            if fail is not None:
                if _is_inlineable_leaf(fail):
                    inlined.add(fail)
                    body_lines.extend(_emit_inline_leaf(fail, "    "))
                else:
                    next_addr = ordered_addrs[idx + 1] if idx + 1 < len(ordered_addrs) else None
                    if next_addr != fail:
                        body_lines.append(_goto_line(addr, fail, "    "))
                    else:
                        body_lines.append(f"    // fallthrough -> bb_{fail:x}")
            continue

        for stmt in summ.statements:
            body_lines.append(f"    {stmt}")

        if jmp is not None and fail is not None:
            cond = summ.condition or f"cond_{summ.branch_mnemonic or 'branch'}"
            body_lines.append(f"    if ({cond}) {{")
            if _is_inlineable_leaf(jmp):
                inlined.add(jmp)
                body_lines.extend(_emit_inline_leaf(jmp, "        "))
            else:
                body_lines.append(_goto_line(addr, jmp, "        "))
            body_lines.append("    } else {")
            if _is_inlineable_leaf(fail):
                inlined.add(fail)
                body_lines.extend(_emit_inline_leaf(fail, "        "))
            else:
                body_lines.append(_goto_line(addr, fail, "        "))
            body_lines.append("    }")
        elif jmp is not None:
            if summ.condition:
                body_lines.append(f"    if ({summ.condition}) {{")
                if _is_inlineable_leaf(jmp):
                    inlined.add(jmp)
                    body_lines.extend(_emit_inline_leaf(jmp, "        "))
                else:
                    body_lines.append(_goto_line(addr, jmp, "        "))
                body_lines.append("    }")
            elif not summ.tail_call:
                body_lines.append(_goto_line(addr, jmp, "    "))
        elif fail is not None and not summ.is_return:
            next_addr = ordered_addrs[idx + 1] if idx + 1 < len(ordered_addrs) else None
            if next_addr != fail:
                body_lines.append(_goto_line(addr, fail, "    "))
            else:
                body_lines.append(f"    // fallthrough -> bb_{fail:x}")

    lines = list(header_lines)
    lines.append(f"void {func_name}(void) {{")
    lines.extend(body_lines)
    lines.append("}")
    return "\n".join(lines)
