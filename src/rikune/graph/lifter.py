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
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx",
    "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "x0": "x0", "w0": "x0",
    "x1": "x1", "w1": "x1",
    "x2": "x2", "w2": "x2",
    "x3": "x3", "w3": "x3",
    "x4": "x4", "w4": "x4",
    "x5": "x5", "w5": "x5",
    "r0": "r0", "r1": "r1", "r2": "r2", "r3": "r3",
}

_SYSV_ARG_ORDER = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_WIN64_ARG_ORDER = ("rcx", "rdx", "r8", "r9")
_ARM64_ARG_ORDER = ("x0", "x1", "x2", "x3", "x4", "x5")
_ARM32_ARG_ORDER = ("r0", "r1", "r2", "r3")
_RET_REGS = frozenset({"rax", "eax", "ax", "al", "x0", "w0", "r0"})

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


def _build_condition_expr(
    branch_mnem: str,
    branch_ops: list[str],
    last_cmp: tuple[str, str, str] | None,
) -> str:
    """Build a human-readable C predicate from a branch and its preceding flag-setter."""
    # ARM64 compare-and-branch instructions embed their own operand
    if branch_mnem == "cbz" and branch_ops:
        return f"{_format_imm_or_expr(branch_ops[0])} == 0"
    if branch_mnem == "cbnz" and branch_ops:
        return f"{_format_imm_or_expr(branch_ops[0])} != 0"
    if branch_mnem == "tbz" and len(branch_ops) >= 2:
        reg = _format_imm_or_expr(branch_ops[0])
        bit = _format_imm_or_expr(branch_ops[1])
        return f"(({reg} >> {bit}) & 1) == 0"
    if branch_mnem == "tbnz" and len(branch_ops) >= 2:
        reg = _format_imm_or_expr(branch_ops[0])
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
            return f"(unsigned){lhs} {cmp_op} {rhs}"
        return f"{lhs} {cmp_op} {rhs}"
    return f"{lhs} {cmp_op} {rhs}"


# ---------------------------------------------------------------------------
# Block summarization
# ---------------------------------------------------------------------------


def summarize_block(
    block: BasicBlock,
    *,
    addr_to_name: dict[int, str],
    alias_to_name: dict[str, str],
    anns_by_addr: dict[int, list[AnnotationRecord]],
    cfg_block_addrs: set[int],
) -> LiftedBlockSummary:
    """Lift a single BasicBlock into structured calls, predicates, strings, and statements."""
    label = f"bb_{block.address:x}"
    calls: list[str] = []
    call_targets: list[int] = []
    strings: list[str] = []
    constants: list[str] = []
    comments: list[str] = []
    statements: list[str] = []

    arg_regs: dict[str, str] = {}
    pushed_args: list[str] = []
    ret_reg_expr: str | None = None
    last_call_stmt_idx: int | None = None
    last_call_ret_reg: str = "eax"
    last_cmp: tuple[str, str, str] | None = None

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

        # --- Track data movement for arg hints and return value ---
        if mnem in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea", "adr", "adrp") and len(ops) >= 2:
            dst_raw = ops[0].strip().lower()
            dst_canon = _REG_CANON.get(dst_raw)
            src_expr = f'"{line_strings[0]}"' if line_strings else _format_imm_or_expr(ops[1])
            if dst_canon:
                if dst_canon == "rax" or (dst_canon == "x0" and mnem != "adrp") or dst_canon == "r0":
                    ret_reg_expr = src_expr
                if dst_canon in _SYSV_ARG_ORDER or dst_canon in _ARM64_ARG_ORDER or dst_canon in _ARM32_ARG_ORDER:
                    if mnem == "adrp" and not line_strings:
                        arg_regs[dst_canon] = f"page({src_expr})"
                    else:
                        arg_regs[dst_canon] = src_expr
            continue

        if mnem == "add" and len(ops) >= 3:
            dst_raw = ops[0].strip().lower()
            dst_canon = _REG_CANON.get(dst_raw)
            if dst_canon and line_strings:
                arg_regs[dst_canon] = f'"{line_strings[0]}"'
            continue

        if mnem in ("xor", "eor", "sub") and len(ops) >= 2:
            lhs_r = ops[0].strip().lower()
            rhs_r = ops[1].strip().lower()
            if lhs_r == rhs_r:
                dst_canon = _REG_CANON.get(lhs_r)
                if dst_canon:
                    if dst_canon in ("rax", "x0", "r0"):
                        ret_reg_expr = "0"
                    if dst_canon in _SYSV_ARG_ORDER or dst_canon in _ARM64_ARG_ORDER or dst_canon in _ARM32_ARG_ORDER:
                        arg_regs[dst_canon] = "0"
                continue

        if mnem == "push" and len(ops) == 1:
            tok = ops[0].strip()
            # Ignore standard prologue callee-saved register pushes
            if tok.lower() not in ("rbp", "ebp", "rbx", "ebx", "r12", "r13", "r14", "r15", "rsi", "rdi"):
                val = f'"{line_strings[0]}"' if line_strings else _format_imm_or_expr(tok)
                pushed_args.append(val)
            continue

        # --- Track comparisons / tests ---
        if mnem in ("cmp", "cmpl", "cmpq", "cmpw", "cmpb") and len(ops) >= 2:
            lhs = _format_imm_or_expr(ops[0])
            rhs = _format_imm_or_expr(ops[1])
            last_cmp = ("cmp", lhs, rhs)
            if lhs.lower() in _RET_REGS and last_call_stmt_idx is not None:
                _bind_call_return(statements, last_call_stmt_idx, lhs)
                last_call_stmt_idx = None
            continue

        if mnem in ("test", "testl", "testq", "testw", "testb", "tst") and len(ops) >= 2:
            lhs = _format_imm_or_expr(ops[0])
            rhs = _format_imm_or_expr(ops[1])
            if lhs.lower() == rhs.lower():
                last_cmp = ("test_self", lhs, rhs)
            else:
                last_cmp = ("test_mask", lhs, rhs)
            if lhs.lower() in _RET_REGS and last_call_stmt_idx is not None:
                _bind_call_return(statements, last_call_stmt_idx, lhs)
                last_call_stmt_idx = None
            continue

        if mnem in ("or", "and") and len(ops) >= 2 and ops[0].strip().lower() == ops[1].strip().lower():
            lhs = _format_imm_or_expr(ops[0])
            last_cmp = ("test_self", lhs, lhs)
            if lhs.lower() in _RET_REGS and last_call_stmt_idx is not None:
                _bind_call_return(statements, last_call_stmt_idx, lhs)
                last_call_stmt_idx = None
            continue

        if mnem == "subs" and len(ops) >= 3:
            last_cmp = ("cmp", _format_imm_or_expr(ops[1]), _format_imm_or_expr(ops[2]))
            continue

        if mnem == "ands" and len(ops) >= 3:
            lhs = _format_imm_or_expr(ops[1])
            rhs = _format_imm_or_expr(ops[2])
            kind = "test_self" if lhs.lower() == rhs.lower() else "test_mask"
            last_cmp = (kind, lhs, rhs)
            continue

        # --- Function calls ---
        if mnem in _CALL_MNEMONICS:
            target_name, target_addr = resolve_symbol_name(op_str, inline_cmt, addr_to_name, alias_to_name)
            args_str = _collect_call_args(arg_regs, pushed_args)
            call_expr = f"{target_name}({args_str})"
            calls.append(target_name)
            if target_addr is not None:
                call_targets.append(target_addr)
            last_call_stmt_idx = len(statements)
            last_call_ret_reg = "x0" if mnem in ("bl", "blr") else "eax"
            statements.append(f"{call_expr};")
            # Clear volatile arg state; return value now comes from this call
            arg_regs.clear()
            pushed_args.clear()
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
            condition = _build_condition_expr(mnem, ops, last_cmp)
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
                args_str = _collect_call_args(arg_regs, pushed_args)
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
                return_expr = ret_reg_expr
                statements.append(f"return {ret_reg_expr};")
            else:
                statements.append("return;")
            continue

    # If block has no statements but has notable strings/comments, preserve a compact hint
    if not statements and not condition and block.jump_target is None and block.fail_target is None:
        if strings:
            statements.append(f'/* refs: {", ".join(repr(s) for s in strings[:3])} */')
        elif block.instructions:
            statements.append("/* ... */")

    return LiftedBlockSummary(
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
    )


def _bind_call_return(statements: list[str], idx: int, reg_name: str) -> None:
    if 0 <= idx < len(statements):
        stmt = statements[idx]
        if not stmt.startswith(f"{reg_name} = ") and not stmt.startswith("return "):
            statements[idx] = f"{reg_name} = {stmt}"


def _collect_call_args(arg_regs: dict[str, str], pushed_args: list[str]) -> str:
    if any(r in arg_regs for r in ("x0", "x1", "x2", "x3", "x4", "x5")):
        order: tuple[str, ...] = _ARM64_ARG_ORDER
    elif any(r in arg_regs for r in ("rdi", "rsi")):
        order = _SYSV_ARG_ORDER
    elif any(r in arg_regs for r in ("rcx", "rdx", "r8", "r9")):
        order = _WIN64_ARG_ORDER
    elif any(r in arg_regs for r in ("r0", "r1", "r2", "r3")):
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

    # Summarize all blocks
    summaries: dict[int, LiftedBlockSummary] = {
        blk.address: summarize_block(
            blk,
            addr_to_name=addr_to_name,
            alias_to_name=alias_to_name,
            anns_by_addr=anns_by_addr,
            cfg_block_addrs=cfg_block_addrs,
        )
        for blk in cfg.blocks
    }

    # Highlight structural anomalies
    for anomaly in detect_cfg_anomalies(cfg.blocks, summaries, entry_addr):
        header_lines.append(f"// [ANOMALY] {anomaly}")

    ordered_addrs = _order_blocks(cfg.blocks, entry_addr)
    pos_index = {addr: idx for idx, addr in enumerate(ordered_addrs)}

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
        is_back_edge = target in pos_index and pos_index[target] <= pos_index.get(src_addr, -1)
        loop_note = " /* loop */" if is_back_edge else ""
        return f"{indent}goto bb_{target:x};{loop_note}"

    body_lines: list[str] = []

    for idx, addr in enumerate(ordered_addrs):
        if addr in inlined:
            continue
        emitted.add(addr)
        blk = blocks_by_addr[addr]
        summ = summaries[addr]

        if body_lines:
            body_lines.append("")
        body_lines.append(f"{summ.label}: // 0x{blk.address:x} (+{blk.size}B)")
        body_lines.extend(_emit_block_meta(summ, "    "))

        for stmt in summ.statements:
            body_lines.append(f"    {stmt}")

        jmp = blk.jump_target if blk.jump_target in cfg_block_addrs else None
        fail = blk.fail_target if blk.fail_target in cfg_block_addrs else None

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
