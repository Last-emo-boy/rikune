"""Strictly defensive static source-to-sink data-flow & missing-validation auditor."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, Field

from rikune.core.models import BasicBlock, CallGraphEdge, CfgResult

# ---------------------------------------------------------------------------
# Public Pydantic Models
# ---------------------------------------------------------------------------


class TaintFlowFinding(BaseModel):
    severity: Literal["high", "medium", "low", "info"]
    category: str
    function_name: str
    function_addr: int
    source_kind: str
    sink_name: str
    sink_block_addr: int
    sink_block_hex: str
    tainted_path_blocks: list[str] = Field(default_factory=list)
    has_bounds_guard: bool = False
    summary: str
    remediation: str


class StaticTaintAuditReport(BaseModel):
    functions_audited: int
    findings: list[TaintFlowFinding] = Field(default_factory=list)
    call_chains: list[dict[str, Any]] = Field(default_factory=list)
    summary: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Architecture & Instruction Parsing Tables (x86_64 + ARM64)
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
        "tbz",
        "tbnz",
        "csel",
        "movz",
        "movk",
        "movn",
        "ldr",
        "ldrb",
        "ldrh",
        "str",
        "strb",
        "strh",
        "stp",
        "ldp",
        "adrp",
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

_ZERO_REGS = frozenset({"xzr", "wzr"})
_CALL_MNEMS = frozenset({"call", "callq", "bl", "blr"})
_COND_BRANCH_MNEMS = frozenset(
    {
        "je", "jz", "jne", "jnz",
        "jg", "jnle", "jge", "jnl", "jl", "jnge", "jle", "jng",
        "ja", "jnbe", "jae", "jnb", "jnc", "jb", "jnae", "jc", "jbe", "jna",
        "js", "jns", "jo", "jno",
        "b.eq", "beq", "b.ne", "bne",
        "b.gt", "bgt", "b.ge", "bge", "b.lt", "blt", "b.le", "ble",
        "b.hi", "bhi", "b.hs", "b.cs", "bhs", "b.lo", "b.cc", "blo", "b.ls", "bls",
        "b.mi", "bmi", "b.pl", "bpl", "b.vs", "b.vc",
        "cbz", "cbnz", "tbz", "tbnz",
    }
)
_CMP_MNEMS = frozenset({"cmp", "cmpl", "cmpq", "cmpw", "cmpb", "cmn", "subs", "sub", "test", "tst", "ands"})
_MOV_MNEMS = frozenset(
    {
        "mov", "movq", "movl", "movw", "movb", "movabs",
        "movzx", "movzbl", "movzwl", "movzbq", "movzwq",
        "movsx", "movsxd", "movsbl", "movswl", "movslq",
        "movz", "movn", "uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw",
    }
)
_ARITH_MNEMS = frozenset(
    {
        "add", "addq", "addl", "sub", "subq", "subl", "subs",
        "imul", "mul", "shl", "sal", "shr", "sar", "lsl", "lsr", "asr",
        "and", "or", "orr", "xor", "eor", "inc", "dec", "neg", "not",
    }
)

_X86_ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_ARM64_ARG_REGS = ("x0", "x1", "x2", "x3", "x4", "x5")

# ---------------------------------------------------------------------------
# Source & Sink Specifications (Strictly Defensive)
# ---------------------------------------------------------------------------

# Maps normalized source API name -> (canonical_source_kind, buffer_arg_indices, taints_return_value)
_UNTRUSTED_SOURCES: dict[str, tuple[str, tuple[int, ...], bool]] = {
    "recv": ("recv", (1,), True),
    "recvfrom": ("recv", (1,), True),
    "recvmsg": ("recv", (1,), True),
    "read": ("read", (1,), True),
    "pread": ("read", (1,), True),
    "fread": ("read", (0,), True),
    "fgets": ("fgets", (0,), True),
    "gets": ("fgets", (0,), True),
    "getline": ("fgets", (0,), True),
    "getdelim": ("fgets", (0,), True),
    "getenv": ("getenv", (), True),
    "secure_getenv": ("getenv", (), True),
    "scanf": ("scanf", (1, 2), False),
    "fscanf": ("scanf", (2, 3), False),
    "sscanf": ("scanf", (2, 3), False),
    "vscanf": ("scanf", (1,), False),
}

# Taint-propagating string/parsing helper APIs: return value inherits taint from arg0
_TAINT_PROPAGATORS = frozenset(
    {
        "strlen", "strnlen", "wcslen",
        "strdup", "strndup", "strchr", "strrchr", "strstr", "strpbrk", "strtok",
        "atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull",
        "basename", "dirname", "memchr",
    }
)

# Buffer-copying functions that propagate taint from src -> dst buffer (in addition to sink checks)
_BUF_PROPAGATE_DEST: dict[str, tuple[int, int]] = {
    "strcpy": (0, 1),
    "stpcpy": (0, 1),
    "strcat": (0, 1),
    "strncpy": (0, 1),
    "strncat": (0, 1),
    "strlcpy": (0, 1),
    "strlcat": (0, 1),
    "memcpy": (0, 1),
    "memmove": (0, 1),
    "sprintf": (0, 2),
    "snprintf": (0, 3),
}


@dataclass(frozen=True)
class _SinkSpec:
    name: str
    category: str
    # Ordered list of (arg_index, role_label, category_override_or_None)
    checked_args: tuple[tuple[int, str, str | None], ...]
    unconditional: bool = False
    requires_arith_or_api: bool = False
    remediation: str = ""


_REMEDIATION_STRCPY = (
    "Replace unbounded string copy (`strcpy`/`strcat`) with bounded `strlcpy`/`strlcat` or "
    "`snprintf` using the exact destination buffer capacity, and verify truncation/null termination."
)
_REMEDIATION_GETS = (
    "Remove `gets` completely (deprecated and unbounded); replace with `fgets(buf, sizeof(buf), stdin)` "
    "and validate the resulting string length."
)
_REMEDIATION_SPRINTF = (
    "Replace `sprintf`/`vsprintf` with `snprintf`/`vsnprintf` passing the destination buffer size, "
    "use a compile-time constant format literal, and check the return value for truncation."
)
_REMEDIATION_MEMCPY = (
    "Validate that the copy length is non-negative and bounded by both destination buffer capacity "
    "and source buffer length before calling `memcpy`/`memmove`."
)
_REMEDIATION_CMD = (
    "Avoid shell invocation via `system`/`popen` with untrusted input; use `execve`/`posix_spawn` "
    "with a fixed executable path, explicit `argv` array, and strict allowlist validation."
)
_REMEDIATION_EXEC = (
    "Validate and strictly allowlist executable paths and argument vectors before invoking `exec*` "
    "APIs; never pass untrusted input directly as the command or interpreter path."
)
_REMEDIATION_FMT = (
    "Always pass a compile-time constant format string literal (e.g., `printf(\"%s\", value)`) "
    "instead of passing untrusted or caller-controlled data as the format argument."
)
_REMEDIATION_ALLOC = (
    "Check arithmetic on untrusted size values for integer overflow/underflow and enforce an "
    "explicit upper bound before calling memory allocation APIs."
)

_SINK_SPECS: dict[str, _SinkSpec] = {
    "strcpy": _SinkSpec("strcpy", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "stpcpy": _SinkSpec("stpcpy", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "wcscpy": _SinkSpec("wcscpy", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "lstrcpy": _SinkSpec("lstrcpy", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "lstrcpya": _SinkSpec("lstrcpya", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "lstrcpyw": _SinkSpec("lstrcpyw", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "strcat": _SinkSpec("strcat", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "wcscat": _SinkSpec("wcscat", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "lstrcat": _SinkSpec("lstrcat", "buffer_overflow_risk", ((1, "src", None),), remediation=_REMEDIATION_STRCPY),
    "gets": _SinkSpec("gets", "buffer_overflow_risk", ((0, "dst", None),), unconditional=True, remediation=_REMEDIATION_GETS),
    "sprintf": _SinkSpec(
        "sprintf",
        "buffer_overflow_risk",
        ((1, "fmt", "format_string_risk"), (2, "arg", "buffer_overflow_risk"), (3, "arg", "buffer_overflow_risk")),
        remediation=_REMEDIATION_SPRINTF,
    ),
    "vsprintf": _SinkSpec(
        "vsprintf",
        "buffer_overflow_risk",
        ((1, "fmt", "format_string_risk"), (2, "arg", "buffer_overflow_risk")),
        remediation=_REMEDIATION_SPRINTF,
    ),
    "memcpy": _SinkSpec(
        "memcpy",
        "buffer_overflow_risk",
        ((2, "len", None), (1, "src", None)),
        remediation=_REMEDIATION_MEMCPY,
    ),
    "memmove": _SinkSpec(
        "memmove",
        "buffer_overflow_risk",
        ((2, "len", None), (1, "src", None)),
        remediation=_REMEDIATION_MEMCPY,
    ),
    "bcopy": _SinkSpec(
        "bcopy",
        "buffer_overflow_risk",
        ((2, "len", None), (0, "src", None)),
        remediation=_REMEDIATION_MEMCPY,
    ),
    "system": _SinkSpec("system", "command_injection_risk", ((0, "command", None),), remediation=_REMEDIATION_CMD),
    "popen": _SinkSpec("popen", "command_injection_risk", ((0, "command", None),), remediation=_REMEDIATION_CMD),
    "_popen": _SinkSpec("_popen", "command_injection_risk", ((0, "command", None),), remediation=_REMEDIATION_CMD),
    "wpopen": _SinkSpec("wpopen", "command_injection_risk", ((0, "command", None),), remediation=_REMEDIATION_CMD),
    "execve": _SinkSpec("execve", "command_injection_risk", ((0, "path", None), (1, "argv", None)), remediation=_REMEDIATION_EXEC),
    "execl": _SinkSpec("execl", "command_injection_risk", ((0, "path", None), (1, "arg", None)), remediation=_REMEDIATION_EXEC),
    "execlp": _SinkSpec("execlp", "command_injection_risk", ((0, "path", None), (1, "arg", None)), remediation=_REMEDIATION_EXEC),
    "execv": _SinkSpec("execv", "command_injection_risk", ((0, "path", None), (1, "argv", None)), remediation=_REMEDIATION_EXEC),
    "execvp": _SinkSpec("execvp", "command_injection_risk", ((0, "path", None), (1, "argv", None)), remediation=_REMEDIATION_EXEC),
    "posix_spawn": _SinkSpec("posix_spawn", "command_injection_risk", ((1, "path", None), (4, "argv", None)), remediation=_REMEDIATION_EXEC),
    "winexec": _SinkSpec("winexec", "command_injection_risk", ((0, "command", None),), remediation=_REMEDIATION_CMD),
    "printf": _SinkSpec("printf", "format_string_risk", ((0, "fmt", None),), remediation=_REMEDIATION_FMT),
    "vprintf": _SinkSpec("vprintf", "format_string_risk", ((0, "fmt", None),), remediation=_REMEDIATION_FMT),
    "fprintf": _SinkSpec("fprintf", "format_string_risk", ((1, "fmt", None),), remediation=_REMEDIATION_FMT),
    "dprintf": _SinkSpec("dprintf", "format_string_risk", ((1, "fmt", None),), remediation=_REMEDIATION_FMT),
    "syslog": _SinkSpec("syslog", "format_string_risk", ((1, "fmt", None),), remediation=_REMEDIATION_FMT),
    "snprintf": _SinkSpec("snprintf", "format_string_risk", ((2, "fmt", None),), remediation=_REMEDIATION_FMT),
    "vsnprintf": _SinkSpec("vsnprintf", "format_string_risk", ((2, "fmt", None),), remediation=_REMEDIATION_FMT),
    "malloc": _SinkSpec(
        "malloc",
        "integer_size_risk",
        ((0, "size", None),),
        requires_arith_or_api=True,
        remediation=_REMEDIATION_ALLOC,
    ),
    "calloc": _SinkSpec(
        "calloc",
        "integer_size_risk",
        ((0, "nmemb", None), (1, "size", None)),
        requires_arith_or_api=True,
        remediation=_REMEDIATION_ALLOC,
    ),
    "realloc": _SinkSpec(
        "realloc",
        "integer_size_risk",
        ((1, "size", None),),
        requires_arith_or_api=True,
        remediation=_REMEDIATION_ALLOC,
    ),
}

_API_SOURCE_KINDS = frozenset({"recv", "read", "fgets", "getenv", "scanf"})

_SEVERITY_RANK: dict[str, int] = {"high": 3, "medium": 2, "low": 1, "info": 0}


# ---------------------------------------------------------------------------
# Instruction & Symbol Normalization Helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ParsedInsn:
    raw: str
    mnemonic: str
    operands: tuple[str, ...]
    op_str: str
    comment: str | None


def _split_inline_comment(line: str) -> tuple[str, str | None]:
    in_double = False
    in_single = False
    for idx, ch in enumerate(line):
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif not in_double and not in_single:
            if ch == ";":
                return line[:idx].strip(), line[idx + 1 :].strip()
            if ch == "#" and idx > 0 and line[idx - 1].isspace():
                # Avoid splitting ARM immediate `#0x10`
                rest = line[idx + 1 :].lstrip()
                if not re.match(r"^[+-]?(?:0x[0-9a-fA-F]+|\d+)\b", rest):
                    return line[:idx].strip(), rest
    return line.strip(), None


def _split_operands(op_str: str) -> tuple[str, ...]:
    if not op_str:
        return ()
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in op_str:
        if ch in "([":
            depth += 1
        elif ch in ")]" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            tok = "".join(cur).strip()
            if tok:
                parts.append(tok)
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return tuple(parts)


def _parse_instruction(line: str) -> _ParsedInsn | None:
    body, comment = _split_inline_comment(line)
    if not body:
        return None
    m = _ADDR_PREFIX_RE.match(body)
    if m:
        body = body[m.end() :].strip()
    if not body:
        return None
    tokens = body.split(None, 1)
    mnem = tokens[0].lower()
    op_str = tokens[1].strip() if len(tokens) > 1 else ""
    return _ParsedInsn(
        raw=line,
        mnemonic=mnem,
        operands=_split_operands(op_str),
        op_str=op_str,
        comment=comment,
    )


def _detect_cfg_arch(cfg: CfgResult) -> Literal["x86_64", "arm64"]:
    arm_score = 0
    x86_score = 0
    for blk in cfg.blocks:
        for line in blk.instructions:
            insn = _parse_instruction(line)
            if insn is None:
                continue
            if insn.mnemonic in _ARM64_MNEM_HINTS:
                arm_score += 2
            if _ARM64_REG_RE.search(insn.op_str):
                arm_score += 1
            if re.search(r"\b(?:r[abcd]x|r[sd]i|r[bs]p|e[abcd]x|e[sd]i)\b", insn.op_str, re.I):
                x86_score += 2
    return "arm64" if arm_score > x86_score else "x86_64"


def _canon_reg(op: str) -> str | None:
    low = op.strip().lower()
    return _REG_CANON.get(low)


def _parse_imm(op: str) -> int | None:
    m = _IMM_RE.match(op.strip())
    if not m:
        return None
    sign = -1 if m.group(1) == "-" else 1
    if m.group(2) is not None:
        return sign * int(m.group(2), 16)
    return sign * int(m.group(3), 10)


def _canon_mem_slot(op: str) -> tuple[str | None, str | None]:
    """Parse memory operand into `(slot_key, base_reg)` e.g. `[rbp - 0x10]` -> `('mem:rbp-0x10', 'rbp')`."""
    m = _MEM_OP_RE.match(op.strip())
    if not m:
        return None, None
    inner = m.group(1).strip()

    # RIP-relative (constant data / rodata string)
    if re.match(r"^rip\b", inner, re.IGNORECASE):
        return None, "rip"

    mx = _X86_BASE_DISP_RE.match(inner)
    if mx:
        base = _canon_reg(mx.group(1))
        if base is None:
            return None, None
        if mx.group(2) and mx.group(3):
            disp = _parse_imm(mx.group(3))
            if disp is not None:
                signed = disp if mx.group(2) == "+" else -disp
                sign_ch = "+" if signed >= 0 else "-"
                return f"mem:{base}{sign_ch}0x{abs(signed):x}", base
        return f"mem:{base}+0x0", base

    ma = _ARM_BASE_DISP_RE.match(inner)
    if ma:
        base = _canon_reg(ma.group(1))
        disp = _parse_imm(ma.group(2))
        if base is not None and disp is not None:
            sign_ch = "+" if disp >= 0 else "-"
            return f"mem:{base}{sign_ch}0x{abs(disp):x}", base

    return None, None


def _normalize_api_name(raw: str) -> str:
    """Normalize disassembly call targets (`sym.imp.strcpy`, `strcpy@plt`, `_strcpy`) -> `strcpy`."""
    s = raw.strip()
    if not s:
        return ""
    # Strip trailing punctuation / annotations like `strcpy@plt`, `strcpy@@GLIBC_2.2.5`, `<strcpy@plt>`
    s = s.strip("<>()[]")
    if "@@" in s:
        s = s.split("@@", 1)[0]
    if "@" in s:
        s = s.split("@", 1)[0]
    low = s.lower()
    for prefix in (
        "sym.imp._",
        "sym.imp.",
        "reloc.",
        "imp._",
        "imp.",
        "plt.",
        "sym._",
        "sym.",
        "j__",
        "j_",
        "__",
    ):
        if low.startswith(prefix):
            low = low[len(prefix) :]
            break
    # Handle fortified libc wrappers (`__strcpy_chk` -> `strcpy`, `__memcpy_chk` -> `memcpy`)
    if low.endswith("_chk"):
        candidate = low[:-4].lstrip("_")
        if candidate in _SINK_SPECS or candidate in _UNTRUSTED_SOURCES:
            return candidate
    if low.startswith("_") and low[1:] in (_SINK_SPECS.keys() | _UNTRUSTED_SOURCES.keys() | _TAINT_PROPAGATORS):
        low = low[1:]
    return low


def _extract_call_target_name(
    insn: _ParsedInsn,
    symbol_map: dict[int, str] | None = None,
) -> str | None:
    """Extract normalized callee symbol name from a call instruction's operand or inline comment."""
    candidates: list[str] = []
    if insn.operands:
        op0 = insn.operands[0].strip()
        # Handle Capstone/objdump style `0x401030 <strcpy@plt>`
        angle = re.search(r"<([^>]+)>", insn.op_str)
        if angle:
            candidates.append(angle.group(1))
        if symbol_map and _IMM_RE.match(op0):
            target_addr = _parse_imm(op0)
            if target_addr is not None and target_addr in symbol_map:
                candidates.append(symbol_map[target_addr])
        if not _IMM_RE.match(op0) and not op0.startswith("["):
            candidates.append(op0)
    if insn.comment:
        # e.g., `; sym.imp.strcpy` or `; strcpy(dst, src)`
        first_tok = re.split(r"[\s(]", insn.comment.strip(), maxsplit=1)[0]
        if first_tok:
            candidates.append(first_tok)
        for token in re.findall(r"[A-Za-z_][\w.@]*", insn.comment):
            candidates.append(token)

    for cand in candidates:
        norm = _normalize_api_name(cand)
        if norm in _SINK_SPECS or norm in _UNTRUSTED_SOURCES or norm in _TAINT_PROPAGATORS:
            return norm
    if candidates:
        return _normalize_api_name(candidates[0])
    return None


# ---------------------------------------------------------------------------
# Intra-Procedural Taint State & Propagation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _TaintTag:
    sources: frozenset[str]
    guarded: bool = False
    arith_derived: bool = False

    def merge(self, other: _TaintTag) -> _TaintTag:
        # Sound merge: guarded only if guarded on ALL reaching paths
        return _TaintTag(
            sources=self.sources | other.sources,
            guarded=self.guarded and other.guarded,
            arith_derived=self.arith_derived or other.arith_derived,
        )

    def with_guard(self) -> _TaintTag:
        return _TaintTag(
            sources=self.sources,
            guarded=True,
            arith_derived=self.arith_derived,
        )

    def with_arith(self) -> _TaintTag:
        return _TaintTag(
            sources=self.sources,
            guarded=self.guarded,
            arith_derived=True,
        )


@dataclass
class _TaintState:
    taint: dict[str, _TaintTag] = field(default_factory=dict)
    ptr_targets: dict[str, str] = field(default_factory=dict)
    const_vals: dict[str, int] = field(default_factory=dict)
    # Tracks most recent non-null comparison's tainted sources within the block
    pending_guard_sources: frozenset[str] = frozenset()
    pending_guard_is_bounds: bool = False

    def copy(self) -> _TaintState:
        return _TaintState(
            taint=dict(self.taint),
            ptr_targets=dict(self.ptr_targets),
            const_vals=dict(self.const_vals),
            pending_guard_sources=self.pending_guard_sources,
            pending_guard_is_bounds=self.pending_guard_is_bounds,
        )

    def merge_from(self, incoming: _TaintState) -> bool:
        """Join `incoming` into `self`; return True if state changed."""
        changed = False
        for loc, inc_tag in incoming.taint.items():
            cur = self.taint.get(loc)
            if cur is None:
                self.taint[loc] = inc_tag
                changed = True
            else:
                merged = cur.merge(inc_tag)
                if merged != cur:
                    self.taint[loc] = merged
                    changed = True
        for reg, slot in incoming.ptr_targets.items():
            if reg not in self.ptr_targets:
                self.ptr_targets[reg] = slot
                changed = True
        return changed


def _read_operand_taint(state: _TaintState, op: str) -> _TaintTag | None:
    reg = _canon_reg(op)
    if reg is not None:
        if reg in _ZERO_REGS:
            return None
        tag = state.taint.get(reg)
        if tag is not None:
            return tag
        # If register holds pointer to a tainted stack slot, read inherits that slot's taint
        pointed = state.ptr_targets.get(reg)
        if pointed is not None:
            return state.taint.get(pointed)
        return None

    slot, base = _canon_mem_slot(op)
    if base == "rip":
        return None
    if slot is not None and slot in state.taint:
        return state.taint[slot]
    if base is not None and base not in ("rbp", "rsp", "sp", "x29"):
        # Dereferencing a tainted pointer like `[rdi]`
        return state.taint.get(base)
    return None


def _apply_bounds_guard(state: _TaintState, guarded_sources: frozenset[str]) -> None:
    if not guarded_sources:
        return
    for loc, tag in list(state.taint.items()):
        if tag.sources & guarded_sources:
            state.taint[loc] = tag.with_guard()


def _pick_primary_source(sources: frozenset[str]) -> str:
    # Prefer concrete input API sources over generic arg1..arg4
    api_order = ("recv", "read", "getenv", "fgets", "scanf")
    for api in api_order:
        if api in sources:
            return api
    for arg in ("arg1", "arg2", "arg3", "arg4"):
        if arg in sources:
            return arg
    return sorted(sources)[0] if sources else "arg1"


def _compute_severity(
    spec: _SinkSpec,
    category: str,
    tag: _TaintTag | None,
    has_bounds_guard: bool,
    len_is_const: bool,
) -> Literal["high", "medium", "low", "info"]:
    if spec.unconditional:
        return "high"
    if category == "command_injection_risk":
        return "medium" if has_bounds_guard else "high"
    if category == "format_string_risk":
        return "medium" if has_bounds_guard else "high"
    if category == "integer_size_risk":
        return "low" if has_bounds_guard else "medium"
    # buffer_overflow_risk
    if spec.name in ("strcpy", "stpcpy", "strcat", "wcscpy", "wcscat", "lstrcpy", "lstrcpya", "lstrcpyw", "lstrcat", "sprintf", "vsprintf"):
        return "medium" if has_bounds_guard else "high"
    # memcpy / memmove / bcopy
    if has_bounds_guard:
        return "low"
    if len_is_const:
        return "medium"
    return "high"


def _step_instruction(
    insn: _ParsedInsn,
    state: _TaintState,
    arch: Literal["x86_64", "arm64"],
    cfg: CfgResult,
    block: BasicBlock,
    path_hex: list[str],
    findings: list[TaintFlowFinding],
    called_sources: set[str],
    called_sinks: set[str],
    symbol_map: dict[int, str] | None = None,
) -> None:
    mnem = insn.mnemonic
    ops = insn.operands
    arg_regs = _ARM64_ARG_REGS if arch == "arm64" else _X86_ARG_REGS
    ret_reg = "x0" if arch == "arm64" else "rax"

    # 1. Calls to sources, sinks, and propagators
    if mnem in _CALL_MNEMS:
        callee = _extract_call_target_name(insn, symbol_map=symbol_map)
        if not callee:
            # Unknown indirect/direct call: clear return value taint conservatively
            state.taint.pop(ret_reg, None)
            state.ptr_targets.pop(ret_reg, None)
            state.const_vals.pop(ret_reg, None)
            return

        # 1a. Check sensitive sink BEFORE overwriting return register
        spec = _SINK_SPECS.get(callee)
        if spec is not None:
            called_sinks.add(callee)
            if spec.unconditional:
                findings.append(
                    TaintFlowFinding(
                        severity="high",
                        category=spec.category,
                        function_name=cfg.name,
                        function_addr=cfg.address,
                        source_kind="fgets" if callee == "gets" else "arg1",
                        sink_name=callee,
                        sink_block_addr=block.address,
                        sink_block_hex=f"0x{block.address:x}",
                        tainted_path_blocks=list(path_hex),
                        has_bounds_guard=False,
                        summary=(
                            f"Unbounded `{callee}` call in `{cfg.name}` at 0x{block.address:x} "
                            f"poses a high {spec.category.replace('_', ' ')}."
                        ),
                        remediation=spec.remediation,
                    )
                )
            else:
                # Check if length argument (index 2 for memcpy/memmove) is a known constant
                len_is_const = False
                if callee in ("memcpy", "memmove", "bcopy") and len(arg_regs) > 2:
                    len_reg = arg_regs[2]
                    len_is_const = len_reg in state.const_vals and len_reg not in state.taint

                matched_finding = False
                for arg_idx, role_label, cat_override in spec.checked_args:
                    if arg_idx >= len(arg_regs):
                        continue
                    areg = arg_regs[arg_idx]
                    tag = _read_operand_taint(state, areg)
                    if tag is None:
                        continue
                    if spec.requires_arith_or_api and not (
                        tag.arith_derived or bool(tag.sources & _API_SOURCE_KINDS)
                    ):
                        continue

                    category = cat_override or spec.category
                    # A bounds guard applies if this tag was guarded (or for memcpy src, if len was guarded)
                    has_guard = tag.guarded
                    if not has_guard and callee in ("memcpy", "memmove", "bcopy") and role_label == "src":
                        len_tag = _read_operand_taint(state, arg_regs[2])
                        if len_tag is not None and len_tag.guarded:
                            has_guard = True

                    severity = _compute_severity(spec, category, tag, has_guard, len_is_const)
                    src_kind = _pick_primary_source(tag.sources)
                    guard_note = (
                        "with a bounds comparison guard on path"
                        if has_guard
                        else "without a detected bounds/length validation guard"
                    )
                    findings.append(
                        TaintFlowFinding(
                            severity=severity,
                            category=category,
                            function_name=cfg.name,
                            function_addr=cfg.address,
                            source_kind=src_kind,
                            sink_name=callee,
                            sink_block_addr=block.address,
                            sink_block_hex=f"0x{block.address:x}",
                            tainted_path_blocks=list(path_hex),
                            has_bounds_guard=has_guard,
                            summary=(
                                f"Tainted `{src_kind}` flows into `{callee}` ({role_label} arg) "
                                f"in `{cfg.name}` at 0x{block.address:x} {guard_note}."
                            ),
                            remediation=spec.remediation,
                        )
                    )
                    matched_finding = True
                    # Report most critical tainted argument per sink call site
                    if matched_finding:
                        break

        # 1b. Buffer-copy propagation (e.g. strcpy(buf, arg1) taints buf for downstream system(buf))
        if callee in _BUF_PROPAGATE_DEST:
            dst_idx, src_idx = _BUF_PROPAGATE_DEST[callee]
            src_tag = _read_operand_taint(state, arg_regs[src_idx])
            if src_tag is not None:
                dst_reg = arg_regs[dst_idx]
                dst_slot = state.ptr_targets.get(dst_reg)
                if dst_slot is not None:
                    state.taint[dst_slot] = src_tag
                state.taint[dst_reg] = src_tag

        # 1c. Untrusted input API sources
        if callee in _UNTRUSTED_SOURCES:
            src_kind, buf_indices, taints_ret = _UNTRUSTED_SOURCES[callee]
            called_sources.add(callee)
            new_tag = _TaintTag(sources=frozenset({src_kind}), guarded=False)
            for b_idx in buf_indices:
                if b_idx < len(arg_regs):
                    b_reg = arg_regs[b_idx]
                    slot = state.ptr_targets.get(b_reg)
                    if slot is not None:
                        state.taint[slot] = new_tag
                    state.taint[b_reg] = new_tag
            if taints_ret:
                state.taint[ret_reg] = new_tag
                state.ptr_targets.pop(ret_reg, None)
                state.const_vals.pop(ret_reg, None)
            else:
                state.taint.pop(ret_reg, None)
                state.const_vals.pop(ret_reg, None)
            return

        # 1d. Taint-propagating helpers (`strlen`, `strdup`, `atoi`, ...)
        if callee in _TAINT_PROPAGATORS:
            arg0_tag = _read_operand_taint(state, arg_regs[0])
            if arg0_tag is not None:
                state.taint[ret_reg] = arg0_tag
            else:
                state.taint.pop(ret_reg, None)
            state.ptr_targets.pop(ret_reg, None)
            state.const_vals.pop(ret_reg, None)
            return

        # Default call: clear return register
        state.taint.pop(ret_reg, None)
        state.ptr_targets.pop(ret_reg, None)
        state.const_vals.pop(ret_reg, None)
        return

    # 2. Comparisons / Tests -> track pending bounds guard (distinguishing null checks from bounds checks)
    if mnem in _CMP_MNEMS:
        if len(ops) >= 2:
            op0, op1 = ops[0], ops[1]
            t0 = _read_operand_taint(state, op0)
            t1 = _read_operand_taint(state, op1)
            combined_sources: frozenset[str] = frozenset()
            if t0 is not None:
                combined_sources |= t0.sources
            if t1 is not None:
                combined_sources |= t1.sources

            if combined_sources:
                r0 = _canon_reg(op0)
                r1 = _canon_reg(op1)
                imm1 = _parse_imm(op1)
                # Pure null/zero checks (`test rax, rax`, `cmp rax, 0`) are NOT buffer bounds checks
                is_null_check = (
                    (mnem in ("test", "tst") and r0 is not None and r0 == r1)
                    or (mnem in ("cmp", "cmpl", "cmpq", "cmpw", "cmpb", "subs") and imm1 == 0)
                )
                state.pending_guard_sources = combined_sources
                state.pending_guard_is_bounds = not is_null_check
        # Note: `sub` / `subs` with 3 operands on ARM64 or 2 operands on x86 also modifies dst;
        # fall through only for `sub`/`subs` arithmetic below, otherwise return.
        if mnem not in ("sub", "subs"):
            return

    # 3. Conditional branch -> commit pending bounds guard
    if mnem in _COND_BRANCH_MNEMS:
        if mnem in ("cbz", "cbnz", "tbz", "tbnz"):
            # `cbz`/`cbnz` is a zero/null check, not an upper-bound length check
            return
        if state.pending_guard_is_bounds and state.pending_guard_sources:
            _apply_bounds_guard(state, state.pending_guard_sources)
        state.pending_guard_sources = frozenset()
        state.pending_guard_is_bounds = False
        return

    # 4. Conditional clamping (`cmov*` / `csel` after a bounds comparison)
    if mnem.startswith("cmov") or mnem == "csel":
        if state.pending_guard_is_bounds and state.pending_guard_sources:
            _apply_bounds_guard(state, state.pending_guard_sources)
        if ops:
            dst = _canon_reg(ops[0])
            if dst is not None and len(ops) >= 2:
                src_t = _read_operand_taint(state, ops[1])
                cur_t = state.taint.get(dst)
                if cur_t is not None and src_t is not None:
                    state.taint[dst] = cur_t.merge(src_t)
                elif src_t is not None:
                    state.taint[dst] = src_t
        return

    # 5. Effective address calculation (`lea rdi, [rbp - 0x40]`, `adrp`/`adr`)
    if mnem == "lea" and len(ops) == 2:
        dst = _canon_reg(ops[0])
        if dst is not None:
            slot, base = _canon_mem_slot(ops[1])
            state.const_vals.pop(dst, None)
            if base == "rip":
                # Constant rodata pointer (e.g. string literal) clears taint
                state.taint.pop(dst, None)
                state.ptr_targets.pop(dst, None)
            elif slot is not None and base in ("rbp", "rsp", "sp", "x29"):
                state.ptr_targets[dst] = slot
                slot_tag = state.taint.get(slot)
                if slot_tag is not None:
                    state.taint[dst] = slot_tag
                else:
                    state.taint.pop(dst, None)
            else:
                src_tag = _read_operand_taint(state, ops[1])
                state.ptr_targets.pop(dst, None)
                if src_tag is not None:
                    state.taint[dst] = src_tag
                else:
                    state.taint.pop(dst, None)
        return

    if mnem in ("adr", "adrp") and len(ops) >= 1:
        dst = _canon_reg(ops[0])
        if dst is not None:
            state.taint.pop(dst, None)
            state.ptr_targets.pop(dst, None)
            state.const_vals.pop(dst, None)
        return

    # 6. ARM64 loads/stores (`ldr`, `str`, `stp`, `ldp`)
    if mnem in ("str", "strb", "strh", "stur") and len(ops) == 2:
        src_tag = _read_operand_taint(state, ops[0])
        slot, _base = _canon_mem_slot(ops[1])
        if slot is not None:
            if src_tag is not None:
                state.taint[slot] = src_tag
            else:
                state.taint.pop(slot, None)
        return

    if mnem in ("ldr", "ldrb", "ldrh", "ldur", "ldrsw") and len(ops) == 2:
        dst = _canon_reg(ops[0])
        if dst is not None:
            src_tag = _read_operand_taint(state, ops[1])
            state.ptr_targets.pop(dst, None)
            state.const_vals.pop(dst, None)
            if src_tag is not None:
                state.taint[dst] = src_tag
            else:
                state.taint.pop(dst, None)
        return

    # 7. Data movement (`mov`, `movzx`, `movsx`, ...)
    if mnem in _MOV_MNEMS and len(ops) == 2:
        mov_dst_reg = _canon_reg(ops[0])
        mov_dst_slot, _dst_base = _canon_mem_slot(ops[0])
        src_imm = _parse_imm(ops[1])
        src_reg = _canon_reg(ops[1])
        src_tag = None if src_imm is not None else _read_operand_taint(state, ops[1])

        if mov_dst_reg is not None:
            if src_imm is not None:
                state.taint.pop(mov_dst_reg, None)
                state.ptr_targets.pop(mov_dst_reg, None)
                state.const_vals[mov_dst_reg] = src_imm
            else:
                state.const_vals.pop(mov_dst_reg, None)
                if src_reg is not None and src_reg in state.ptr_targets:
                    state.ptr_targets[mov_dst_reg] = state.ptr_targets[src_reg]
                else:
                    state.ptr_targets.pop(mov_dst_reg, None)
                if src_tag is not None:
                    state.taint[mov_dst_reg] = src_tag
                else:
                    state.taint.pop(mov_dst_reg, None)
        elif mov_dst_slot is not None:
            if src_tag is not None:
                state.taint[mov_dst_slot] = src_tag
            else:
                state.taint.pop(mov_dst_slot, None)
        return

    # 8. Zeroing idiom (`xor eax, eax`, `sub eax, eax`)
    if mnem in ("xor", "eor", "sub") and len(ops) == 2:
        r0 = _canon_reg(ops[0])
        r1 = _canon_reg(ops[1])
        if r0 is not None and r0 == r1:
            state.taint.pop(r0, None)
            state.ptr_targets.pop(r0, None)
            state.const_vals[r0] = 0
            return

    # 9. Arithmetic / stack-address calculation (`add x0, sp, #0x10`, `add eax, 4`, `imul ...`)
    if mnem in _ARITH_MNEMS and len(ops) >= 2:
        dst = _canon_reg(ops[0])
        if dst is None:
            return
        # ARM64 stack pointer address calculation: `add x0, sp, #0x10` or `sub x0, x29, #0x20`
        if len(ops) == 3 and mnem in ("add", "sub"):
            base = _canon_reg(ops[1])
            imm = _parse_imm(ops[2])
            if base in ("sp", "x29", "rbp", "rsp") and imm is not None:
                signed = imm if mnem == "add" else -imm
                sign_ch = "+" if signed >= 0 else "-"
                slot = f"mem:{base}{sign_ch}0x{abs(signed):x}"
                state.ptr_targets[dst] = slot
                state.const_vals.pop(dst, None)
                slot_tag = state.taint.get(slot)
                if slot_tag is not None:
                    state.taint[dst] = slot_tag
                else:
                    state.taint.pop(dst, None)
                return

        # General arithmetic taint propagation
        input_ops = ops[1:] if len(ops) >= 3 else ops
        merged_tag: _TaintTag | None = None
        for op in input_ops:
            t = _read_operand_taint(state, op)
            if t is not None:
                merged_tag = t if merged_tag is None else merged_tag.merge(t)
        state.ptr_targets.pop(dst, None)
        state.const_vals.pop(dst, None)
        if merged_tag is not None:
            state.taint[dst] = merged_tag.with_arith()
        else:
            state.taint.pop(dst, None)


def _audit_single_cfg(
    cfg: CfgResult,
    *,
    symbol_map: dict[int, str] | None = None,
) -> tuple[list[TaintFlowFinding], set[str], set[str]]:
    """Run forward intra-procedural taint analysis over one function CFG."""
    if not cfg.blocks:
        return [], set(), set()

    arch = _detect_cfg_arch(cfg)
    block_map: dict[int, BasicBlock] = {b.address: b for b in cfg.blocks}
    entry_addr = cfg.address if cfg.address in block_map else cfg.blocks[0].address

    # Seed initial parameter taint (arg1..arg4)
    init_state = _TaintState()
    arg_regs = _ARM64_ARG_REGS[:4] if arch == "arm64" else _X86_ARG_REGS[:4]
    for idx, reg in enumerate(arg_regs, start=1):
        init_state.taint[reg] = _TaintTag(sources=frozenset({f"arg{idx}"}), guarded=False)

    in_states: dict[int, _TaintState] = {entry_addr: init_state}
    path_to: dict[int, list[str]] = {entry_addr: [f"0x{entry_addr:x}"]}
    visits: dict[int, int] = {}
    worklist: deque[int] = deque([entry_addr])

    raw_findings: list[TaintFlowFinding] = []
    called_sources: set[str] = set()
    called_sinks: set[str] = set()

    max_visits_per_block = 8

    while worklist:
        b_addr = worklist.popleft()
        if visits.get(b_addr, 0) >= max_visits_per_block:
            continue
        visits[b_addr] = visits.get(b_addr, 0) + 1

        blk = block_map[b_addr]
        state = in_states[b_addr].copy()
        cur_path = path_to.get(b_addr, [f"0x{b_addr:x}"])

        for line in blk.instructions:
            insn = _parse_instruction(line)
            if insn is None:
                continue
            _step_instruction(
                insn,
                state,
                arch,
                cfg,
                blk,
                cur_path,
                raw_findings,
                called_sources,
                called_sinks,
                symbol_map=symbol_map,
            )

        # Propagate out-state to CFG successors
        succs: list[int] = []
        if blk.fail_target is not None and blk.fail_target in block_map:
            succs.append(blk.fail_target)
        if blk.jump_target is not None and blk.jump_target in block_map and blk.jump_target not in succs:
            succs.append(blk.jump_target)

        for nxt in succs:
            if nxt not in in_states:
                in_states[nxt] = state.copy()
                path_to[nxt] = [*cur_path, f"0x{nxt:x}"]
                worklist.append(nxt)
            else:
                if in_states[nxt].merge_from(state):
                    worklist.append(nxt)

    # Deduplicate findings per (sink_block_addr, sink_name, source_kind, category),
    # retaining highest severity / unguarded result if multiple paths hit the same sink.
    best: dict[tuple[int, str, str, str], TaintFlowFinding] = {}
    for f in raw_findings:
        key = (f.sink_block_addr, f.sink_name, f.source_kind, f.category)
        prev = best.get(key)
        if prev is None or (
            _SEVERITY_RANK[f.severity] > _SEVERITY_RANK[prev.severity]
            or (
                _SEVERITY_RANK[f.severity] == _SEVERITY_RANK[prev.severity]
                and not f.has_bounds_guard
                and prev.has_bounds_guard
            )
        ):
            best[key] = f

    deduped = sorted(
        best.values(),
        key=lambda f: (-_SEVERITY_RANK[f.severity], f.sink_block_addr, f.sink_name),
    )
    return deduped, called_sources, called_sinks


# ---------------------------------------------------------------------------
# Inter-Procedural Source-to-Sink Call Chains
# ---------------------------------------------------------------------------


def _compute_interprocedural_chains(
    call_graph_edges: list[CallGraphEdge],
    func_sources: dict[str, set[str]],
    func_sinks: dict[str, set[str]],
    max_depth: int = 6,
    max_chains: int = 50,
) -> list[dict[str, Any]]:
    """Find shortest inter-procedural call paths from source-calling functions to sink-calling functions."""
    if not call_graph_edges:
        return []

    adj: dict[str, list[str]] = {}
    all_nodes: set[str] = set()

    # Copy maps so we can enrich with call graph edges targeting source/sink imports
    sources_map: dict[str, set[str]] = {k: set(v) for k, v in func_sources.items()}
    sinks_map: dict[str, set[str]] = {k: set(v) for k, v in func_sinks.items()}

    for edge in call_graph_edges:
        caller = edge.caller_name
        callee = edge.callee_name
        norm_callee = _normalize_api_name(callee)

        if norm_callee in _UNTRUSTED_SOURCES:
            sources_map.setdefault(caller, set()).add(norm_callee)
        if norm_callee in _SINK_SPECS:
            sinks_map.setdefault(caller, set()).add(norm_callee)

        adj.setdefault(caller, [])
        if callee not in adj[caller]:
            adj[caller].append(callee)
        all_nodes.add(caller)
        all_nodes.add(callee)

    source_funcs = sorted(fn for fn, apis in sources_map.items() if apis)
    sink_funcs = {fn for fn, apis in sinks_map.items() if apis}
    if not source_funcs or not sink_funcs:
        return []

    chains: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()

    for src_fn in source_funcs:
        # BFS from src_fn to reachable sink functions
        queue: deque[list[str]] = deque([[src_fn]])
        visited: set[str] = {src_fn}

        while queue and len(chains) < max_chains:
            path = queue.popleft()
            cur = path[-1]
            if len(path) - 1 > max_depth:
                continue

            if cur in sink_funcs and (len(path) > 1 or cur == src_fn):
                pair = (src_fn, cur)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    src_apis = sorted(sources_map.get(src_fn, set()))
                    snk_apis = sorted(sinks_map.get(cur, set()))
                    chains.append(
                        {
                            "source_function": src_fn,
                            "source_apis": src_apis,
                            "sink_function": cur,
                            "sink_apis": snk_apis,
                            "path": list(path),
                            "depth": len(path) - 1,
                            "summary": (
                                f"{src_fn} (sources: {', '.join(src_apis)}) -> "
                                + (" -> ".join(path[1:]) if len(path) > 1 else cur)
                                + f" (sinks: {', '.join(snk_apis)})"
                            ),
                        }
                    )

            if len(path) - 1 == max_depth:
                continue
            for nxt in adj.get(cur, []):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append([*path, nxt])

    return chains


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------


def audit_static_taint(
    cfgs: list[CfgResult],
    *,
    call_graph_edges: list[CallGraphEdge] | None = None,
    symbol_map: dict[int, str] | None = None,
) -> StaticTaintAuditReport:
    """Audit function CFGs for untrusted source-to-sink flows and missing validation guards."""
    all_findings: list[TaintFlowFinding] = []
    func_sources: dict[str, set[str]] = {}
    func_sinks: dict[str, set[str]] = {}

    for cfg in cfgs:
        findings, srcs, snks = _audit_single_cfg(cfg, symbol_map=symbol_map)
        all_findings.extend(findings)
        if srcs:
            func_sources.setdefault(cfg.name, set()).update(srcs)
        if snks:
            func_sinks.setdefault(cfg.name, set()).update(snks)
        for f in findings:
            func_sinks.setdefault(cfg.name, set()).add(f.sink_name)

    all_findings.sort(
        key=lambda f: (-_SEVERITY_RANK[f.severity], f.function_addr, f.sink_block_addr)
    )

    call_chains = (
        _compute_interprocedural_chains(call_graph_edges, func_sources, func_sinks)
        if call_graph_edges
        else []
    )

    sev_counts: dict[str, int] = {"high": 0, "medium": 0, "low": 0, "info": 0}
    guarded_count = 0
    for f in all_findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        if f.has_bounds_guard:
            guarded_count += 1

    summary: list[str] = [
        f"Audited {len(cfgs)} function CFG(s); identified {len(all_findings)} potential taint flow finding(s).",
    ]
    if all_findings:
        summary.append(
            "Severity breakdown: "
            f"{sev_counts['high']} high, {sev_counts['medium']} medium, "
            f"{sev_counts['low']} low, {sev_counts['info']} info "
            f"({guarded_count} with bounds guard)."
        )
    else:
        summary.append("No unvalidated source-to-sink flows detected in audited functions.")
    if call_chains:
        summary.append(
            f"Identified {len(call_chains)} inter-procedural source-to-sink call chain(s)."
        )

    return StaticTaintAuditReport(
        functions_audited=len(cfgs),
        findings=all_findings,
        call_chains=call_chains,
        summary=summary,
    )
