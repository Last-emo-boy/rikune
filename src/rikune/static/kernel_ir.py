"""Zero-dependency Kernel, Cloud-Native & Accelerator Bytecode Inspector.

Pure-Python (stdlib + pydantic) static analysis for:
- Linux eBPF ELF objects (``EM_BPF = 247``) with pure-Python eBPF ISA disassembly,
  Linux BPF helper resolution, privileged/rootkit helper flagging, and ``.BTF``
  (``0xEB9F``) type-graph parsing.
- LLVM Bitcode (``.bc``) in both raw (``BC\\xc0\\xde``) and Darwin/Mach-O wrapper
  (``0x0B17C0DE``) container formats, with target triple, producer, and symbol
  recovery.
- NVIDIA CUDA Fatbin (``0xBA55ED50``, standalone or embedded inside ELF/PE
  ``.nv_fatbin`` sections) and standalone PTX assembly, with zlib/LZ4 payload
  decompression, SM architecture identification, and GPU kernel extraction.
"""

from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Public Pydantic Models
# ---------------------------------------------------------------------------


class EbpfProgramInfo(BaseModel):
    """Disassembly and helper summary for a single executable eBPF section."""

    section: str
    insn_count: int
    helpers_called: list[str] = Field(default_factory=list)
    privileged_helpers: list[str] = Field(default_factory=list)
    disasm_preview: list[str] = Field(default_factory=list)


class BtfTypeSummary(BaseModel):
    """Summary of a decoded ``.BTF`` type record."""

    type_id: int
    kind: str
    name: str
    size: int = 0


class CudaEntryInfo(BaseModel):
    """Metadata for a single entry inside a CUDA Fatbin or standalone PTX file."""

    index: int
    kind: str  # "ptx" | "cubin_elf" | "unknown"
    sm_arch: str | None = None
    compressed: bool = False
    size: int = 0
    kernels: list[str] = Field(default_factory=list)


class KernelIrFinding(BaseModel):
    """Security or structural finding emitted by the Kernel/IR inspector."""

    severity: Literal["high", "medium", "low", "info"]
    kind: str
    summary: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class KernelIrReport(BaseModel):
    """Unified static inspection report for eBPF, LLVM Bitcode, and CUDA/PTX."""

    detected: bool
    artifact_type: str  # "ebpf_elf" | "llvm_bitcode" | "cuda_fatbin" | "ptx" | "none"
    arch_or_target: str | None = None
    ebpf_programs: list[EbpfProgramInfo] = Field(default_factory=list)
    btf_types: list[BtfTypeSummary] = Field(default_factory=list)
    ebpf_maps: list[str] = Field(default_factory=list)
    cuda_entries: list[CudaEntryInfo] = Field(default_factory=list)
    llvm_metadata: dict[str, Any] = Field(default_factory=dict)
    findings: list[KernelIrFinding] = Field(default_factory=list)
    summary: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Format Constants & Lookup Tables
# ---------------------------------------------------------------------------

_ELF_MAGIC = b"\x7fELF"
_EM_CUDA = 190
_EM_BPF = 247

_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_NOBITS = 8
_SHF_EXECINSTR = 0x4
_STT_FUNC = 2
_STT_SECTION = 3

_BTF_MAGIC = 0xEB9F
_BTF_KINDS: dict[int, str] = {
    0: "unkn",
    1: "int",
    2: "ptr",
    3: "array",
    4: "struct",
    5: "union",
    6: "enum",
    7: "fwd",
    8: "typedef",
    9: "volatile",
    10: "const",
    11: "restrict",
    12: "func",
    13: "func_proto",
    14: "var",
    15: "datasec",
    16: "float",
    17: "decl_tag",
    18: "type_tag",
    19: "enum64",
}
_BTF_SIZE_KINDS = frozenset({"int", "struct", "union", "enum", "datasec", "float", "enum64"})
_BTF_SUMMARY_KINDS = frozenset(
    {"struct", "union", "func", "datasec", "var", "enum", "enum64", "typedef", "int", "float", "fwd"}
)

_LLVM_BC_MAGIC = b"BC\xc0\xde"
_LLVM_WRAPPER_MAGIC_LE = b"\xde\xc0\x17\x0b"
_LLVM_WRAPPER_MAGIC = 0x0B17C0DE

_MACHO_CPU_TYPES: dict[int, str] = {
    7: "i386",
    12: "arm",
    18: "powerpc",
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    0x01000012: "powerpc64",
}

_FATBIN_MAGIC = 0xBA55ED50
_FATBIN_MAGIC_BYTES = b"\x50\xed\x55\xba"
_FATBIN_SECTION_NAMES = frozenset({".nv_fatbin", "__nv_fatbin", ".nv_fatb", ".nvFatBinSegment"})

_BPF_SIZE_NAMES: dict[int, str] = {
    0x00: "w",
    0x08: "h",
    0x10: "b",
    0x18: "dw",
}

_BPF_ALU_OPS: dict[int, str] = {
    0x00: "add",
    0x10: "sub",
    0x20: "mul",
    0x30: "div",
    0x40: "or",
    0x50: "and",
    0x60: "lsh",
    0x70: "rsh",
    0x80: "neg",
    0x90: "mod",
    0xA0: "xor",
    0xB0: "mov",
    0xC0: "arsh",
    0xD0: "end",
}

_BPF_JMP_OPS: dict[int, str] = {
    0x00: "ja",
    0x10: "jeq",
    0x20: "jgt",
    0x30: "jge",
    0x40: "jset",
    0x50: "jne",
    0x60: "jsgt",
    0x70: "jsge",
    0x80: "call",
    0x90: "exit",
    0xA0: "jlt",
    0xB0: "jle",
    0xC0: "jslt",
    0xD0: "jsle",
}

# Curated Linux kernel uapi/linux/bpf.h helper table (ID -> helper name)
_BPF_HELPERS: dict[int, str] = {
    1: "bpf_map_lookup_elem",
    2: "bpf_map_update_elem",
    3: "bpf_map_delete_elem",
    4: "bpf_probe_read",
    5: "bpf_ktime_get_ns",
    6: "bpf_trace_printk",
    7: "bpf_get_prandom_u32",
    8: "bpf_get_smp_processor_id",
    9: "bpf_skb_store_bytes",
    10: "bpf_l3_csum_replace",
    11: "bpf_l4_csum_replace",
    12: "bpf_tail_call",
    13: "bpf_clone_redirect",
    14: "bpf_get_current_pid_tgid",
    15: "bpf_get_current_uid_gid",
    16: "bpf_get_current_comm",
    17: "bpf_get_cgroup_classid",
    18: "bpf_skb_vlan_push",
    19: "bpf_skb_vlan_pop",
    20: "bpf_skb_get_tunnel_key",
    21: "bpf_skb_set_tunnel_key",
    22: "bpf_perf_event_read",
    23: "bpf_redirect",
    24: "bpf_get_route_realm",
    25: "bpf_perf_event_output",
    26: "bpf_skb_load_bytes",
    27: "bpf_get_stackid",
    28: "bpf_csum_diff",
    29: "bpf_skb_get_tunnel_opt",
    30: "bpf_skb_set_tunnel_opt",
    31: "bpf_skb_change_proto",
    32: "bpf_skb_change_type",
    33: "bpf_skb_under_cgroup",
    34: "bpf_get_hash_recalc",
    35: "bpf_get_current_task",
    36: "bpf_probe_write_user",
    37: "bpf_current_task_under_cgroup",
    38: "bpf_skb_change_tail",
    39: "bpf_skb_pull_data",
    40: "bpf_csum_update",
    41: "bpf_set_hash_invalid",
    42: "bpf_get_numa_node_id",
    43: "bpf_skb_change_head",
    44: "bpf_xdp_adjust_head",
    45: "bpf_probe_read_str",
    46: "bpf_get_socket_cookie",
    47: "bpf_get_socket_uid",
    48: "bpf_set_hash",
    49: "bpf_setsockopt",
    50: "bpf_skb_adjust_room",
    51: "bpf_redirect_map",
    52: "bpf_sk_redirect_map",
    53: "bpf_sock_map_update",
    54: "bpf_xdp_adjust_meta",
    55: "bpf_perf_event_read_value",
    56: "bpf_perf_prog_read_value",
    57: "bpf_getsockopt",
    58: "bpf_override_return",
    59: "bpf_sock_ops_cb_flags_set",
    60: "bpf_msg_redirect_map",
    61: "bpf_msg_apply_bytes",
    62: "bpf_msg_cork_bytes",
    63: "bpf_msg_pull_data",
    64: "bpf_bind",
    65: "bpf_xdp_adjust_tail",
    67: "bpf_get_stack",
    80: "bpf_get_current_cgroup_id",
    93: "bpf_spin_lock",
    94: "bpf_spin_unlock",
    109: "bpf_send_signal",
    112: "bpf_probe_read_user",
    113: "bpf_probe_read_kernel",
    114: "bpf_probe_read_user_str",
    115: "bpf_probe_read_kernel_str",
    117: "bpf_send_signal_thread",
    125: "bpf_ktime_get_boot_ns",
    130: "bpf_ringbuf_output",
    131: "bpf_ringbuf_reserve",
    132: "bpf_ringbuf_submit",
    133: "bpf_ringbuf_discard",
    134: "bpf_ringbuf_query",
    146: "bpf_d_path",
    158: "bpf_get_current_task_btf",
    164: "bpf_for_each_map_elem",
    165: "bpf_snprintf",
    177: "bpf_trace_vprintk",
    181: "bpf_loop",
    189: "bpf_copy_from_user_task",
}

_PRIVILEGED_BPF_HELPERS: dict[str, tuple[Literal["high", "medium"], str]] = {
    "bpf_probe_write_user": (
        "high",
        "Arbitrary user-space memory write from kernel context (common eBPF rootkit primitive)",
    ),
    "bpf_override_return": (
        "high",
        "Overrides kernel function return values (can hijack syscalls or bypass security checks)",
    ),
    "bpf_send_signal": (
        "medium",
        "Delivers arbitrary signals to processes from eBPF program context",
    ),
    "bpf_send_signal_thread": (
        "medium",
        "Delivers arbitrary signals to specific threads from eBPF program context",
    ),
    "bpf_copy_from_user_task": (
        "medium",
        "Reads memory from an arbitrary target user-space task",
    ),
}

_SENSITIVE_EBPF_PREFIXES = (
    "kprobe/",
    "kretprobe/",
    "fentry/",
    "fexit/",
    "fmod_ret/",
    "lsm/",
    "tracepoint/syscalls/",
)

_LLVM_TRIPLE_RE = re.compile(
    r"\b(?:x86_64|aarch64|arm64e?|armv7[a-z0-9]*|arm|i[3-6]86|riscv64|riscv32|"
    r"powerpc64le|powerpc64|mips64el|mips64|mipsel|mips|s390x|"
    r"nvptx64|nvptx|amdgcn|spirv64|spirv32|wasm32|wasm64|bpfel|bpfeb|bpf)"
    r"(?:-[a-zA-Z0-9_]+){1,3}\b"
)
_LLVM_PRODUCER_RE = re.compile(
    r"(?:(?:Apple|Ubuntu|Debian|Homebrew|Fedora)\s+)?"
    r"(?:clang|rustc|swift|gcc|flang|zig|LLVM)\s+version\s+[0-9][^\x00-\x1f\"'\\]{0,80}"
    r"|LLVM[0-9]+\.[0-9]+(?:\.[0-9]+)?",
    re.IGNORECASE,
)
_LLVM_DATALAYOUT_RE = re.compile(r"[eE]-[mMp]:[a-zA-Z0-9:_-]{8,160}")
_LLVM_IDENT_RE = re.compile(r"\b(?:_Z[A-Za-z0-9_]{3,80}|_R[A-Za-z0-9_]{3,80}|[A-Za-z_][A-Za-z0-9_]{3,63})\b")
_ASCII_RUN_RE = re.compile(rb"[ -~]{4,}")

_PTX_VERSION_RE = re.compile(r"(?m)^\s*\.version\s+([0-9]+\.[0-9]+)")
_PTX_TARGET_RE = re.compile(r"(?m)^\s*\.target\s+(sm_[a-zA-Z0-9_]+)")
_PTX_ENTRY_RE = re.compile(
    r"(?m)^\s*(?:\.(?:visible|weak|extern)\s+)*\.entry\s+([A-Za-z_.$][\w.$]*)"
)


# ---------------------------------------------------------------------------
# Pure-Python ELF & PE Section Helpers
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _ElfSection:
    index: int
    name: str
    sh_type: int
    sh_flags: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_entsize: int


@dataclass(slots=True)
class _ElfInfo:
    is_64: bool
    endian: str
    e_type: int
    e_machine: int
    e_flags: int
    sections: list[_ElfSection]
    section_map: dict[str, _ElfSection]


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def _parse_elf_headers(data: bytes) -> _ElfInfo | None:
    if len(data) < 52 or data[:4] != _ELF_MAGIC:
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"

    if is_64:
        if len(data) < 64:
            return None
        e_type, e_machine, _, _, _, e_shoff, e_flags, _, _, _, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
        )
        min_sh_size = 64
    else:
        e_type, e_machine, _, _, _, e_shoff, e_flags, _, _, _, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)
        )
        min_sh_size = 40

    sections: list[_ElfSection] = []
    section_map: dict[str, _ElfSection] = {}

    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= min_sh_size:
        max_sections = min(e_shnum, 4096)
        raw_shdrs: list[tuple[int, int, int, int, int, int, int]] = []
        for idx in range(max_sections):
            off = e_shoff + idx * e_shentsize
            if off + min_sh_size > len(data):
                break
            if is_64:
                sh_name, sh_type, sh_flags, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = (
                    struct.unpack_from(f"{endian}IIQQQQIIQQ", data, off)
                )
            else:
                sh_name, sh_type, sh_flags, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = (
                    struct.unpack_from(f"{endian}IIIIIIIIII", data, off)
                )
            raw_shdrs.append((sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_entsize))

        shstrtab = b""
        if 0 <= e_shstrndx < len(raw_shdrs):
            _, _, _, str_off, str_sz, _, _ = raw_shdrs[e_shstrndx]
            if str_off < len(data) and str_sz > 0:
                shstrtab = data[str_off : min(len(data), str_off + str_sz)]

        for idx, (sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_entsize) in enumerate(
            raw_shdrs
        ):
            name = _read_cstr(shstrtab, sh_name) if shstrtab else ""
            sec = _ElfSection(
                index=idx,
                name=name,
                sh_type=sh_type,
                sh_flags=sh_flags,
                sh_offset=sh_offset,
                sh_size=sh_size,
                sh_link=sh_link,
                sh_entsize=sh_entsize,
            )
            sections.append(sec)
            if name and name not in section_map:
                section_map[name] = sec

    return _ElfInfo(
        is_64=is_64,
        endian=endian,
        e_type=e_type,
        e_machine=e_machine,
        e_flags=e_flags,
        sections=sections,
        section_map=section_map,
    )


def _section_bytes(data: bytes, sec: _ElfSection) -> bytes:
    if sec.sh_type == _SHT_NOBITS or sec.sh_size == 0 or sec.sh_offset >= len(data):
        return b""
    return data[sec.sh_offset : min(len(data), sec.sh_offset + sec.sh_size)]


def _read_elf_symbols(data: bytes, elf: _ElfInfo) -> list[tuple[str, int, int, int]]:
    """Return ``(name, st_type, st_shndx, st_value)`` tuples from ``SHT_SYMTAB``."""
    symbols: list[tuple[str, int, int, int]] = []
    sym_size = 24 if elf.is_64 else 16
    for sec in elf.sections:
        if sec.sh_type != _SHT_SYMTAB:
            continue
        entsize = sec.sh_entsize if sec.sh_entsize >= sym_size else sym_size
        strtab = b""
        if 0 <= sec.sh_link < len(elf.sections):
            strtab = _section_bytes(data, elf.sections[sec.sh_link])
        raw = _section_bytes(data, sec)
        count = min(len(raw) // entsize, 16384)
        for i in range(count):
            off = i * entsize
            if elf.is_64:
                st_name, st_info, _, st_shndx, st_value, _ = struct.unpack_from(
                    f"{elf.endian}IBBHQQ", raw, off
                )
            else:
                st_name, st_value, _, st_info, _, st_shndx = struct.unpack_from(
                    f"{elf.endian}IIIBBH", raw, off
                )
            name = _read_cstr(strtab, st_name)
            if name:
                symbols.append((name, st_info & 0x0F, st_shndx, st_value))
    return symbols


def _parse_pe_sections(data: bytes) -> list[tuple[str, int, int]]:
    """Return ``(name, raw_offset, raw_size)`` tuples from a PE COFF section table."""
    if len(data) < 64 or data[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return []
    num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_table_off = e_lfanew + 24 + opt_hdr_size
    if sec_table_off >= len(data):
        return []

    sections: list[tuple[str, int, int]] = []
    for i in range(min(num_sections, 256)):
        off = sec_table_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
        sections.append((raw_name, raw_ptr, raw_size))
    return sections


# ---------------------------------------------------------------------------
# Format 1: Pure-Python eBPF Disassembler & BTF Parser
# ---------------------------------------------------------------------------


def _fmt_mem(reg: int, off: int) -> str:
    if off == 0:
        return f"[r{reg}]"
    if off > 0:
        return f"[r{reg}+{off}]"
    return f"[r{reg}{off}]"


def _fmt_rel_off(off: int) -> str:
    return f"+{off}" if off >= 0 else str(off)


def _disassemble_ebpf(
    code: bytes,
    *,
    endian: str = "<",
    max_insns: int = 128,
) -> tuple[int, list[str], list[str], list[str]]:
    """Disassemble an eBPF bytecode stream into instruction count, helpers, and preview."""
    total_slots = len(code) // 8
    idx = 0
    insn_count = 0
    helpers_called: list[str] = []
    helpers_seen: set[str] = set()
    privileged_helpers: list[str] = []
    priv_seen: set[str] = set()
    preview: list[str] = []

    while idx < total_slots:
        pc = idx
        opcode, regs, off, imm = struct.unpack_from(f"{endian}BBhi", code, idx * 8)
        if endian == "<":
            dst = regs & 0x0F
            src = (regs >> 4) & 0x0F
        else:
            src = regs & 0x0F
            dst = (regs >> 4) & 0x0F

        cls = opcode & 0x07
        text = ""
        step = 1

        if opcode == 0x18:
            # 16-byte BPF_LD_IMM64 (BPF_LD | BPF_DW | BPF_IMM)
            if idx + 1 < total_slots:
                _, _, _, imm_hi = struct.unpack_from(f"{endian}BBhi", code, (idx + 1) * 8)
                imm64 = (imm & 0xFFFFFFFF) | ((imm_hi & 0xFFFFFFFF) << 32)
                step = 2
                pseudo = ""
                if src == 1:
                    pseudo = " ; map_fd"
                elif src == 2:
                    pseudo = " ; map_val"
                elif src == 3:
                    pseudo = " ; btf_var"
                elif src == 4:
                    pseudo = " ; code_addr"
                text = f"lddw r{dst}, 0x{imm64:x}{pseudo}"
            else:
                text = f"lddw r{dst}, 0x{imm & 0xFFFFFFFF:x} ; truncated"
        elif cls == 0x00:
            # Legacy BPF_LD (ABS/IND)
            size_name = _BPF_SIZE_NAMES.get(opcode & 0x18, "w")
            mode = opcode & 0xE0
            if mode == 0x20:
                text = f"ldabs{size_name} {imm}"
            elif mode == 0x40:
                text = f"ldind{size_name} r{src}, {imm}"
            else:
                text = f"ld.0x{opcode:02x} r{dst}, r{src}, {imm}"
        elif cls == 0x01:
            # BPF_LDX
            size_name = _BPF_SIZE_NAMES.get(opcode & 0x18, "w")
            mode = opcode & 0xE0
            if mode == 0x60:
                text = f"ldx{size_name} r{dst}, {_fmt_mem(src, off)}"
            elif mode == 0x80:
                text = f"ldxs{size_name} r{dst}, {_fmt_mem(src, off)}"
            else:
                text = f"ldx.0x{opcode:02x} r{dst}, {_fmt_mem(src, off)}"
        elif cls == 0x02:
            # BPF_ST
            size_name = _BPF_SIZE_NAMES.get(opcode & 0x18, "w")
            text = f"st{size_name} {_fmt_mem(dst, off)}, {imm}"
        elif cls == 0x03:
            # BPF_STX
            size_name = _BPF_SIZE_NAMES.get(opcode & 0x18, "w")
            mode = opcode & 0xE0
            if mode == 0xC0:
                text = f"lock atomic_{size_name} {_fmt_mem(dst, off)}, r{src} ; op=0x{imm & 0xFF:x}"
            else:
                text = f"stx{size_name} {_fmt_mem(dst, off)}, r{src}"
        elif cls in (0x04, 0x07):
            # BPF_ALU (32-bit) / BPF_ALU64 (64-bit)
            op = opcode & 0xF0
            is_reg = bool(opcode & 0x08)
            suffix = "" if cls == 0x07 else "32"
            mnemonic = _BPF_ALU_OPS.get(op, f"alu_{op:02x}")
            if op == 0x80:
                text = f"{mnemonic}{suffix} r{dst}"
            elif op == 0xD0:
                if cls == 0x07:
                    text = f"bswap{imm} r{dst}"
                else:
                    dir_str = "be" if is_reg else "le"
                    text = f"to_{dir_str}{imm} r{dst}"
            else:
                rhs = f"r{src}" if is_reg else str(imm)
                text = f"{mnemonic}{suffix} r{dst}, {rhs}"
        elif cls in (0x05, 0x06):
            # BPF_JMP (64-bit) / BPF_JMP32 (32-bit)
            op = opcode & 0xF0
            is_reg = bool(opcode & 0x08)
            suffix = "" if cls == 0x05 else "32"
            mnemonic = _BPF_JMP_OPS.get(op, f"jmp_{op:02x}")
            if op == 0x00:
                text = f"ja {_fmt_rel_off(off)}" if cls == 0x05 else f"ja32 {_fmt_rel_off(imm)}"
            elif op == 0x80 and cls == 0x05 and not is_reg:
                if src == 0:
                    helper_name = _BPF_HELPERS.get(imm, f"bpf_helper_{imm}")
                    text = f"call {helper_name}"
                    if helper_name not in helpers_seen:
                        helpers_seen.add(helper_name)
                        helpers_called.append(helper_name)
                    if helper_name in _PRIVILEGED_BPF_HELPERS and helper_name not in priv_seen:
                        priv_seen.add(helper_name)
                        privileged_helpers.append(helper_name)
                elif src == 1:
                    text = f"call pc{_fmt_rel_off(imm)}"
                elif src == 2:
                    text = f"call kfunc#{imm}"
                else:
                    text = f"call src={src} #{imm}"
            elif op == 0x90 and cls == 0x05:
                text = "exit"
            else:
                rhs = f"r{src}" if is_reg else str(imm)
                text = f"{mnemonic}{suffix} r{dst}, {rhs}, {_fmt_rel_off(off)}"
        else:
            text = f"db 0x{opcode:02x}, 0x{regs:02x}, {off}, {imm}"

        insn_count += 1
        if len(preview) < max_insns:
            preview.append(f"0x{pc:04x}: {text}")
        idx += step

    return insn_count, helpers_called, privileged_helpers, preview


def _parse_btf(
    data: bytes,
    *,
    max_btf_types: int = 100,
) -> tuple[list[BtfTypeSummary], list[str], dict[str, Any]]:
    """Parse a Linux ``.BTF`` section into typed summaries and ``.maps`` variable names."""
    if len(data) < 24:
        return [], [], {}

    magic_le = struct.unpack_from("<H", data, 0)[0]
    magic_be = struct.unpack_from(">H", data, 0)[0]
    if magic_le == _BTF_MAGIC:
        endian = "<"
    elif magic_be == _BTF_MAGIC:
        endian = ">"
    else:
        return [], [], {}

    _, version, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(
        f"{endian}HBBIIIII", data, 0
    )
    if hdr_len < 24 or hdr_len > len(data):
        return [], [], {}

    type_start = hdr_len + type_off
    type_end = min(len(data), type_start + type_len)
    str_start = hdr_len + str_off
    str_end = min(len(data), str_start + str_len)
    if type_start > len(data) or str_start > len(data):
        return [], [], {}

    str_sec = data[str_start:str_end]
    pos = type_start
    type_id = 1
    summaries: list[BtfTypeSummary] = []
    var_names_by_id: dict[int, str] = {}
    map_datasec_var_ids: list[int] = []
    total_types = 0

    while pos + 12 <= type_end:
        name_off, info, size_or_type = struct.unpack_from(f"{endian}III", data, pos)
        pos += 12
        kind_num = (info >> 24) & 0x1F
        vlen = info & 0xFFFF
        kind_name = _BTF_KINDS.get(kind_num)
        if kind_name is None:
            break

        # Compute trailing payload length per BTF specification
        if kind_num in (1, 14, 17):  # INT, VAR, DECL_TAG
            extra = 4
        elif kind_num == 3:  # ARRAY
            extra = 12
        elif kind_num in (4, 5, 15, 19):  # STRUCT, UNION, DATASEC, ENUM64
            extra = vlen * 12
        elif kind_num in (6, 13):  # ENUM, FUNC_PROTO
            extra = vlen * 8
        else:
            extra = 0

        if pos + extra > type_end:
            break

        name = _read_cstr(str_sec, name_off)
        if kind_num == 14 and name:
            var_names_by_id[type_id] = name
        elif kind_num == 15 and name in (".maps", "maps"):
            for i in range(vlen):
                var_tid = struct.unpack_from(f"{endian}I", data, pos + i * 12)[0]
                map_datasec_var_ids.append(var_tid)

        pos += extra
        total_types += 1

        if kind_name in _BTF_SUMMARY_KINDS and name and len(summaries) < max_btf_types:
            size_val = size_or_type if kind_name in _BTF_SIZE_KINDS else 0
            summaries.append(
                BtfTypeSummary(type_id=type_id, kind=kind_name, name=name, size=size_val)
            )
        type_id += 1

    btf_maps: list[str] = []
    for var_tid in map_datasec_var_ids:
        vname = var_names_by_id.get(var_tid)
        if vname and vname not in btf_maps:
            btf_maps.append(vname)

    meta = {"version": version, "flags": flags, "total_types": total_types}
    return summaries, btf_maps, meta


def _inspect_ebpf_elf(
    data: bytes,
    elf: _ElfInfo,
    *,
    max_insns: int,
    max_btf_types: int,
) -> KernelIrReport:
    arch = "bpfel" if elf.endian == "<" else "bpfeb"
    programs: list[EbpfProgramInfo] = []
    findings: list[KernelIrFinding] = []
    summary: list[str] = []

    # 1. License section
    license_str: str | None = None
    for lic_name in ("license", ".license"):
        lic_sec = elf.section_map.get(lic_name)
        if lic_sec is not None:
            lic_bytes = _section_bytes(data, lic_sec)
            license_str = lic_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
            break

    # 2. BTF section
    btf_types: list[BtfTypeSummary] = []
    btf_maps: list[str] = []
    btf_sec = elf.section_map.get(".BTF")
    if btf_sec is not None:
        btf_types, btf_maps, _ = _parse_btf(
            _section_bytes(data, btf_sec), max_btf_types=max_btf_types
        )

    # 3. Maps from ELF symbol table + BTF .maps DATASEC
    map_shndxs = {
        sec.index
        for sec in elf.sections
        if sec.name in ("maps", ".maps") or sec.name.startswith(("maps/", ".maps/"))
    }
    ebpf_maps: list[str] = []
    for sym_name, st_type, st_shndx, _ in _read_elf_symbols(data, elf):
        if st_shndx in map_shndxs and st_type != _STT_SECTION and sym_name not in ebpf_maps:
            ebpf_maps.append(sym_name)
    for mname in btf_maps:
        if mname not in ebpf_maps:
            ebpf_maps.append(mname)

    # 4. Disassemble executable eBPF program sections
    for sec in elf.sections:
        if (sec.sh_flags & _SHF_EXECINSTR) == 0 or sec.sh_type == _SHT_NOBITS or sec.sh_size < 8:
            continue
        code = _section_bytes(data, sec)
        if len(code) < 8:
            continue
        insn_count, helpers, priv_helpers, preview = _disassemble_ebpf(
            code, endian=elf.endian, max_insns=max_insns
        )
        prog_name = sec.name or f"section_{sec.index}"
        programs.append(
            EbpfProgramInfo(
                section=prog_name,
                insn_count=insn_count,
                helpers_called=helpers,
                privileged_helpers=priv_helpers,
                disasm_preview=preview,
            )
        )

        # Flag privileged / rootkit-relevant BPF helpers
        for helper in priv_helpers:
            sev, reason = _PRIVILEGED_BPF_HELPERS[helper]
            findings.append(
                KernelIrFinding(
                    severity=sev,
                    kind="ebpf_privileged_helper",
                    summary=f"Section '{prog_name}' invokes privileged helper {helper}: {reason}",
                    evidence={"section": prog_name, "helper": helper},
                )
            )

        # Note kernel-hooking attach points (kprobe/lsm/fentry/syscall tracepoint)
        if any(prog_name.startswith(pfx) for pfx in _SENSITIVE_EBPF_PREFIXES):
            findings.append(
                KernelIrFinding(
                    severity="low",
                    kind="ebpf_kernel_hook",
                    summary=f"eBPF program attaches to sensitive kernel hook section '{prog_name}'",
                    evidence={"section": prog_name, "insn_count": insn_count},
                )
            )

    if license_str:
        findings.append(
            KernelIrFinding(
                severity="info",
                kind="ebpf_license",
                summary=f"eBPF license declared as '{license_str}'",
                evidence={"license": license_str},
            )
        )

    summary.append(
        f"eBPF ELF ({arch}): {len(programs)} program(s), {len(ebpf_maps)} map(s), {len(btf_types)} BTF type(s)"
    )
    if license_str:
        summary.append(f"License: {license_str}")
    priv_total = sorted({h for p in programs for h in p.privileged_helpers})
    if priv_total:
        summary.append(f"Privileged BPF helpers: {', '.join(priv_total)}")

    return KernelIrReport(
        detected=True,
        artifact_type="ebpf_elf",
        arch_or_target=arch,
        ebpf_programs=programs,
        btf_types=btf_types,
        ebpf_maps=ebpf_maps,
        findings=findings,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 2: LLVM Bitcode (.bc) Inspector
# ---------------------------------------------------------------------------


def _parse_llvm_wrapper(data: bytes) -> dict[str, Any] | None:
    """Parse a 20-byte LLVM bitcode wrapper header (``0x0B17C0DE``)."""
    if len(data) < 24 or data[:4] != _LLVM_WRAPPER_MAGIC_LE:
        return None
    magic, version, offset, size, cpu_type = struct.unpack_from("<IIIII", data, 0)
    if magic != _LLVM_WRAPPER_MAGIC or offset < 20 or offset + 4 > len(data):
        return None
    if data[offset : offset + 4] != _LLVM_BC_MAGIC:
        return None
    return {
        "wrapped": True,
        "wrapper_version": version,
        "bitcode_offset": offset,
        "bitcode_size": size,
        "cpu_type": cpu_type,
        "cpu_name": _MACHO_CPU_TYPES.get(cpu_type),
    }


def _bit_shifted_views(buf: bytes) -> list[bytes]:
    """Return bit-shifted byte views (shifts 1..7) to catch unaligned bitstream ASCII."""
    n = len(buf)
    if n < 2:
        return []
    views: list[bytes] = []
    for shift in range(1, 8):
        inv = 8 - shift
        shifted = bytes(((buf[i] >> shift) | ((buf[i + 1] << inv) & 0xFF)) for i in range(n - 1))
        views.append(shifted)
    return views


def _inspect_llvm_bitcode(data: bytes) -> KernelIrReport:
    wrapper = _parse_llvm_wrapper(data)
    if wrapper is not None:
        offset = int(wrapper["bitcode_offset"])
        bc_size = int(wrapper["bitcode_size"])
        end = min(len(data), offset + bc_size) if bc_size > 0 else len(data)
        stream = data[offset:end]
        meta: dict[str, Any] = dict(wrapper)
    elif data[:4] == _LLVM_BC_MAGIC:
        stream = data
        meta = {"wrapped": False, "bitcode_offset": 0, "bitcode_size": len(data)}
    else:
        return KernelIrReport(detected=False, artifact_type="none")

    meta["stream_size"] = len(stream)

    # Extract byte-aligned printable ASCII strings
    ascii_strings = [m.decode("ascii", errors="ignore") for m in _ASCII_RUN_RE.findall(stream)]
    joined_aligned = "\n".join(ascii_strings)

    triples: list[str] = []
    for m in _LLVM_TRIPLE_RE.finditer(joined_aligned):
        val = m.group(0)
        if val not in triples:
            triples.append(val)
    if not triples:
        for s in ascii_strings:
            stripped = s.strip()
            if stripped in ("bpf", "bpfel", "bpfeb") and stripped not in triples:
                triples.append(stripped)
    if not triples:
        m_bpf = re.search(rb"\x00(bpf(?:el|eb)?)\x00", stream)
        if m_bpf:
            triples.append(m_bpf.group(1).decode("ascii"))

    producers: list[str] = []
    for m in _LLVM_PRODUCER_RE.finditer(joined_aligned):
        val = m.group(0).strip()
        if val not in producers:
            producers.append(val)

    data_layout: str | None = None
    dl_match = _LLVM_DATALAYOUT_RE.search(joined_aligned)
    if dl_match:
        data_layout = dl_match.group(0)

    # Fallback: check bit-shifted views of first 64 KB if triple/producer wasn't byte-aligned
    if not triples or not producers:
        prefix = stream[:65536]
        for view in _bit_shifted_views(prefix):
            view_text = "\n".join(
                m.decode("ascii", errors="ignore") for m in _ASCII_RUN_RE.findall(view)
            )
            if not triples:
                for m in _LLVM_TRIPLE_RE.finditer(view_text):
                    val = m.group(0)
                    if val not in triples:
                        triples.append(val)
            if not producers:
                for m in _LLVM_PRODUCER_RE.finditer(view_text):
                    val = m.group(0).strip()
                    if val not in producers:
                        producers.append(val)
            if data_layout is None:
                dl_m = _LLVM_DATALAYOUT_RE.search(view_text)
                if dl_m:
                    data_layout = dl_m.group(0)
            if triples and producers:
                break

    # Extract clean symbol / identifier candidates from byte-aligned strings
    ignored_tokens = set(triples)
    if data_layout:
        ignored_tokens.add(data_layout)
    symbols: list[str] = []
    sym_seen: set[str] = set()
    for s in ascii_strings:
        if s in ignored_tokens or any(p in s for p in producers):
            continue
        for tok in _LLVM_IDENT_RE.findall(s):
            if tok in sym_seen or tok in ignored_tokens:
                continue
            # Filter out obvious noise (all-digits/underscores or single-char repeats)
            if len(set(tok)) <= 2:
                continue
            sym_seen.add(tok)
            symbols.append(tok)
            if len(symbols) >= 64:
                break
        if len(symbols) >= 64:
            break

    arch_or_target: str | None = triples[0] if triples else meta.get("cpu_name")
    if triples:
        meta["target_triple"] = triples[0]
        if len(triples) > 1:
            meta["target_triples"] = triples[:8]
    if producers:
        meta["producer"] = producers[0]
    if data_layout:
        meta["data_layout"] = data_layout
    if symbols:
        meta["symbols"] = symbols

    findings: list[KernelIrFinding] = []
    fmt_label = "Wrapped LLVM Bitcode" if meta["wrapped"] else "Raw LLVM Bitcode"
    if arch_or_target:
        findings.append(
            KernelIrFinding(
                severity="info",
                kind="llvm_target",
                summary=f"{fmt_label} targeting '{arch_or_target}'",
                evidence={"target": arch_or_target, "wrapped": meta["wrapped"]},
            )
        )
    if producers:
        findings.append(
            KernelIrFinding(
                severity="info",
                kind="llvm_producer",
                summary=f"Bitcode producer: {producers[0]}",
                evidence={"producer": producers[0]},
            )
        )

    summary = [f"{fmt_label} ({len(stream)} bytes)"]
    if arch_or_target:
        summary.append(f"Target: {arch_or_target}")
    if producers:
        summary.append(f"Producer: {producers[0]}")
    if symbols:
        summary.append(f"Extracted {len(symbols)} identifier/symbol candidate(s)")

    return KernelIrReport(
        detected=True,
        artifact_type="llvm_bitcode",
        arch_or_target=arch_or_target,
        llvm_metadata=meta,
        findings=findings,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 3: CUDA Fatbin (0xBA55ED50) & Standalone PTX Inspector
# ---------------------------------------------------------------------------


def _lz4_decompress_block(src: bytes, uncompressed_size: int) -> bytes | None:
    """Minimal pure-Python LZ4 raw-block decompressor for CUDA 10+ fatbin payloads."""
    if uncompressed_size <= 0 or uncompressed_size > 64 * 1024 * 1024:
        return None
    out = bytearray()
    pos = 0
    src_len = len(src)
    while pos < src_len and len(out) < uncompressed_size:
        token = src[pos]
        pos += 1
        lit_len = token >> 4
        if lit_len == 15:
            while pos < src_len:
                b = src[pos]
                pos += 1
                lit_len += b
                if b != 255:
                    break
        if pos + lit_len > src_len:
            return None
        out.extend(src[pos : pos + lit_len])
        pos += lit_len
        if pos >= src_len or len(out) >= uncompressed_size:
            break
        if pos + 2 > src_len:
            return None
        match_off = src[pos] | (src[pos + 1] << 8)
        pos += 2
        if match_off == 0 or match_off > len(out):
            return None
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while pos < src_len:
                b = src[pos]
                pos += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - match_off
        for i in range(match_len):
            out.append(out[start + i])
            if len(out) >= uncompressed_size:
                break
    return bytes(out) if out else None


def _try_decompress_cuda_payload(
    payload: bytes,
    *,
    flags16: int = 0,
    flags64: int = 0,
    uncompressed_size: int = 0,
) -> tuple[bytes, bool]:
    """Attempt zlib, gzip, or NVIDIA LZ4 decompression on a Fatbin entry payload."""
    if not payload:
        return payload, False

    # 1. Zlib header detection (0x78 0x01 / 0x5E / 0x9C / 0xDA) or explicit zlib flag
    looks_zlib = len(payload) >= 2 and payload[0] == 0x78 and payload[1] in (0x01, 0x5E, 0x9C, 0xDA)
    if looks_zlib or (flags16 & 0x0010) or (flags64 & 0x0010):
        try:
            decompressed = zlib.decompressobj().decompress(payload)
            if decompressed:
                return decompressed, True
        except zlib.error:
            pass

    # 2. Gzip stream
    if len(payload) >= 2 and payload[:2] == b"\x1f\x8b":
        try:
            decompressed = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(payload)
            if decompressed:
                return decompressed, True
        except zlib.error:
            pass

    # 3. NVIDIA CUDA 10+ LZ4 block compression (flag bit 0x2000)
    if (flags64 & 0x2000) and uncompressed_size > 0:
        lz4_out = _lz4_decompress_block(payload, uncompressed_size)
        if lz4_out:
            return lz4_out, True

    return payload, False


def _extract_ptx_info(text: str) -> tuple[str | None, str | None, list[str]]:
    """Extract PTX version, ``.target sm_XX``, and ``.entry`` kernel names from PTX text."""
    ver_m = _PTX_VERSION_RE.search(text)
    tgt_m = _PTX_TARGET_RE.search(text)
    kernels: list[str] = []
    for k in _PTX_ENTRY_RE.findall(text):
        if k not in kernels:
            kernels.append(k)
    return (
        ver_m.group(1) if ver_m else None,
        tgt_m.group(1) if tgt_m else None,
        kernels,
    )


def _extract_cubin_info(payload: bytes) -> tuple[str | None, list[str]]:
    """Extract SM architecture and kernel symbol names from a CUBIN ELF payload."""
    elf = _parse_elf_headers(payload)
    if elf is None:
        return None, []
    sm_arch: str | None = None
    if elf.e_machine == _EM_CUDA:
        sm_num = elf.e_flags & 0xFF
        if sm_num == 0:
            sm_num = (elf.e_flags >> 8) & 0xFF
        if 10 <= sm_num <= 200:
            sm_arch = f"sm_{sm_num}"

    kernels: list[str] = []
    for sym_name, st_type, _, _ in _read_elf_symbols(payload, elf):
        if st_type == _STT_FUNC and sym_name not in kernels:
            kernels.append(sym_name)
    if not kernels:
        for sec in elf.sections:
            if sec.name.startswith(".text.") and len(sec.name) > 6:
                kname = sec.name[6:]
                if kname not in kernels:
                    kernels.append(kname)
    return sm_arch, kernels


def _validate_fatbin_at(data: bytes, offset: int) -> tuple[int, int] | None:
    """Validate a ``0xBA55ED50`` container header at *offset*; return ``(hdr_size, fat_size)``."""
    if offset < 0 or offset + 16 > len(data):
        return None
    magic, version, hdr_size, fat_size = struct.unpack_from("<IHHQ", data, offset)
    if magic != _FATBIN_MAGIC or version not in (1, 2):
        return None
    if hdr_size < 16 or hdr_size > 256 or fat_size < 16:
        return None
    if offset + hdr_size + 16 > len(data):
        return None
    # Verify first entry header looks structurally valid
    e_pos = offset + hdr_size
    kind, _, e_hdr_size, padded_sz = struct.unpack_from("<HHIQ", data, e_pos)
    if kind not in (1, 2, 4) or e_hdr_size < 16 or e_hdr_size > 512:
        return None
    if e_hdr_size + padded_sz > fat_size + 16:
        return None
    return hdr_size, fat_size


def _parse_fatbin_container(
    data: bytes,
    offset: int,
    *,
    start_index: int = 0,
) -> tuple[list[CudaEntryInfo], int]:
    """Parse one ``0xBA55ED50`` Fatbin container and return ``(entries, bytes_consumed)``."""
    validated = _validate_fatbin_at(data, offset)
    if validated is None:
        return [], 0
    hdr_size, fat_size = validated
    end = min(len(data), offset + hdr_size + fat_size)
    pos = offset + hdr_size
    entries: list[CudaEntryInfo] = []
    idx = start_index

    while pos + 16 <= end:
        kind_num, flags16, e_hdr_size, padded_payload_size = struct.unpack_from("<HHIQ", data, pos)
        if e_hdr_size < 16 or pos + e_hdr_size > end:
            break

        uncompressed_size = 0
        sm_arch: str | None = None
        flags64 = 0

        if e_hdr_size >= 0x20:
            # Standard NVIDIA 64-byte fatbin entry header layout
            sm_candidate = struct.unpack_from("<I", data, pos + 0x1C)[0]
            if 10 <= sm_candidate <= 200:
                sm_arch = f"sm_{sm_candidate}"
            u_low = struct.unpack_from("<I", data, pos + 0x10)[0]
            if u_low > 0:
                uncompressed_size = u_low
        elif e_hdr_size >= 0x18:
            # Compact 24-byte header variant: uncompressed_size(I), sm_arch(I)
            uncompressed_size, sm_candidate = struct.unpack_from("<II", data, pos + 0x10)
            if 10 <= sm_candidate <= 200:
                sm_arch = f"sm_{sm_candidate}"

        if e_hdr_size >= 0x30:
            flags64 = struct.unpack_from("<Q", data, pos + 0x28)[0]
        if e_hdr_size >= 0x38:
            u64 = struct.unpack_from("<Q", data, pos + 0x30)[0]
            if u64 > 0:
                uncompressed_size = int(u64)

        payload_start = pos + e_hdr_size
        payload_end = min(end, payload_start + padded_payload_size)
        raw_payload = data[payload_start:payload_end]

        payload, compressed = _try_decompress_cuda_payload(
            raw_payload,
            flags16=flags16,
            flags64=flags64,
            uncompressed_size=uncompressed_size,
        )

        if kind_num == 1:
            kind_str = "ptx"
        elif kind_num == 2:
            kind_str = "cubin_elf"
        else:
            kind_str = "unknown"

        kernels: list[str] = []
        if kind_str == "ptx":
            text = payload.rstrip(b"\x00").decode("utf-8", errors="ignore")
            _, ptx_sm, kernels = _extract_ptx_info(text)
            if ptx_sm:
                sm_arch = ptx_sm
        elif kind_str == "cubin_elf" and payload[:4] == _ELF_MAGIC:
            cubin_sm, kernels = _extract_cubin_info(payload)
            if cubin_sm and sm_arch is None:
                sm_arch = cubin_sm

        entries.append(
            CudaEntryInfo(
                index=idx,
                kind=kind_str,
                sm_arch=sm_arch,
                compressed=compressed,
                size=len(payload),
                kernels=kernels,
            )
        )
        idx += 1

        step = e_hdr_size + padded_payload_size
        if step <= 0:
            break
        pos += step

    return entries, (hdr_size + fat_size)


def _find_fatbin_containers_in_slice(
    data: bytes,
    start: int,
    end: int,
    *,
    max_containers: int = 16,
) -> list[int]:
    offsets: list[int] = []
    pos = start
    while pos < end and len(offsets) < max_containers:
        hit = data.find(_FATBIN_MAGIC_BYTES, pos, end)
        if hit == -1:
            break
        validated = _validate_fatbin_at(data, hit)
        if validated is not None:
            hdr_size, fat_size = validated
            offsets.append(hit)
            pos = hit + hdr_size + fat_size
        else:
            pos = hit + 4
    return offsets


def _inspect_cuda_fatbin(
    data: bytes,
    container_offsets: list[int],
    *,
    embedded_in: str | None = None,
) -> KernelIrReport:
    entries: list[CudaEntryInfo] = []
    for off in container_offsets:
        parsed, _ = _parse_fatbin_container(data, off, start_index=len(entries))
        entries.extend(parsed)

    if not entries:
        return KernelIrReport(detected=False, artifact_type="none")

    arches: list[str] = []
    all_kernels: list[str] = []
    for entry in entries:
        if entry.sm_arch and entry.sm_arch not in arches:
            arches.append(entry.sm_arch)
        for k in entry.kernels:
            if k not in all_kernels:
                all_kernels.append(k)

    arch_or_target = ", ".join(arches) if arches else None
    findings: list[KernelIrFinding] = []
    location = f"embedded in {embedded_in}" if embedded_in else "standalone"
    findings.append(
        KernelIrFinding(
            severity="info",
            kind="cuda_fatbin_detected",
            summary=(
                f"CUDA Fatbin ({location}): {len(entries)} entry/entries"
                + (f" targeting {arch_or_target}" if arch_or_target else "")
            ),
            evidence={
                "embedded_in": embedded_in,
                "entry_count": len(entries),
                "arches": arches,
                "kernels": all_kernels,
            },
        )
    )
    if all_kernels:
        findings.append(
            KernelIrFinding(
                severity="info",
                kind="cuda_kernels",
                summary=f"Discovered {len(all_kernels)} GPU kernel(s): {', '.join(all_kernels[:10])}",
                evidence={"kernels": all_kernels},
            )
        )

    summary = [
        f"CUDA Fatbin ({location}): {len(entries)} payload(s)"
        + (f", target {arch_or_target}" if arch_or_target else "")
    ]
    if all_kernels:
        summary.append(f"GPU kernels ({len(all_kernels)}): {', '.join(all_kernels[:8])}")

    return KernelIrReport(
        detected=True,
        artifact_type="cuda_fatbin",
        arch_or_target=arch_or_target,
        cuda_entries=entries,
        findings=findings,
        summary=summary,
    )


def _is_ptx_text(head: bytes) -> bool:
    """Fast check for standalone PTX assembly text without false positives on binaries."""
    if not head or b"\x00" in head:
        return False
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return bool(_PTX_VERSION_RE.search(text) and _PTX_TARGET_RE.search(text))


def _inspect_ptx(data: bytes) -> KernelIrReport:
    text = data.decode("utf-8", errors="replace")
    ptx_ver, sm_arch, kernels = _extract_ptx_info(text)
    entry = CudaEntryInfo(
        index=0,
        kind="ptx",
        sm_arch=sm_arch,
        compressed=False,
        size=len(data),
        kernels=kernels,
    )
    findings: list[KernelIrFinding] = [
        KernelIrFinding(
            severity="info",
            kind="cuda_ptx_detected",
            summary=(
                f"Standalone PTX {ptx_ver or '?'} targeting {sm_arch or 'unknown'} "
                f"with {len(kernels)} kernel(s)"
            ),
            evidence={"ptx_version": ptx_ver, "sm_arch": sm_arch, "kernels": kernels},
        )
    ]
    summary = [f"PTX {ptx_ver or '?'} ({sm_arch or 'unknown'}): {len(kernels)} kernel(s)"]
    if kernels:
        summary.append(f"GPU kernels: {', '.join(kernels[:8])}")

    return KernelIrReport(
        detected=True,
        artifact_type="ptx",
        arch_or_target=sm_arch,
        cuda_entries=[entry],
        findings=findings,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Fast File-Level Detection (<5ms) & Public Entrypoints
# ---------------------------------------------------------------------------


def _elf_has_embedded_fatbin(path: Path, file_size: int) -> bool:
    """Fast seek-based check for ``.nv_fatbin`` containing a valid ``0xBA55ED50`` container."""
    with path.open("rb") as fh:
        hdr = fh.read(64)
        if len(hdr) < 52 or hdr[:4] != _ELF_MAGIC:
            return False
        ei_class = hdr[4]
        ei_data = hdr[5]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            return False
        is_64 = ei_class == 2
        endian = "<" if ei_data == 1 else ">"

        if is_64:
            if len(hdr) < 64:
                return False
            _, _, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = (
                struct.unpack_from(f"{endian}HHIQQQIHHHHHH", hdr, 16)
            )
            min_sh = 64
        else:
            _, _, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = (
                struct.unpack_from(f"{endian}HHIIIIIHHHHHH", hdr, 16)
            )
            min_sh = 40

        if e_shoff == 0 or e_shnum == 0 or e_shentsize < min_sh or e_shstrndx >= e_shnum:
            return False
        sh_table_size = min(e_shnum, 4096) * e_shentsize
        if e_shoff + sh_table_size > file_size:
            return False

        fh.seek(e_shoff)
        sh_bytes = fh.read(sh_table_size)
        if len(sh_bytes) < min_sh:
            return False

        def _unpack_sh(i: int) -> tuple[int, int, int, int]:
            off = i * e_shentsize
            if is_64:
                sh_name, sh_type, _, _, sh_offset, sh_size = struct.unpack_from(
                    f"{endian}IIQQQQ", sh_bytes, off
                )
            else:
                sh_name, sh_type, _, _, sh_offset, sh_size = struct.unpack_from(
                    f"{endian}IIIIII", sh_bytes, off
                )
            return sh_name, sh_type, sh_offset, sh_size

        _, _, str_off, str_sz = _unpack_sh(e_shstrndx)
        if str_off >= file_size or str_sz == 0 or str_sz > 16 * 1024 * 1024:
            return False
        fh.seek(str_off)
        shstrtab = fh.read(min(str_sz, file_size - str_off))

        for i in range(min(e_shnum, len(sh_bytes) // e_shentsize)):
            sh_name, sh_type, sh_offset, sh_size = _unpack_sh(i)
            if sh_type == _SHT_NOBITS or sh_size < 32 or sh_offset + 32 > file_size:
                continue
            name = _read_cstr(shstrtab, sh_name)
            if name in _FATBIN_SECTION_NAMES:
                fh.seek(sh_offset)
                probe = fh.read(min(sh_size, 4096))
                if _find_fatbin_containers_in_slice(probe, 0, len(probe), max_containers=1):
                    return True
    return False


def _pe_has_embedded_fatbin(path: Path, file_size: int) -> bool:
    """Fast seek-based check for PE ``.nv_fatb`` section containing ``0xBA55ED50``."""
    with path.open("rb") as fh:
        dos = fh.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            return False
        e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        if e_lfanew + 24 > file_size:
            return False
        fh.seek(e_lfanew)
        pe_hdr = fh.read(24)
        if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
            return False
        num_sections = struct.unpack_from("<H", pe_hdr, 6)[0]
        opt_hdr_size = struct.unpack_from("<H", pe_hdr, 20)[0]
        sec_off = e_lfanew + 24 + opt_hdr_size
        sec_bytes_len = min(num_sections, 256) * 40
        if sec_off + sec_bytes_len > file_size:
            return False
        fh.seek(sec_off)
        sec_table = fh.read(sec_bytes_len)

        for i in range(len(sec_table) // 40):
            off = i * 40
            sec_name = sec_table[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            raw_size, raw_ptr = struct.unpack_from("<II", sec_table, off + 16)
            if sec_name in _FATBIN_SECTION_NAMES and raw_size >= 32 and raw_ptr + 32 <= file_size:
                fh.seek(raw_ptr)
                probe = fh.read(min(raw_size, 4096))
                if _find_fatbin_containers_in_slice(probe, 0, len(probe), max_containers=1):
                    return True
    return False


def detect_kernel_ir(path: Path) -> str | None:
    """Fast (<5ms) detector returning ``ebpf_elf``, ``llvm_bitcode``, ``cuda_fatbin``, ``ptx``, or ``None``."""
    p = Path(path)
    try:
        st = p.stat()
    except OSError:
        return None
    if not p.is_file() or st.st_size < 4:
        return None

    try:
        with p.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None

    if len(head) < 4:
        return None

    # 1. Raw LLVM Bitcode
    if head[:4] == _LLVM_BC_MAGIC:
        return "llvm_bitcode"

    # 2. Wrapped LLVM Bitcode (0x0B17C0DE)
    if head[:4] == _LLVM_WRAPPER_MAGIC_LE and len(head) >= 24:
        _, _, offset, _, _ = struct.unpack_from("<IIIII", head, 0)
        if offset >= 20 and offset + 4 <= st.st_size:
            if offset + 4 <= len(head):
                if head[offset : offset + 4] == _LLVM_BC_MAGIC:
                    return "llvm_bitcode"
            else:
                try:
                    with p.open("rb") as fh:
                        fh.seek(offset)
                        if fh.read(4) == _LLVM_BC_MAGIC:
                            return "llvm_bitcode"
                except OSError:
                    return None

    # 3. Standalone CUDA Fatbin (0xBA55ED50)
    if head[:4] == _FATBIN_MAGIC_BYTES and _validate_fatbin_at(head, 0) is not None:
        return "cuda_fatbin"

    # 4. ELF (eBPF EM_BPF=247 OR embedded .nv_fatbin)
    if head[:4] == _ELF_MAGIC and len(head) >= 20:
        ei_data = head[5]
        if ei_data in (1, 2):
            endian = "<" if ei_data == 1 else ">"
            e_machine = struct.unpack_from(f"{endian}H", head, 18)[0]
            if e_machine == _EM_BPF:
                return "ebpf_elf"
        try:
            if _elf_has_embedded_fatbin(p, st.st_size):
                return "cuda_fatbin"
        except OSError:
            return None
        return None

    # 5. PE with embedded .nv_fatbin / .nv_fatb
    if head[:2] == b"MZ":
        try:
            if _pe_has_embedded_fatbin(p, st.st_size):
                return "cuda_fatbin"
        except OSError:
            return None
        return None

    # 6. Standalone PTX text
    if _is_ptx_text(head):
        return "ptx"

    return None


def inspect_kernel_ir(
    path: Path,
    *,
    max_insns: int = 128,
    max_btf_types: int = 100,
) -> KernelIrReport:
    """Inspect an eBPF ELF, LLVM Bitcode, CUDA Fatbin, or PTX file."""
    p = Path(path)
    artifact = detect_kernel_ir(p)
    if artifact is None:
        return KernelIrReport(detected=False, artifact_type="none")

    try:
        data = p.read_bytes()
    except OSError:
        return KernelIrReport(detected=False, artifact_type="none")

    if artifact == "ebpf_elf":
        elf = _parse_elf_headers(data)
        if elf is None or elf.e_machine != _EM_BPF:
            return KernelIrReport(detected=False, artifact_type="none")
        return _inspect_ebpf_elf(data, elf, max_insns=max_insns, max_btf_types=max_btf_types)

    if artifact == "llvm_bitcode":
        return _inspect_llvm_bitcode(data)

    if artifact == "ptx":
        return _inspect_ptx(data)

    if artifact == "cuda_fatbin":
        if data[:4] == _FATBIN_MAGIC_BYTES:
            offsets = _find_fatbin_containers_in_slice(data, 0, len(data))
            return _inspect_cuda_fatbin(data, offsets, embedded_in=None)

        if data[:4] == _ELF_MAGIC:
            elf = _parse_elf_headers(data)
            offsets = []
            if elf is not None:
                for sec in elf.sections:
                    if sec.name in _FATBIN_SECTION_NAMES and sec.sh_type != _SHT_NOBITS:
                        sec_end = min(len(data), sec.sh_offset + sec.sh_size)
                        offsets.extend(_find_fatbin_containers_in_slice(data, sec.sh_offset, sec_end))
            return _inspect_cuda_fatbin(data, offsets, embedded_in="elf:.nv_fatbin")

        if data[:2] == b"MZ":
            offsets = []
            for sec_name, raw_ptr, raw_size in _parse_pe_sections(data):
                if sec_name in _FATBIN_SECTION_NAMES:
                    sec_end = min(len(data), raw_ptr + raw_size)
                    offsets.extend(_find_fatbin_containers_in_slice(data, raw_ptr, sec_end))
            return _inspect_cuda_fatbin(data, offsets, embedded_in="pe:.nv_fatb")

    return KernelIrReport(detected=False, artifact_type="none")
