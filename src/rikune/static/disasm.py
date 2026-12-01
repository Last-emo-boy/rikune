"""Capstone-based fast disassembly with target resolution and inline annotations."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_ARCH_MIPS,
    CS_ARCH_RISCV,
    CS_ARCH_X86,
    CS_GRP_BRANCH_RELATIVE,
    CS_GRP_CALL,
    CS_GRP_JUMP,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    CS_MODE_BIG_ENDIAN,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_MIPS32,
    CS_MODE_RISCV32,
    CS_MODE_RISCV64,
    Cs,
)
from capstone.arm64 import (
    ARM64_OP_IMM,
    ARM64_OP_MEM,
    ARM64_OP_REG,
    ARM64_SFT_LSL,
)
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    DisasmInstruction,
    ExportEntry,
    ImportEntry,
)

_BRANCH_GROUPS = frozenset({CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_BRANCH_RELATIVE})
_FIXED_WIDTH_ARCHES = frozenset({"arm64", "aarch64", "arm", "mips", "riscv32", "riscv64"})
_MAX_AUTO_DISASM_BYTES = 65536
_X86_MAX_INSN_BYTES = 15
_STRING_PREVIEW_MIN_LEN = 4
_STRING_PREVIEW_MAX_LEN = 64


def _capstone_engine(arch: str, bits: int = 64, endianness: str = "little") -> Cs:
    a = arch.strip().lower()
    endian = CS_MODE_BIG_ENDIAN if endianness == "big" else CS_MODE_LITTLE_ENDIAN
    if a in ("x86_64", "amd64", "x64"):
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
    elif a in ("x86", "i386", "ia32"):
        cs = Cs(CS_ARCH_X86, CS_MODE_32)
    elif a in ("arm64", "aarch64"):
        cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM | endian)
    elif a == "arm":
        cs = Cs(CS_ARCH_ARM, CS_MODE_ARM | endian)
    elif a == "mips":
        cs = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | endian)
    elif a == "riscv64":
        cs = Cs(CS_ARCH_RISCV, CS_MODE_RISCV64)
    elif a == "riscv32":
        cs = Cs(CS_ARCH_RISCV, CS_MODE_RISCV32)
    else:
        raise ValueError(
            f"Unsupported Capstone architecture: '{arch}'. "
            "Use Rizin/Ghidra backend for non-Capstone ISAs."
        )
    cs.detail = True
    return cs


def _arm64_reg_key(insn: Any, reg_id: int) -> str:
    name = str(insn.reg_name(reg_id) or "")
    if len(name) >= 2 and name[0] in ("x", "w") and name[1:].isdigit():
        return f"g{name[1:]}"
    return name


def _resolve_x86_target(insn: Any, *, bits: int = 64) -> tuple[int | None, bool]:
    mask = (1 << 64) - 1 if bits >= 64 else 0xFFFFFFFF
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return int(insn.address + insn.size + op.mem.disp) & mask, True

    if any(g in _BRANCH_GROUPS for g in insn.groups):
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                return int(op.imm) & mask, False

    return None, False


def _resolve_arm64_target(insn: Any, adrp_pages: dict[str, int]) -> tuple[int | None, bool]:
    mnem = str(insn.mnemonic)
    ops = insn.operands
    target: int | None = None
    is_relative_calc = False

    if mnem == "adrp" and len(ops) >= 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
        adrp_pages[_arm64_reg_key(insn, ops[0].reg)] = int(ops[1].imm)
        return None, False

    if mnem == "adr" and len(ops) >= 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
        target = int(ops[1].imm)
        is_relative_calc = True
    elif (
        mnem == "add"
        and len(ops) >= 3
        and ops[0].type == ARM64_OP_REG
        and ops[1].type == ARM64_OP_REG
        and ops[2].type == ARM64_OP_IMM
    ):
        src_key = _arm64_reg_key(insn, ops[1].reg)
        if src_key in adrp_pages:
            imm = int(ops[2].imm)
            if getattr(ops[2].shift, "type", 0) == ARM64_SFT_LSL:
                imm <<= int(ops[2].shift.value)
            target = adrp_pages[src_key] + imm
            is_relative_calc = True
    elif mnem.startswith(("ldr", "ldu", "str", "stu")):
        if len(ops) >= 2 and ops[1].type == ARM64_OP_IMM:
            target = int(ops[1].imm)
            is_relative_calc = True
        else:
            for op in ops:
                if op.type == ARM64_OP_MEM and op.mem.index == 0:
                    base_key = _arm64_reg_key(insn, op.mem.base)
                    if base_key in adrp_pages:
                        target = adrp_pages[base_key] + int(op.mem.disp)
                        is_relative_calc = True
                        break
    elif any(g in _BRANCH_GROUPS for g in insn.groups):
        for op in reversed(ops):
            if op.type == ARM64_OP_IMM:
                target = int(op.imm)
                break

    # Invalidate registers overwritten by this instruction so stale adrp pages aren't reused.
    if mnem in ("bl", "blr"):
        adrp_pages.clear()
    else:
        try:
            _, regs_write = insn.regs_access()
        except Exception:
            regs_write = ()
        for reg_id in regs_write:
            adrp_pages.pop(_arm64_reg_key(insn, reg_id), None)

    return target, is_relative_calc


def _read_ascii_string_preview(
    target_va: int,
    metadata: BinaryMetadata,
    raw_bytes: bytes,
) -> str | None:
    for sec in metadata.sections:
        span = max(sec.virtual_size, sec.raw_size)
        if not (sec.virtual_address <= target_va < sec.virtual_address + span):
            continue
        if "x" in sec.permissions.lower():
            return None
        delta = target_va - sec.virtual_address
        if delta >= sec.raw_size:
            return None
        start = sec.raw_offset + delta
        if start < 0 or start >= len(raw_bytes):
            return None
        sec_end = min(len(raw_bytes), sec.raw_offset + sec.raw_size)
        end = min(sec_end, start + _STRING_PREVIEW_MAX_LEN + 1)
        chars: list[str] = []
        for b in raw_bytes[start:end]:
            if 0x20 <= b <= 0x7E:
                chars.append(chr(b))
            else:
                break
        if len(chars) < _STRING_PREVIEW_MIN_LEN:
            return None
        if len(chars) > _STRING_PREVIEW_MAX_LEN:
            return "".join(chars[:_STRING_PREVIEW_MAX_LEN]) + "..."
        return "".join(chars)
    return None


def _build_lookup_tables(
    metadata: BinaryMetadata | None,
    annotations: list[AnnotationRecord] | None,
) -> tuple[dict[int, str], dict[int, ImportEntry], dict[int, ExportEntry]]:
    ann_labels: dict[int, str] = {}
    if annotations:
        by_addr: dict[int, dict[str, str]] = {}
        for ann in annotations:
            if ann.kind in ("rename", "decoded_value"):
                by_addr.setdefault(ann.address, {})[ann.kind] = ann.value
        for addr, entries in by_addr.items():
            rename = entries.get("rename")
            decoded = entries.get("decoded_value")
            if rename and decoded:
                ann_labels[addr] = f"{rename} ({decoded})"
            elif rename:
                ann_labels[addr] = rename
            elif decoded:
                ann_labels[addr] = f"decoded:{decoded}"

    import_map: dict[int, ImportEntry] = {}
    export_map: dict[int, ExportEntry] = {}
    if metadata is not None:
        base = metadata.image_base
        for imp in metadata.imports:
            if imp.address is not None:
                import_map[imp.address] = imp
                if base:
                    import_map.setdefault(base + imp.address, imp)
        for exp in metadata.exports:
            export_map[exp.address] = exp
            if base:
                export_map.setdefault(base + exp.address, exp)

    return ann_labels, import_map, export_map


def _build_target_comment(
    target: int,
    *,
    is_relative_calc: bool,
    ann_labels: dict[int, str],
    import_map: dict[int, ImportEntry],
    export_map: dict[int, ExportEntry],
    metadata: BinaryMetadata | None,
    raw_bytes: bytes | None,
) -> str | None:
    if target in ann_labels:
        return f"0x{target:x} -> {ann_labels[target]}"
    if target in import_map:
        return f"0x{target:x} -> import:{import_map[target].name}"
    if target in export_map:
        return f"0x{target:x} -> export:{export_map[target].name}"
    if raw_bytes is not None and metadata is not None:
        preview = _read_ascii_string_preview(target, metadata, raw_bytes)
        if preview is not None:
            return f"0x{target:x} -> {preview!r}"
        for sec in metadata.sections:
            span = max(sec.virtual_size, sec.raw_size)
            if sec.virtual_address <= target < sec.virtual_address + span:
                if sec.raw_size == 0 and sec.name:
                    return f"0x{target:x} -> [{sec.name}]"
                break
    if is_relative_calc:
        return f"0x{target:x}"
    return None


def _is_truncated_tail(cs: Cs, tail: bytes, address: int) -> bool:
    """Return True if tail is an incomplete instruction cut off by the end of a decode window."""
    if not tail:
        return False
    if cs.arch in (CS_ARCH_ARM64, CS_ARCH_ARM, CS_ARCH_MIPS, CS_ARCH_RISCV):
        return len(tail) < 4
    if cs.arch == CS_ARCH_X86:
        if len(tail) >= _X86_MAX_INSN_BYTES:
            return False
        pad_len = _X86_MAX_INSN_BYTES - len(tail)
        for fill in (b"\x00", b"\x90"):
            probe = next(cs.disasm(tail + fill * pad_len, address, count=1), None)
            if probe is not None and int(probe.size) > len(tail):
                return True
    return False


def disassemble_bytes(
    code: bytes,
    *,
    arch: str = "x86_64",
    bits: int = 64,
    endianness: str = "little",
    base_address: int = 0,
    max_instructions: int = 64,
    metadata: BinaryMetadata | None = None,
    raw_bytes: bytes | None = None,
    annotations: list[AnnotationRecord] | None = None,
    resync_on_invalid: bool = True,
) -> list[DisasmInstruction]:
    cs = _capstone_engine(arch, bits=bits, endianness=endianness)
    ann_labels, import_map, export_map = _build_lookup_tables(metadata, annotations)
    adrp_pages: dict[str, int] = {}
    x86_bits = 64 if (cs.mode & CS_MODE_64) else 32

    out: list[DisasmInstruction] = []
    offset = 0
    total_len = len(code)

    while offset < total_len and len(out) < max_instructions:
        cur_addr = base_address + offset
        remaining = max_instructions - len(out)
        for insn in cs.disasm(code[offset:], cur_addr, count=remaining):
            target_address: int | None = None
            is_relative_calc = False
            if cs.arch == CS_ARCH_X86:
                target_address, is_relative_calc = _resolve_x86_target(insn, bits=x86_bits)
            elif cs.arch == CS_ARCH_ARM64:
                target_address, is_relative_calc = _resolve_arm64_target(insn, adrp_pages)
                if target_address is not None:
                    target_address &= (1 << 64) - 1

            comment: str | None = None
            if target_address is not None:
                comment = _build_target_comment(
                    target_address,
                    is_relative_calc=is_relative_calc,
                    ann_labels=ann_labels,
                    import_map=import_map,
                    export_map=export_map,
                    metadata=metadata,
                    raw_bytes=raw_bytes,
                )

            out.append(
                DisasmInstruction(
                    address=int(insn.address),
                    mnemonic=insn.mnemonic,
                    op_str=insn.op_str,
                    bytes_hex=insn.bytes.hex(),
                    size=int(insn.size),
                    target_address=target_address,
                    comment=comment,
                )
            )
            offset += int(insn.size)
            if len(out) >= max_instructions:
                break

        if len(out) >= max_instructions or offset >= total_len:
            break
        if not resync_on_invalid:
            break
        if _is_truncated_tail(cs, code[offset:], base_address + offset):
            break

        b = code[offset]
        adrp_pages.clear()
        out.append(
            DisasmInstruction(
                address=base_address + offset,
                mnemonic=".byte",
                op_str=f"0x{b:02x}",
                bytes_hex=f"{b:02x}",
                size=1,
                comment="invalid/unrecognized opcode",
            )
        )
        offset += 1

    return out


def vaddr_to_file_offset(vaddr: int, metadata: BinaryMetadata) -> int | None:
    for sec in metadata.sections:
        end = sec.virtual_address + max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= vaddr < end:
            delta = vaddr - sec.virtual_address
            if delta < sec.raw_size:
                return sec.raw_offset + delta
    return None


def disassemble_sample(
    path: Path,
    metadata: BinaryMetadata,
    *,
    address: int | None = None,
    file_offset: int | None = None,
    byte_length: int | None = None,
    max_instructions: int = 64,
    arch_override: str | None = None,
    annotations: list[AnnotationRecord] | None = None,
    resync_on_invalid: bool = True,
) -> list[DisasmInstruction]:
    data = path.read_bytes()
    if file_offset is not None:
        raw_off = file_offset
        base_addr = address if address is not None else file_offset
    else:
        target_va = address if address is not None else metadata.entry_point
        mapped = vaddr_to_file_offset(target_va, metadata)
        if mapped is not None:
            raw_off = mapped
            base_addr = target_va
        else:
            raw_off = max(0, target_va)
            base_addr = target_va

    if raw_off < 0 or raw_off >= len(data):
        raise ValueError(f"Offset 0x{raw_off:x} is outside sample bounds ({len(data)} bytes)")

    effective_arch = arch_override or metadata.arch
    if byte_length is None:
        bytes_per_insn = 4 if effective_arch.strip().lower() in _FIXED_WIDTH_ARCHES else _X86_MAX_INSN_BYTES
        effective_byte_length = min(
            max(1, max_instructions) * bytes_per_insn + 16,
            _MAX_AUTO_DISASM_BYTES,
        )
    else:
        effective_byte_length = max(1, byte_length)

    chunk = data[raw_off : raw_off + effective_byte_length]
    return disassemble_bytes(
        chunk,
        arch=effective_arch,
        bits=metadata.bits or 64,
        endianness=metadata.endianness,
        base_address=base_addr,
        max_instructions=max_instructions,
        metadata=metadata,
        raw_bytes=data,
        annotations=annotations,
        resync_on_invalid=resync_on_invalid,
    )
