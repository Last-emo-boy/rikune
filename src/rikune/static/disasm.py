"""Capstone-based fast disassembly for raw bytes, file offsets, or virtual addresses."""

from __future__ import annotations

from pathlib import Path

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_ARCH_MIPS,
    CS_ARCH_RISCV,
    CS_ARCH_X86,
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

from rikune.core.models import BinaryMetadata, DisasmInstruction


def _capstone_engine(arch: str, bits: int = 64, endianness: str = "little") -> Cs:
    a = arch.lower()
    endian = CS_MODE_BIG_ENDIAN if endianness == "big" else CS_MODE_LITTLE_ENDIAN
    if a in ("x86_64", "amd64", "x64"):
        return Cs(CS_ARCH_X86, CS_MODE_64)
    if a in ("x86", "i386", "ia32"):
        return Cs(CS_ARCH_X86, CS_MODE_32)
    if a in ("arm64", "aarch64"):
        return Cs(CS_ARCH_ARM64, CS_MODE_ARM | endian)
    if a == "arm":
        return Cs(CS_ARCH_ARM, CS_MODE_ARM | endian)
    if a == "mips":
        return Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | endian)
    if a == "riscv64":
        return Cs(CS_ARCH_RISCV, CS_MODE_RISCV64)
    if a == "riscv32":
        return Cs(CS_ARCH_RISCV, CS_MODE_RISCV32)
    return Cs(CS_ARCH_X86, CS_MODE_64 if bits >= 64 else CS_MODE_32)


def disassemble_bytes(
    code: bytes,
    *,
    arch: str = "x86_64",
    bits: int = 64,
    endianness: str = "little",
    base_address: int = 0,
    max_instructions: int = 64,
) -> list[DisasmInstruction]:
    cs = _capstone_engine(arch, bits=bits, endianness=endianness)
    out: list[DisasmInstruction] = []
    for insn in cs.disasm(code, base_address):
        out.append(
            DisasmInstruction(
                address=int(insn.address),
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
                bytes_hex=insn.bytes.hex(),
                size=int(insn.size),
            )
        )
        if len(out) >= max_instructions:
            break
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
    byte_length: int = 256,
    max_instructions: int = 64,
    arch_override: str | None = None,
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

    chunk = data[raw_off : raw_off + max(1, byte_length)]
    return disassemble_bytes(
        chunk,
        arch=arch_override or metadata.arch,
        bits=metadata.bits or 64,
        endianness=metadata.endianness,
        base_address=base_addr,
        max_instructions=max_instructions,
    )
