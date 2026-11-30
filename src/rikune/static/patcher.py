"""Non-destructive binary patching (bytes, arch-accurate NOPs, conditional branch inversion)."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from rikune.core.models import BinaryMetadata, SampleRecord
from rikune.core.workspace import SampleWorkspace
from rikune.static.disasm import vaddr_to_file_offset
from rikune.static.formats import parse_binary_metadata

_X86_ARCHES = frozenset({"x86", "x86_64", "amd64", "x64", "i386", "ia32"})
_ARM64_ARCHES = frozenset({"arm64", "aarch64"})
_ARM_ARCHES = frozenset({"arm", "arm32"})
_WASM_ARCHES = frozenset({"wasm", "wasm32", "wasm64"})

_X86_NOP = b"\x90"
_ARM64_NOP = b"\x1f\x20\x03\xd5"
_ARM_NOP = b"\x00\xf0\x20\xe3"
_WASM_NOP = b"\x01"

_X86_JCC_MNEMONICS: tuple[str, ...] = (
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
)
_ARM64_COND_MNEMONICS: tuple[str, ...] = (
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le",
)


class PatchOp(BaseModel):
    address: int | None = None
    file_offset: int | None = None
    kind: Literal["bytes", "nop", "invert_branch"] = "bytes"
    hex_bytes: str | None = None
    length: int | None = None


class AppliedPatch(BaseModel):
    address: int | None = None
    file_offset: int
    kind: str
    original_hex: str
    patched_hex: str
    description: str


class PatchResult(BaseModel):
    ok: bool
    parent_sha256: str
    derived_sample: SampleRecord
    applied: list[AppliedPatch] = Field(default_factory=list)


def _normalize_arch(metadata: BinaryMetadata, sample: SampleRecord) -> str:
    raw = (metadata.arch or "").strip().lower()
    if not raw or raw == "unknown":
        raw = (sample.arch or "").strip().lower()
    if raw in _X86_ARCHES:
        return "x86_64" if raw in ("x86_64", "amd64", "x64") else "x86"
    if raw in _ARM64_ARCHES:
        return "arm64"
    if raw in _ARM_ARCHES:
        return "arm"
    if raw in _WASM_ARCHES:
        return "wasm32"
    return raw or "unknown"


def _resolve_file_offset(op: PatchOp, metadata: BinaryMetadata, data_len: int) -> int:
    if op.file_offset is None and op.address is None:
        raise ValueError("PatchOp must specify either file_offset or address.")

    if op.file_offset is not None:
        raw_off = op.file_offset
    else:
        assert op.address is not None
        mapped = vaddr_to_file_offset(op.address, metadata)
        if mapped is not None:
            raw_off = mapped
        elif not metadata.sections and metadata.file_format in ("raw", "unknown"):
            raw_off = op.address - metadata.image_base
        else:
            raise ValueError(
                f"Virtual address 0x{op.address:x} could not be mapped to a file offset."
            )

    if raw_off < 0 or raw_off >= data_len:
        raise ValueError(
            f"Patch file offset 0x{raw_off:x} is out of bounds for sample size {data_len}."
        )
    return raw_off


def _decode_hex_bytes(hex_bytes: str | None) -> bytes:
    if hex_bytes is None:
        raise ValueError("Patch kind 'bytes' requires hex_bytes.")
    cleaned = "".join(hex_bytes.split())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        raise ValueError("Patch hex_bytes cannot be empty.")
    try:
        decoded = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hex_bytes '{hex_bytes}': {exc}") from exc
    if not decoded:
        raise ValueError("Patch hex_bytes decoded to empty bytes.")
    return decoded


def _build_nop_bytes(arch: str, length: int | None) -> bytes:
    if length is None or length <= 0:
        raise ValueError("Patch kind 'nop' requires a positive length.")
    if arch in ("x86", "x86_64"):
        return _X86_NOP * length
    if arch == "arm64":
        if length % 4 != 0:
            raise ValueError(f"ARM64 NOP length must be a multiple of 4 bytes, got {length}.")
        return _ARM64_NOP * (length // 4)
    if arch == "arm":
        if length % 4 != 0:
            raise ValueError(f"ARM NOP length must be a multiple of 4 bytes, got {length}.")
        return _ARM_NOP * (length // 4)
    if arch in _WASM_ARCHES:
        return _WASM_NOP * length
    raise ValueError(f"NOP patching is not supported for architecture '{arch}'.")


def _invert_x86_branch(data: bytes, offset: int, arch: str) -> tuple[bytes, bytes, str]:
    b0 = data[offset]
    if 0x70 <= b0 <= 0x7F:
        new_b0 = b0 ^ 0x01
        old_mnem = _X86_JCC_MNEMONICS[b0 - 0x70]
        new_mnem = _X86_JCC_MNEMONICS[new_b0 - 0x70]
        return (
            bytes([b0]),
            bytes([new_b0]),
            f"invert {arch} short jcc: {old_mnem} (0x{b0:02x}) -> {new_mnem} (0x{new_b0:02x})",
        )

    if b0 == 0x0F and offset + 2 <= len(data):
        b1 = data[offset + 1]
        if 0x80 <= b1 <= 0x8F:
            new_b1 = b1 ^ 0x01
            old_mnem = _X86_JCC_MNEMONICS[b1 - 0x80]
            new_mnem = _X86_JCC_MNEMONICS[new_b1 - 0x80]
            return (
                bytes([0x0F, b1]),
                bytes([0x0F, new_b1]),
                f"invert {arch} near jcc: {old_mnem} (0f {b1:02x}) -> {new_mnem} (0f {new_b1:02x})",
            )

    preview = data[offset : min(len(data), offset + 4)].hex()
    raise ValueError(
        f"Bytes at file offset 0x{offset:x} ({preview}) are not a recognized {arch} conditional branch."
    )


def _invert_arm64_branch(data: bytes, offset: int) -> tuple[bytes, bytes, str]:
    if offset + 4 > len(data):
        raise ValueError(f"Not enough bytes at 0x{offset:x} for 4-byte ARM64 branch instruction.")
    orig_bytes = data[offset : offset + 4]
    (word,) = struct.unpack("<I", orig_bytes)

    if (word & 0xFF000010) == 0x54000000:
        cond = word & 0x0F
        if cond < len(_ARM64_COND_MNEMONICS):
            new_word = word ^ 0x01
            old_c, new_c = _ARM64_COND_MNEMONICS[cond], _ARM64_COND_MNEMONICS[new_word & 0x0F]
            return orig_bytes, struct.pack("<I", new_word), f"invert arm64 b.cond: b.{old_c} -> b.{new_c}"

    if (word & 0x7E000000) == 0x34000000:
        new_word = word ^ 0x01000000
        old_m, new_m = ("cbnz", "cbz") if (word & 0x01000000) else ("cbz", "cbnz")
        return orig_bytes, struct.pack("<I", new_word), f"invert arm64 branch: {old_m} -> {new_m}"

    if (word & 0x7E000000) == 0x36000000:
        new_word = word ^ 0x01000000
        old_m, new_m = ("tbnz", "tbz") if (word & 0x01000000) else ("tbz", "tbnz")
        return orig_bytes, struct.pack("<I", new_word), f"invert arm64 branch: {old_m} -> {new_m}"

    raise ValueError(
        f"Bytes at file offset 0x{offset:x} ({orig_bytes.hex()}, 0x{word:08x}) "
        "are not a recognized ARM64 conditional branch (B.cond / CBZ / CBNZ / TBZ / TBNZ)."
    )


def _plan_patch(
    op: PatchOp,
    data: bytes,
    metadata: BinaryMetadata,
    arch: str,
) -> tuple[int, bytes, AppliedPatch]:
    offset = _resolve_file_offset(op, metadata, len(data))

    if op.kind == "bytes":
        replacement = _decode_hex_bytes(op.hex_bytes)
        if op.length is not None and op.length != len(replacement):
            raise ValueError(
                f"Patch length ({op.length}) does not match hex_bytes length ({len(replacement)})."
            )
        end = offset + len(replacement)
        if end > len(data):
            raise ValueError(
                f"Patch of {len(replacement)} byte(s) at 0x{offset:x} exceeds sample size {len(data)}."
            )
        original = data[offset:end]
        description = f"write {len(replacement)} byte(s) at 0x{offset:x}"
    elif op.kind == "nop":
        replacement = _build_nop_bytes(arch, op.length)
        end = offset + len(replacement)
        if end > len(data):
            raise ValueError(
                f"NOP patch of {len(replacement)} byte(s) at 0x{offset:x} exceeds sample size {len(data)}."
            )
        original = data[offset:end]
        description = f"nop {len(replacement)} byte(s) ({arch}) at 0x{offset:x}"
    elif op.kind == "invert_branch":
        if arch in ("x86", "x86_64"):
            original, replacement, description = _invert_x86_branch(data, offset, arch)
        elif arch == "arm64":
            original, replacement, description = _invert_arm64_branch(data, offset)
        else:
            raise ValueError(
                f"Branch inversion is not supported for architecture '{arch}'."
            )
    else:
        raise ValueError(f"Unsupported patch kind: {op.kind}")

    applied = AppliedPatch(
        address=op.address,
        file_offset=offset,
        kind=op.kind,
        original_hex=original.hex(),
        patched_hex=replacement.hex(),
        description=description,
    )
    return offset, replacement, applied


def apply_binary_patches(
    workspace: SampleWorkspace,
    sample: SampleRecord,
    metadata: BinaryMetadata,
    patches: list[PatchOp],
    *,
    filename: str | None = None,
    note: str | None = None,
    arch_override: str | None = None,
) -> PatchResult:
    """Validate and apply patches to a copy of sample bytes, deriving a new child sample."""
    if not patches:
        raise ValueError("At least one patch operation is required.")

    sample_path = workspace.sample_path(sample)
    raw_bytes = sample_path.read_bytes()
    arch = (
        arch_override.strip().lower()
        if arch_override and arch_override.strip()
        else _normalize_arch(metadata, sample)
    )

    # Validate every patch and bounds before writing any bytes.
    planned = [_plan_patch(op, raw_bytes, metadata, arch) for op in patches]

    patched_buf = bytearray(raw_bytes)
    applied: list[AppliedPatch] = []
    for offset, replacement, record in planned:
        patched_buf[offset : offset + len(replacement)] = replacement
        applied.append(record)

    orig_name = Path(sample.filename)
    derived_filename = (
        filename.strip()
        if filename and filename.strip()
        else f"{orig_name.stem}.patched{orig_name.suffix}"
    )
    if note and note.strip():
        derivation_note = note.strip()
    else:
        summary = "; ".join(p.description for p in applied[:3])
        if len(applied) > 3:
            summary = f"{summary}; +{len(applied) - 3} more"
        derivation_note = f"patched ({len(applied)} op(s)): {summary}"

    child = workspace.derive_bytes(
        bytes(patched_buf),
        filename=derived_filename,
        parent_sha256=sample.sha256,
        derivation_note=derivation_note,
    )
    child_meta = parse_binary_metadata(workspace.sample_path(child))
    updated_child = workspace.store.upsert_sample(
        child.model_copy(
            update={
                "file_format": child_meta.file_format,
                "arch": child_meta.arch if child_meta.arch != "unknown" else metadata.arch,
                "bits": child_meta.bits or metadata.bits,
                "endianness": (
                    child_meta.endianness if child_meta.arch != "unknown" else metadata.endianness
                ),
            }
        )
    )

    return PatchResult(
        ok=True,
        parent_sha256=sample.sha256,
        derived_sample=updated_child,
        applied=applied,
    )
