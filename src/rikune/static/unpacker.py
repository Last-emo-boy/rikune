"""Safe isolated UPX unpacking and emulation-payload extraction helpers."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from pydantic import BaseModel

from rikune.core.models import BinaryMetadata, EmulationResult, SampleRecord
from rikune.core.workspace import SampleWorkspace
from rikune.static.formats import parse_binary_metadata

_UPX_SECTION_NAMES = frozenset({"upx0", "upx1", "upx2", "upx!"})
_UPX_BYTE_MARKERS: tuple[bytes, ...] = (b"UPX!", b"UPX0", b"UPX1", b"UPX2")
_SCAN_WINDOW_BYTES = 4 * 1024 * 1024
_DEFAULT_UPX_TIMEOUT_SEC = 60


class UnpackResult(BaseModel):
    ok: bool
    packer: str
    tool_used: str | None = None
    unpacked_bytes_size: int = 0
    derived_sample: SampleRecord | None = None
    error: str | None = None


def detect_packer(sample_path: Path, metadata: BinaryMetadata | None = None) -> str | None:
    """Detect whether a sample is packed with a supported packer (currently UPX)."""
    if metadata is not None:
        if any(hint.lower() == "upx" for hint in metadata.compiler_hints):
            return "upx"
        for sec in metadata.sections:
            parts = [part.strip().lower() for part in sec.name.split(".") if part.strip()]
            if any(part in _UPX_SECTION_NAMES for part in parts):
                return "upx"

    path = Path(sample_path)
    file_size = path.stat().st_size
    with path.open("rb") as fh:
        if file_size <= 2 * _SCAN_WINDOW_BYTES:
            chunks = [fh.read()]
        else:
            head = fh.read(_SCAN_WINDOW_BYTES)
            fh.seek(file_size - _SCAN_WINDOW_BYTES)
            tail = fh.read(_SCAN_WINDOW_BYTES)
            chunks = [head, tail]

    for chunk in chunks:
        if any(marker in chunk for marker in _UPX_BYTE_MARKERS):
            return "upx"

    return None


def is_upx_available() -> bool:
    """Return True if the `upx` executable is available on PATH."""
    return shutil.which("upx") is not None


def _resolve_upx_binary(upx_bin: str | None) -> str | None:
    if upx_bin is None:
        return shutil.which("upx")
    candidate = upx_bin.strip()
    if not candidate:
        return None
    return shutil.which(candidate)


def unpack_sample(
    workspace: SampleWorkspace,
    sample: SampleRecord,
    *,
    metadata: BinaryMetadata | None = None,
    upx_bin: str | None = None,
) -> UnpackResult:
    """Unpack a UPX-packed sample in an isolated temp directory and derive a child sample."""
    sample_path = workspace.sample_path(sample)
    packer = detect_packer(sample_path, metadata=metadata)
    if packer is None:
        return UnpackResult(
            ok=False,
            packer="none",
            tool_used=None,
            error="Sample is not packed with a supported packer (supported: upx).",
        )
    if packer != "upx":
        return UnpackResult(
            ok=False,
            packer=packer,
            tool_used=None,
            error=f"Packer '{packer}' is not supported for automatic unpacking.",
        )

    resolved_upx = _resolve_upx_binary(upx_bin)
    if resolved_upx is None:
        return UnpackResult(
            ok=False,
            packer="upx",
            tool_used=None,
            error="upx binary not found in PATH; install UPX to unpack this sample.",
        )

    with tempfile.TemporaryDirectory(prefix="rikune-unpack-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        tmp_in = tmp_root / "input.bin"
        tmp_out = tmp_root / "unpacked.bin"
        shutil.copyfile(sample_path, tmp_in)

        try:
            proc = subprocess.run(
                [resolved_upx, "-d", "-o", str(tmp_out), str(tmp_in)],
                capture_output=True,
                text=True,
                timeout=_DEFAULT_UPX_TIMEOUT_SEC,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return UnpackResult(
                ok=False,
                packer="upx",
                tool_used="upx",
                error=f"upx -d timed out after {_DEFAULT_UPX_TIMEOUT_SEC}s.",
            )
        except OSError as exc:
            return UnpackResult(
                ok=False,
                packer="upx",
                tool_used="upx",
                error=f"Failed to execute upx: {exc}",
            )

        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            msg = f"upx -d failed (exit {proc.returncode})"
            if detail:
                msg = f"{msg}: {detail}"
            return UnpackResult(
                ok=False,
                packer="upx",
                tool_used="upx",
                error=msg,
            )

        if not tmp_out.is_file():
            return UnpackResult(
                ok=False,
                packer="upx",
                tool_used="upx",
                error="upx -d completed without creating an unpacked output file.",
            )

        unpacked_bytes = tmp_out.read_bytes()

    if not unpacked_bytes:
        return UnpackResult(
            ok=False,
            packer="upx",
            tool_used="upx",
            error="upx -d produced an empty output file.",
        )

    if unpacked_bytes == sample_path.read_bytes():
        return UnpackResult(
            ok=False,
            packer="upx",
            tool_used="upx",
            error="Unpacked output is identical to the input sample.",
        )

    orig_name = Path(sample.filename)
    derived_filename = f"{orig_name.stem}.unpacked{orig_name.suffix}"
    child = workspace.derive_bytes(
        unpacked_bytes,
        filename=derived_filename,
        parent_sha256=sample.sha256,
        derivation_note="unpacked via upx -d",
    )
    child_meta = parse_binary_metadata(workspace.sample_path(child))
    updated_child = workspace.store.upsert_sample(
        child.model_copy(
            update={
                "file_format": child_meta.file_format,
                "arch": child_meta.arch,
                "bits": child_meta.bits,
                "endianness": child_meta.endianness,
            }
        )
    )

    return UnpackResult(
        ok=True,
        packer="upx",
        tool_used="upx",
        unpacked_bytes_size=len(unpacked_bytes),
        derived_sample=updated_child,
    )


def _decode_hex_payload(hex_str: str, context: str) -> bytes:
    cleaned = "".join(hex_str.split())
    if not cleaned:
        return b""
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hex data in emulation {context}: {exc}") from exc


def extract_emulation_payload(
    emu_result: EmulationResult,
    *,
    memory_label: str | None = None,
    write_index: int | None = None,
) -> tuple[bytes, str]:
    """Extract concrete payload bytes and a derivation note from an EmulationResult."""
    if memory_label is not None and write_index is not None:
        raise ValueError("Specify at most one of memory_label or write_index.")

    if memory_label is not None:
        if memory_label not in emu_result.memory_reads:
            raise ValueError(f"Emulation memory_reads does not contain label '{memory_label}'.")
        entry = emu_result.memory_reads[memory_label]
        if not isinstance(entry, dict):
            raise ValueError(f"Emulation memory_reads['{memory_label}'] is not a buffer entry.")
        if "error" in entry and not entry.get("hex"):
            raise ValueError(f"Emulation memory_reads['{memory_label}'] failed: {entry['error']}")
        raw_hex = entry.get("hex")
        if not isinstance(raw_hex, str) or not raw_hex.strip():
            raise ValueError(f"Emulation memory_reads['{memory_label}'] contains no hex bytes.")
        payload = _decode_hex_payload(raw_hex, f"memory_reads['{memory_label}']")
        if not payload:
            raise ValueError(f"Emulation memory_reads['{memory_label}'] decoded to empty bytes.")
        addr = entry.get("address")
        addr_part = f" at 0x{addr:x}" if isinstance(addr, int) else ""
        note = (
            f"extracted from emulation memory_reads['{memory_label}']{addr_part} "
            f"(start=0x{emu_result.start_address:x}, {len(payload)} bytes)"
        )
        return payload, note

    if write_index is not None:
        if write_index < 0 or write_index >= len(emu_result.memory_writes):
            raise ValueError(
                f"write_index {write_index} is out of range "
                f"(available writes: {len(emu_result.memory_writes)})."
            )
        write = emu_result.memory_writes[write_index]
        payload = _decode_hex_payload(write.hex_preview, f"memory_writes[{write_index}]")
        if not payload:
            raise ValueError(f"Emulation memory_writes[{write_index}] contains no bytes.")
        note = (
            f"extracted from emulation memory_writes[{write_index}] at 0x{write.address:x} "
            f"(start=0x{emu_result.start_address:x}, {len(payload)} bytes)"
        )
        return payload, note

    primary_candidates: list[tuple[bytes, str]] = []
    fallback_candidates: list[tuple[bytes, str]] = []

    for idx, write in enumerate(emu_result.memory_writes):
        try:
            payload = _decode_hex_payload(write.hex_preview, f"memory_writes[{idx}]")
        except ValueError:
            continue
        if payload:
            note = (
                f"extracted from emulation memory_writes[{idx}] at 0x{write.address:x} "
                f"(start=0x{emu_result.start_address:x}, {len(payload)} bytes)"
            )
            primary_candidates.append((payload, note))

    for label, entry in emu_result.memory_reads.items():
        if not isinstance(entry, dict):
            continue
        raw_hex = entry.get("hex")
        if not isinstance(raw_hex, str) or not raw_hex.strip():
            continue
        try:
            payload = _decode_hex_payload(raw_hex, f"memory_reads['{label}']")
        except ValueError:
            continue
        if not payload:
            continue
        addr = entry.get("address")
        addr_part = f" at 0x{addr:x}" if isinstance(addr, int) else ""
        note = (
            f"extracted from emulation memory_reads['{label}']{addr_part} "
            f"(start=0x{emu_result.start_address:x}, {len(payload)} bytes)"
        )
        if label.startswith("__"):
            fallback_candidates.append((payload, note))
        else:
            primary_candidates.append((payload, note))

    candidates = primary_candidates or fallback_candidates
    if not candidates:
        raise ValueError("No non-empty payload found in emulation memory_writes or memory_reads.")

    return max(candidates, key=lambda item: len(item[0]))
