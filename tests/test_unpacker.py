"""Unit tests for UPX detection, isolated unpacking, lineage derivation, and emulation payload extraction."""

from __future__ import annotations

import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from rikune.core.models import BinaryMetadata, EmulationMemoryWrite, EmulationResult, SectionInfo
from rikune.engine import RikuneEngine
from rikune.static import (
    UnpackResult,
    detect_packer,
    extract_emulation_payload,
    is_upx_available,
    unpack_sample,
)


def _write_fake_upx(script_path: Path, payload_path: Path, *, mode: str = "copy") -> Path:
    """Create a small executable script emulating `upx -d -o <out> <in>`."""
    body = f"""#!{sys.executable}
import shutil
import sys
from pathlib import Path

args = sys.argv[1:]
if "-d" not in args or "-o" not in args:
    sys.stderr.write("expected -d -o <out> <in>\\n")
    sys.exit(2)

out_idx = args.index("-o") + 1
out_path = Path(args[out_idx])
in_path = Path(args[-1])

mode = {mode!r}
if mode == "fail":
    sys.stderr.write("upx: CantUnpackException: corrupted compressed data\\n")
    sys.exit(1)
elif mode == "same":
    shutil.copyfile(in_path, out_path)
elif mode == "copy":
    shutil.copyfile({str(payload_path)!r}, out_path)
else:
    sys.exit(3)
"""
    script_path.write_text(body, encoding="utf-8")
    script_path.chmod(script_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script_path


def test_detect_packer_markers_sections_and_clean_binaries(
    tmp_path: Path, compiled_crackme: Path
) -> None:
    for marker in (b"UPX!", b"UPX0", b"UPX1", b"UPX2"):
        sample_file = tmp_path / f"marked_{marker.decode('ascii', errors='ignore').strip('!')}.bin"
        sample_file.write_bytes(b"\x7fELF" + b"\x00" * 32 + marker + b"\x00" * 16)
        assert detect_packer(sample_file) == "upx"

    clean_file = tmp_path / "clean.bin"
    clean_file.write_bytes(b"hello world plain binary data without any packer signatures")
    assert detect_packer(clean_file) is None

    # Metadata section detection works even when raw bytes lack magic markers.
    meta_with_upx_section = BinaryMetadata(
        file_format="pe",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(
                name="UPX1",
                virtual_address=0x401000,
                virtual_size=0x1000,
                raw_offset=0x400,
                raw_size=0x800,
                entropy=7.9,
                permissions="rwx",
            )
        ],
    )
    assert detect_packer(clean_file, metadata=meta_with_upx_section) == "upx"

    meta_with_hint = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        compiler_hints=["upx"],
    )
    assert detect_packer(clean_file, metadata=meta_with_hint) == "upx"

    # Normal natively compiled fixture is not detected as UPX-packed.
    assert detect_packer(compiled_crackme) is None


def test_is_upx_available_respects_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/local/bin/upx" if cmd == "upx" else None)
    assert is_upx_available() is True

    monkeypatch.setattr(shutil, "which", lambda _cmd: None)
    assert is_upx_available() is False


def test_unpack_sample_not_packed_and_upx_unavailable(
    engine: RikuneEngine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plain_path = tmp_path / "plain.bin"
    plain_path.write_bytes(b"not a packed binary at all")
    plain_sample = engine.open_sample(plain_path)

    res_plain = unpack_sample(engine.workspace, plain_sample)
    assert isinstance(res_plain, UnpackResult)
    assert res_plain.ok is False
    assert res_plain.packer == "none"
    assert res_plain.tool_used is None
    assert res_plain.derived_sample is None
    assert res_plain.error is not None

    packed_path = tmp_path / "packed.exe"
    packed_path.write_bytes(b"MZ" + b"\x00" * 64 + b"UPX0" + b"\x00" * 16 + b"UPX!" + b"\x90" * 32)
    packed_sample = engine.open_sample(packed_path)

    # Simulate upx not installed on PATH.
    monkeypatch.setattr(shutil, "which", lambda _cmd: None)
    res_missing = unpack_sample(engine.workspace, packed_sample)
    assert res_missing.ok is False
    assert res_missing.packer == "upx"
    assert res_missing.tool_used is None
    assert res_missing.derived_sample is None
    assert res_missing.error is not None
    assert "upx" in res_missing.error.lower()


def test_unpack_sample_happy_path_and_lineage(
    engine: RikuneEngine, tmp_path: Path, compiled_crackme: Path
) -> None:
    packed_bytes = b"MZ" + b"\x00" * 48 + b"UPX0" + b"\x00" * 16 + b"UPX1" + b"\x00" * 16 + b"UPX!"
    packed_path = tmp_path / "implant.exe"
    packed_path.write_bytes(packed_bytes)
    parent = engine.open_sample(packed_path)
    stored_parent_path = engine.workspace.sample_path(parent)

    fake_upx = _write_fake_upx(tmp_path / "fake_upx.py", compiled_crackme, mode="copy")
    result = unpack_sample(engine.workspace, parent, upx_bin=str(fake_upx))

    assert result.ok is True
    assert result.packer == "upx"
    assert result.tool_used == "upx"
    assert result.error is None
    assert result.unpacked_bytes_size == compiled_crackme.stat().st_size
    assert result.derived_sample is not None

    child = result.derived_sample
    assert child.parent_sha256 == parent.sha256
    assert child.filename == "implant.unpacked.exe"
    assert child.derivation_note == "unpacked via upx -d"
    assert child.file_format in ("macho", "elf", "pe")
    assert child.arch in ("arm64", "x86_64")
    assert child.bits == 64

    # Parent stored bytes must remain untouched.
    assert stored_parent_path.read_bytes() == packed_bytes

    # Lineage tree reflects parent -> unpacked child.
    lineage = engine.workspace.lineage(parent.sha256)
    assert lineage.sha256 == parent.sha256
    assert len(lineage.children) == 1
    assert lineage.children[0].sha256 == child.sha256
    assert lineage.children[0].derivation_note == "unpacked via upx -d"


def test_unpack_sample_tool_failure_and_identical_output(
    engine: RikuneEngine, tmp_path: Path, compiled_crackme: Path
) -> None:
    packed_path = tmp_path / "corrupt_upx.bin"
    packed_path.write_bytes(b"\x7fELF" + b"\x00" * 32 + b"UPX!" + b"\xaa" * 32)
    sample = engine.open_sample(packed_path)

    failing_upx = _write_fake_upx(tmp_path / "fail_upx.py", compiled_crackme, mode="fail")
    res_fail = unpack_sample(engine.workspace, sample, upx_bin=str(failing_upx))
    assert res_fail.ok is False
    assert res_fail.packer == "upx"
    assert res_fail.tool_used == "upx"
    assert res_fail.derived_sample is None
    assert res_fail.error is not None
    assert "CantUnpackException" in res_fail.error

    same_upx = _write_fake_upx(tmp_path / "same_upx.py", compiled_crackme, mode="same")
    res_same = unpack_sample(engine.workspace, sample, upx_bin=str(same_upx))
    assert res_same.ok is False
    assert res_same.packer == "upx"
    assert res_same.derived_sample is None
    assert res_same.error is not None
    assert "identical" in res_same.error.lower()


def test_unpack_sample_with_real_upx_if_installed(
    engine: RikuneEngine, tmp_path: Path, compiled_crackme: Path
) -> None:
    if not is_upx_available():
        pytest.skip("real upx binary not installed on host")

    packed_copy = tmp_path / "real_packed_crackme"
    pack_proc = subprocess.run(
        ["upx", "-q", "-o", str(packed_copy), str(compiled_crackme)],
        capture_output=True,
        text=True,
        check=False,
    )
    if pack_proc.returncode != 0 or not packed_copy.is_file():
        pytest.skip(f"host upx could not pack test binary: {(pack_proc.stderr or pack_proc.stdout).strip()}")

    parent = engine.open_sample(packed_copy)
    result = unpack_sample(engine.workspace, parent)
    assert result.ok is True
    assert result.packer == "upx"
    assert result.tool_used == "upx"
    assert result.derived_sample is not None
    assert result.derived_sample.parent_sha256 == parent.sha256


def test_extract_emulation_payload_reads_writes_autoselect_and_errors(
    engine: RikuneEngine, tmp_path: Path
) -> None:
    decoded_cfg = b"https://c2.example.invalid/stage2\x00"
    small_write = b"\xde\xad\xbe\xef"
    large_write = b"MZ" + b"\x90" * 62

    emu = EmulationResult(
        ok=True,
        arch="x86_64",
        start_address=0x401200,
        end_address=0x401280,
        instructions_executed=42,
        stop_reason="completed",
        memory_reads={
            "out_buf": {
                "address": 0x600000,
                "size": len(decoded_cfg),
                "hex": decoded_cfg.hex(),
                "ascii": "https://c2.example.invalid/stage2",
            },
            "empty_buf": {"address": 0x601000, "size": 0, "hex": ""},
            "bad_read": {"address": 0x900000, "error": "UC_ERR_READ_UNMAPPED"},
            "__stub_calls__": {"count": 1, "calls": [{"name": "memcpy"}]},
            "__stub_stdout__": {"size": 200, "hex": (b"A" * 200).hex(), "ascii": "A" * 200},
        },
        memory_writes=[
            EmulationMemoryWrite(address=0x700000, size=len(small_write), hex_preview=small_write.hex()),
            EmulationMemoryWrite(address=0x701000, size=len(large_write), hex_preview=large_write.hex()),
        ],
    )

    # 1. Explicit memory_label
    payload, note = extract_emulation_payload(emu, memory_label="out_buf")
    assert payload == decoded_cfg
    assert "out_buf" in note
    assert "0x600000" in note

    # 2. Explicit write_index
    payload_w, note_w = extract_emulation_payload(emu, write_index=0)
    assert payload_w == small_write
    assert "memory_writes[0]" in note_w
    assert "0x700000" in note_w

    # 3. Auto-select picks largest primary buffer (large_write=64 bytes > decoded_cfg=34 > small_write=4),
    #    preferring real buffers/writes over dunder __stub_stdout__.
    auto_bytes, auto_note = extract_emulation_payload(emu)
    assert auto_bytes == large_write
    assert "memory_writes[1]" in auto_note

    # 4. Derive child sample directly using extracted (payload, note).
    parent_file = tmp_path / "loader.bin"
    parent_file.write_bytes(b"loader stub bytes")
    parent = engine.open_sample(parent_file)
    derived = engine.workspace.derive_bytes(
        auto_bytes,
        filename="stage2.bin",
        parent_sha256=parent.sha256,
        derivation_note=auto_note,
    )
    assert derived.parent_sha256 == parent.sha256
    assert derived.file_format == "pe"
    assert derived.size == len(large_write)

    # 5. Fallback to __stub_stdout__ when no primary buffers exist.
    stdout_only = EmulationResult(
        ok=True,
        arch="x86_64",
        start_address=0x401000,
        end_address=0x401020,
        instructions_executed=5,
        stop_reason="completed",
        memory_reads={
            "__stub_stdout__": {"size": 5, "hex": b"hello".hex(), "ascii": "hello"},
        },
    )
    fb_bytes, fb_note = extract_emulation_payload(stdout_only)
    assert fb_bytes == b"hello"
    assert "__stub_stdout__" in fb_note

    # 6. Error handling cases.
    with pytest.raises(ValueError, match="at most one"):
        extract_emulation_payload(emu, memory_label="out_buf", write_index=0)

    with pytest.raises(ValueError, match="does not contain label"):
        extract_emulation_payload(emu, memory_label="missing")

    with pytest.raises(ValueError, match="no hex bytes"):
        extract_emulation_payload(emu, memory_label="empty_buf")

    with pytest.raises(ValueError, match="UC_ERR_READ_UNMAPPED"):
        extract_emulation_payload(emu, memory_label="bad_read")

    with pytest.raises(ValueError, match="out of range"):
        extract_emulation_payload(emu, write_index=99)

    empty_emu = EmulationResult(
        ok=True,
        arch="x86_64",
        start_address=0x401000,
        end_address=0x401000,
        instructions_executed=0,
        stop_reason="completed",
    )
    with pytest.raises(ValueError, match="No non-empty payload"):
        extract_emulation_payload(empty_emu)
