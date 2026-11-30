"""Tests for non-destructive binary patching with Capstone & Unicorn verification."""

from __future__ import annotations

import shutil
import stat
import struct
import subprocess
from pathlib import Path

import pytest

from rikune.config import RikuneConfig
from rikune.core.models import BinaryMetadata, SampleRecord, SectionInfo
from rikune.core.store import SQLiteStore
from rikune.core.workspace import SampleWorkspace, compute_sha256
from rikune.static.disasm import disassemble_bytes, disassemble_sample
from rikune.static.formats import parse_binary_metadata
from rikune.static.patcher import PatchOp, apply_binary_patches
from rikune.verify.unicorn_emu import emulate_bytes, emulate_function


@pytest.fixture
def workspace(tmp_path: Path) -> SampleWorkspace:
    cfg = RikuneConfig(home=tmp_path / "rikune_home")
    store = SQLiteStore(cfg.db_path)
    ws = SampleWorkspace(cfg, store)
    yield ws
    store.close()


def _register_raw(
    workspace: SampleWorkspace,
    tmp_path: Path,
    name: str,
    data: bytes,
    *,
    arch: str = "x86_64",
    bits: int = 64,
) -> tuple[SampleRecord, BinaryMetadata]:
    raw_file = tmp_path / name
    raw_file.write_bytes(data)
    sample = workspace.open_file(raw_file)
    meta = BinaryMetadata(file_format="raw", arch=arch, bits=bits, endianness="little")
    sample = workspace.store.upsert_sample(
        sample.model_copy(update={"file_format": "raw", "arch": arch, "bits": bits})
    )
    return sample, meta


def test_patch_bytes_and_non_destructive_lineage(
    workspace: SampleWorkspace,
    tmp_path: Path,
) -> None:
    original_data = bytes.fromhex("554889e5b8000000005dc3")
    sample, meta = _register_raw(workspace, tmp_path, "func.bin", original_data, arch="x86_64")
    orig_path = workspace.sample_path(sample)

    res = apply_binary_patches(
        workspace,
        sample,
        meta,
        [PatchOp(file_offset=4, kind="bytes", hex_bytes="b8 01 00 00 00")],
        filename="func_ret1.bin",
        note="force return 1",
    )

    assert res.ok is True
    assert res.parent_sha256 == sample.sha256
    assert res.derived_sample.sha256 != sample.sha256
    assert res.derived_sample.parent_sha256 == sample.sha256
    assert res.derived_sample.filename == "func_ret1.bin"
    assert res.derived_sample.derivation_note == "force return 1"
    assert len(res.applied) == 1
    assert res.applied[0].original_hex == "b800000000"
    assert res.applied[0].patched_hex == "b801000000"

    # Original sample must remain immutable and read-only.
    assert orig_path.read_bytes() == original_data
    assert compute_sha256(orig_path) == sample.sha256
    assert (stat.S_IMODE(orig_path.stat().st_mode) & 0o222) == 0

    # Child bytes reflect exact patch.
    patched_bytes = workspace.sample_path(res.derived_sample).read_bytes()
    assert patched_bytes == bytes.fromhex("554889e5b8010000005dc3")

    # Lineage tree contains derived child under parent.
    lineage = workspace.lineage(sample.sha256)
    assert lineage.sha256 == sample.sha256
    assert [c.sha256 for c in lineage.children] == [res.derived_sample.sha256]


def test_patch_nop_x86_arm64_arm_and_alignment_validation(
    workspace: SampleWorkspace,
    tmp_path: Path,
) -> None:
    # x86_64 NOPs
    x64_sample, x64_meta = _register_raw(
        workspace, tmp_path, "x64.bin", b"\xcc" * 16, arch="x86_64"
    )
    res_x64 = apply_binary_patches(
        workspace, x64_sample, x64_meta, [PatchOp(file_offset=2, kind="nop", length=5)]
    )
    patched_x64 = workspace.sample_path(res_x64.derived_sample).read_bytes()
    assert patched_x64[2:7] == b"\x90" * 5
    assert res_x64.applied[0].patched_hex == "90" * 5

    # ARM64 NOPs (4-byte 1f 20 03 d5)
    arm64_sample, arm64_meta = _register_raw(
        workspace, tmp_path, "arm64.bin", b"\x00" * 16, arch="arm64"
    )
    res_arm64 = apply_binary_patches(
        workspace, arm64_sample, arm64_meta, [PatchOp(file_offset=4, kind="nop", length=8)]
    )
    patched_arm64 = workspace.sample_path(res_arm64.derived_sample).read_bytes()
    assert patched_arm64[4:12] == b"\x1f\x20\x03\xd5" * 2
    insns = disassemble_bytes(patched_arm64[4:12], arch="arm64", bits=64)
    assert [i.mnemonic for i in insns] == ["nop", "nop"]

    # ARM64 non-multiple-of-4 must be rejected
    with pytest.raises(ValueError, match="multiple of 4"):
        apply_binary_patches(
            workspace, arm64_sample, arm64_meta, [PatchOp(file_offset=0, kind="nop", length=6)]
        )

    # ARM32 NOPs (4-byte 00 f0 20 e3)
    arm_sample, arm_meta = _register_raw(
        workspace, tmp_path, "arm.bin", b"\xff" * 12, arch="arm", bits=32
    )
    res_arm = apply_binary_patches(
        workspace, arm_sample, arm_meta, [PatchOp(file_offset=0, kind="nop", length=8)]
    )
    patched_arm = workspace.sample_path(res_arm.derived_sample).read_bytes()
    assert patched_arm[:8] == b"\x00\xf0\x20\xe3" * 2
    with pytest.raises(ValueError, match="multiple of 4"):
        apply_binary_patches(
            workspace, arm_sample, arm_meta, [PatchOp(file_offset=0, kind="nop", length=3)]
        )


def test_invert_branch_x86_short_and_near(
    workspace: SampleWorkspace,
    tmp_path: Path,
) -> None:
    # je +4 (74 04), ja +4 (77 04), near je +0x10 (0f 84 10 00 00 00), nop (90), jmp +2 (eb 02)
    code = bytes.fromhex("7404" "7704" "0f8410000000" "90" "eb02")
    sample, meta = _register_raw(workspace, tmp_path, "jcc_x64.bin", code, arch="x86_64")

    res = apply_binary_patches(
        workspace,
        sample,
        meta,
        [
            PatchOp(file_offset=0, kind="invert_branch"),
            PatchOp(file_offset=2, kind="invert_branch"),
            PatchOp(file_offset=4, kind="invert_branch"),
        ],
    )
    patched = workspace.sample_path(res.derived_sample).read_bytes()
    assert patched[:10] == bytes.fromhex("7504" "7604" "0f8510000000")
    assert res.applied[0].original_hex == "74"
    assert res.applied[0].patched_hex == "75"
    assert res.applied[1].original_hex == "77"
    assert res.applied[1].patched_hex == "76"
    assert res.applied[2].original_hex == "0f84"
    assert res.applied[2].patched_hex == "0f85"

    # Capstone confirms inverted mnemonics.
    insns = disassemble_bytes(patched[:10], arch="x86_64", bits=64)
    assert [i.mnemonic for i in insns] == ["jne", "jbe", "jne"]

    # Round-trip inversion restores original bytes.
    res_rt = apply_binary_patches(
        workspace,
        res.derived_sample,
        meta,
        [
            PatchOp(file_offset=0, kind="invert_branch"),
            PatchOp(file_offset=2, kind="invert_branch"),
            PatchOp(file_offset=4, kind="invert_branch"),
        ],
    )
    assert workspace.sample_path(res_rt.derived_sample).read_bytes() == code

    # Non-conditional instructions (nop, unconditional jmp) must be rejected.
    with pytest.raises(ValueError, match="not a recognized"):
        apply_binary_patches(
            workspace, sample, meta, [PatchOp(file_offset=10, kind="invert_branch")]
        )
    with pytest.raises(ValueError, match="not a recognized"):
        apply_binary_patches(
            workspace, sample, meta, [PatchOp(file_offset=11, kind="invert_branch")]
        )


def test_invert_branch_arm64_bcond_cbz_tbz_and_rejection(
    workspace: SampleWorkspace,
    tmp_path: Path,
) -> None:
    b_eq = struct.pack("<I", 0x54000080)  # b.eq #0x10
    cbz_x0 = struct.pack("<I", 0xB4000080)  # cbz x0, #0x10
    cbnz_w0 = struct.pack("<I", 0x35000080)  # cbnz w0, #0x10
    tbz_x0 = struct.pack("<I", 0x36000080)  # tbz x0, #0, #0x10
    tbnz_x0 = struct.pack("<I", 0x37080080)  # tbnz x0, #1, #0x10
    nop = b"\x1f\x20\x03\xd5"
    b_al = struct.pack("<I", 0x5400008E)  # b.al (unconditional)

    code = b_eq + cbz_x0 + cbnz_w0 + tbz_x0 + tbnz_x0 + nop + b_al
    sample, meta = _register_raw(workspace, tmp_path, "jcc_arm64.bin", code, arch="arm64")

    res = apply_binary_patches(
        workspace,
        sample,
        meta,
        [
            PatchOp(file_offset=0, kind="invert_branch"),
            PatchOp(file_offset=4, kind="invert_branch"),
            PatchOp(file_offset=8, kind="invert_branch"),
            PatchOp(file_offset=12, kind="invert_branch"),
            PatchOp(file_offset=16, kind="invert_branch"),
        ],
    )
    patched = workspace.sample_path(res.derived_sample).read_bytes()
    insns = disassemble_bytes(patched[:20], arch="arm64", bits=64)
    assert [i.mnemonic for i in insns] == ["b.ne", "cbnz", "cbz", "tbnz", "tbz"]

    # Round-trip restores original instruction words.
    res_rt = apply_binary_patches(
        workspace,
        res.derived_sample,
        meta,
        [PatchOp(file_offset=off, kind="invert_branch") for off in (0, 4, 8, 12, 16)],
    )
    assert workspace.sample_path(res_rt.derived_sample).read_bytes() == code

    # Reject non-branch (`nop`) and unconditional (`b.al`).
    with pytest.raises(ValueError, match="not a recognized ARM64 conditional branch"):
        apply_binary_patches(
            workspace, sample, meta, [PatchOp(file_offset=20, kind="invert_branch")]
        )
    with pytest.raises(ValueError, match="not a recognized ARM64 conditional branch"):
        apply_binary_patches(
            workspace, sample, meta, [PatchOp(file_offset=24, kind="invert_branch")]
        )


def test_bounds_validation_and_atomicity(
    workspace: SampleWorkspace,
    tmp_path: Path,
) -> None:
    sample, _ = _register_raw(workspace, tmp_path, "bounds.bin", b"\x90" * 8, arch="x86_64")
    meta_with_sec = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=0x401000,
                virtual_size=8,
                raw_offset=0,
                raw_size=8,
                entropy=0.0,
                permissions="r-x",
            )
        ],
    )

    with pytest.raises(ValueError, match="At least one"):
        apply_binary_patches(workspace, sample, meta_with_sec, [])

    with pytest.raises(ValueError, match="file_offset or address"):
        apply_binary_patches(workspace, sample, meta_with_sec, [PatchOp(kind="nop", length=1)])

    with pytest.raises(ValueError, match="could not be mapped"):
        apply_binary_patches(
            workspace, sample, meta_with_sec, [PatchOp(address=0xDEAD0000, kind="nop", length=1)]
        )

    # Second patch out-of-bounds must abort cleanly with zero derived samples created.
    with pytest.raises(ValueError, match="exceeds sample size"):
        apply_binary_patches(
            workspace,
            sample,
            meta_with_sec,
            [
                PatchOp(address=0x401000, kind="bytes", hex_bytes="cc"),
                PatchOp(file_offset=6, kind="bytes", hex_bytes="aabbccdd"),
            ],
        )
    assert workspace.lineage(sample.sha256).children == []


def test_unicorn_verification_raw_x64_and_arm64(
    workspace: SampleWorkspace,
    tmp_path: Path,
) -> None:
    # x86_64: int check_secret(int edi) { if (edi == 0x1337) return 1; return 0; }
    #   0: 81 ff 37 13 00 00   cmp edi, 0x1337
    #   6: 75 06               jne +6 (-> 14)
    #   8: b8 01 00 00 00      mov eax, 1
    #  13: c3                  ret
    #  14: 31 c0               xor eax, eax
    #  16: c3                  ret
    x64_code = bytes.fromhex("81ff37130000" "7506" "b801000000" "c3" "31c0" "c3")
    x64_sample, x64_meta = _register_raw(workspace, tmp_path, "check_x64.bin", x64_code, arch="x86_64")

    assert emulate_bytes(x64_code, arch="x86_64", args=[0x1337]).return_value == 1
    assert emulate_bytes(x64_code, arch="x86_64", args=[0]).return_value == 0

    x64_res = apply_binary_patches(
        workspace, x64_sample, x64_meta, [PatchOp(file_offset=6, kind="invert_branch")]
    )
    x64_patched = workspace.sample_path(x64_res.derived_sample).read_bytes()
    assert emulate_bytes(x64_patched, arch="x86_64", args=[0]).return_value == 1
    assert emulate_bytes(x64_patched, arch="x86_64", args=[0x1337]).return_value == 0

    # ARM64: int check_secret(int w0) { if (w0 == 0x1337) return 1; return 0; }
    arm64_code = b"".join(
        struct.pack("<I", w)
        for w in (
            0x528266E1,  # movz w1, #0x1337
            0x6B01001F,  # cmp w0, w1
            0x54000061,  # b.ne +12 (to movz w0, #0)
            0x52800020,  # movz w0, #1
            0xD65F03C0,  # ret
            0x52800000,  # movz w0, #0
            0xD65F03C0,  # ret
        )
    )
    arm64_sample, arm64_meta = _register_raw(
        workspace, tmp_path, "check_arm64.bin", arm64_code, arch="arm64"
    )

    assert emulate_bytes(arm64_code, arch="arm64", args=[0x1337]).return_value == 1
    assert emulate_bytes(arm64_code, arch="arm64", args=[0]).return_value == 0

    arm64_res = apply_binary_patches(
        workspace, arm64_sample, arm64_meta, [PatchOp(file_offset=8, kind="invert_branch")]
    )
    arm64_patched = workspace.sample_path(arm64_res.derived_sample).read_bytes()
    assert emulate_bytes(arm64_patched, arch="arm64", args=[0]).return_value == 1
    assert emulate_bytes(arm64_patched, arch="arm64", args=[0x1337]).return_value == 0


def test_unicorn_verification_compiled_c_binary(
    workspace: SampleWorkspace,
    tmp_path: Path,
) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available on host")

    src = tmp_path / "secret_check.c"
    src.write_text(
        "int check_secret(int x) {\n"
        "    if (x == 0x1337) {\n"
        "        return 1;\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "int main(void) { return check_secret(0); }\n",
        encoding="utf-8",
    )
    bin_path = tmp_path / "secret_check"
    subprocess.run([cc, "-O0", "-o", str(bin_path), str(src)], check=True)

    sample = workspace.open_file(bin_path)
    orig_path = workspace.sample_path(sample)
    orig_sha = sample.sha256
    orig_bytes = orig_path.read_bytes()

    meta = parse_binary_metadata(orig_path)
    sample = workspace.store.upsert_sample(
        sample.model_copy(
            update={
                "file_format": meta.file_format,
                "arch": meta.arch,
                "bits": meta.bits,
                "endianness": meta.endianness,
            }
        )
    )

    check_export = next(
        (exp for exp in meta.exports if exp.name.lstrip("_") == "check_secret"),
        None,
    )
    assert check_export is not None, f"check_secret export not found in {[e.name for e in meta.exports]}"
    func_va = check_export.address

    # Verify original behavior in Unicorn: 0x1337 -> 1, 0 -> 0.
    emu_orig_right = emulate_function(orig_path, meta, start_address=func_va, args=[0x1337])
    emu_orig_wrong = emulate_function(orig_path, meta, start_address=func_va, args=[0])
    assert emu_orig_right.ok is True and emu_orig_right.return_value == 1
    assert emu_orig_wrong.ok is True and emu_orig_wrong.return_value == 0

    # Disassemble check_secret and find its conditional branch VA.
    insns = disassemble_sample(orig_path, meta, address=func_va, byte_length=128, max_instructions=32)
    cond_mnemonics = {
        "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle",
        "b.eq", "b.ne", "b.hs", "b.lo", "b.cs", "b.cc", "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le",
        "cbz", "cbnz", "tbz", "tbnz",
    }
    branch_insn = next((i for i in insns if i.mnemonic.lower() in cond_mnemonics), None)
    assert branch_insn is not None, f"No conditional branch found in {[i.mnemonic for i in insns]}"

    patch_res = apply_binary_patches(
        workspace,
        sample,
        meta,
        [PatchOp(address=branch_insn.address, kind="invert_branch")],
    )
    assert patch_res.ok is True
    assert patch_res.parent_sha256 == orig_sha
    assert patch_res.derived_sample.sha256 != orig_sha
    assert patch_res.derived_sample.file_format == meta.file_format
    assert patch_res.derived_sample.arch == meta.arch

    # Original sample untouched and read-only.
    assert orig_path.read_bytes() == orig_bytes
    assert compute_sha256(orig_path) == orig_sha
    assert (stat.S_IMODE(orig_path.stat().st_mode) & 0o222) == 0

    # Child sample appears in workspace lineage.
    lineage = workspace.lineage(orig_sha)
    assert any(child.sha256 == patch_res.derived_sample.sha256 for child in lineage.children)

    # Unicorn emulating the patched child now returns 1 for wrong input (x = 0) and 0 for 0x1337!
    child_path = workspace.sample_path(patch_res.derived_sample)
    child_meta = parse_binary_metadata(child_path)
    emu_patched_wrong = emulate_function(child_path, child_meta, start_address=func_va, args=[0])
    emu_patched_right = emulate_function(child_path, child_meta, start_address=func_va, args=[0x1337])
    assert emu_patched_wrong.ok is True and emu_patched_wrong.return_value == 1
    assert emu_patched_right.ok is True and emu_patched_right.return_value == 0
