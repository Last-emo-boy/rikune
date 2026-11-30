"""Tests for Self-Modifying Code (SMC) / OEP detection and PEB module split."""

from __future__ import annotations

import struct
from pathlib import Path

from rikune.core.models import BinaryMetadata
from rikune.static.unpacker import extract_emulation_payload
from rikune.verify import peb as peb_mod
from rikune.verify import stubs as stubs_mod
from rikune.verify.unicorn_emu import HEAP_BASE, emulate_bytes, emulate_function

X64_STAGE2 = b"\xb8\x37\x13\x00\x00\xc3"  # mov eax, 0x1337; ret
ARM64_STAGE2 = struct.pack("<II", 0xD2800840, 0xD65F03C0)  # mov x0, #0x42; ret


def _build_x64_xor_decrypt_stub(oep_addr: int, stage2: bytes, xor_key: int = 0x5A) -> bytes:
    """Build an x86_64 stub that XOR-decrypts `stage2` into `oep_addr` and jumps to it."""
    encrypted = bytes(b ^ xor_key for b in stage2)
    stub = (
        b"\x48\xbf" + struct.pack("<Q", oep_addr)  # movabs rdi, oep_addr
        + b"\x48\x89\xfa"  # mov rdx, rdi
        + b"\x48\x8d\x35" + struct.pack("<i", 14)  # lea rsi, [rip + 14] -> encrypted
        + b"\xb9" + struct.pack("<I", len(encrypted))  # mov ecx, len(encrypted)
        + b"\xfc"  # cld
        + b"\xac"  # lodsb
        + bytes([0x34, xor_key])  # xor al, xor_key
        + b"\xaa"  # stosb
        + b"\xe2\xfa"  # loop -6
        + b"\xff\xe2"  # jmp rdx
    )
    return stub + encrypted


def _build_arm64_xor_decrypt_stub(stage2: bytes, xor_key: int = 0x5A) -> bytes:
    """Build an ARM64 stub that XOR-decrypts `stage2` into address in x1 and branches to x1."""
    assert len(stage2) < 0x10000
    encrypted = bytes(b ^ xor_key for b in stage2)
    words = [
        0x10000142,  # adr x2, #40 (payload right after br x1)
        0xAA0103E4,  # mov x4, x1
        0x52800003 | ((len(encrypted) & 0xFFFF) << 5),  # movz w3, #len
        0x52800006 | ((xor_key & 0xFF) << 5),  # movz w6, #xor_key
        0x38401445,  # ldrb w5, [x2], #1
        0x4A0600A5,  # eor w5, w5, w6
        0x38001485,  # strb w5, [x4], #1
        0x71000463,  # subs w3, w3, #1
        0x54FFFF81,  # b.ne #-16
        0xD61F0020,  # br x1
    ]
    return b"".join(struct.pack("<I", w) for w in words) + encrypted


def test_x64_smc_oep_detects_and_dumps_decrypted_stage2() -> None:
    oep_addr = HEAP_BASE + 0x2000
    stub = _build_x64_xor_decrypt_stub(oep_addr, X64_STAGE2)

    res = emulate_bytes(stub, arch="x86_64", stop_on_smc=True)

    assert res.ok is True
    assert res.stop_reason == "smc_oep_reached"
    assert res.end_address == oep_addr
    assert "__smc_oep__" in res.memory_reads

    smc_info = res.memory_reads["__smc_oep__"]
    assert smc_info["oep_address"] == oep_addr
    assert smc_info["region_start"] == oep_addr
    assert smc_info["size"] == len(X64_STAGE2)
    assert smc_info["hex"] == "b837130000c3"

    extracted, note = extract_emulation_payload(res, memory_label="__smc_oep__")
    assert extracted == X64_STAGE2
    assert "__smc_oep__" in note

    stage2_res = emulate_bytes(extracted, arch="x86_64")
    assert stage2_res.ok is True
    assert stage2_res.stop_reason == "completed"
    assert stage2_res.return_value == 0x1337


def test_x64_smc_same_page_adjacent_buffer() -> None:
    base_addr = 0x100000
    oep_addr = base_addr + 0x100
    stub = _build_x64_xor_decrypt_stub(oep_addr, X64_STAGE2)

    res = emulate_bytes(stub, arch="x86_64", base_address=base_addr, stop_on_smc=True)

    assert res.ok is True
    assert res.stop_reason == "smc_oep_reached"
    assert res.end_address == oep_addr
    assert res.memory_reads["__smc_oep__"]["hex"] == X64_STAGE2.hex()


def test_x64_smc_disabled_runs_through_to_completion() -> None:
    oep_addr = HEAP_BASE + 0x2000
    stub = _build_x64_xor_decrypt_stub(oep_addr, X64_STAGE2)

    res = emulate_bytes(stub, arch="x86_64", stop_on_smc=False)

    assert res.ok is True
    assert res.stop_reason == "completed"
    assert res.return_value == 0x1337
    assert "__smc_oep__" not in res.memory_reads

    default_res = emulate_bytes(stub, arch="x86_64")
    assert default_res.ok is True
    assert default_res.stop_reason == "completed"
    assert default_res.return_value == 0x1337


def test_arm64_smc_oep_detects_and_dumps_decrypted_stage2() -> None:
    oep_addr = HEAP_BASE + 0x2000
    stub = _build_arm64_xor_decrypt_stub(ARM64_STAGE2)

    res = emulate_bytes(
        stub,
        arch="arm64",
        registers={"x1": oep_addr},
        stop_on_smc=True,
    )

    assert res.ok is True
    assert res.stop_reason == "smc_oep_reached"
    assert res.end_address == oep_addr
    assert "__smc_oep__" in res.memory_reads

    smc_info = res.memory_reads["__smc_oep__"]
    assert smc_info["oep_address"] == oep_addr
    assert smc_info["region_start"] == oep_addr
    assert smc_info["size"] == len(ARM64_STAGE2)
    assert smc_info["hex"] == ARM64_STAGE2.hex()

    stage2_bytes = bytes.fromhex(smc_info["hex"])
    stage2_res = emulate_bytes(stage2_bytes, arch="arm64")
    assert stage2_res.ok is True
    assert stage2_res.stop_reason == "completed"
    assert stage2_res.return_value == 0x42

    full_res = emulate_bytes(stub, arch="arm64", registers={"x1": oep_addr}, stop_on_smc=False)
    assert full_res.ok is True
    assert full_res.stop_reason == "completed"
    assert full_res.return_value == 0x42


def test_normal_stack_writes_do_not_trigger_smc() -> None:
    # push rbp; mov rbp, rsp; sub rsp, 0x20; mov dword ptr [rbp-4], 0x1234;
    # call +6 (helper); add rsp, 0x20; pop rbp; ret;
    # helper: push rbx; mov eax, 0xbeef; pop rbx; ret
    code = (
        b"\x55"  # push rbp
        + b"\x48\x89\xe5"  # mov rbp, rsp
        + b"\x48\x83\xec\x20"  # sub rsp, 0x20
        + b"\xc7\x45\xfc\x34\x12\x00\x00"  # mov dword ptr [rbp-4], 0x1234
        + b"\xe8\x06\x00\x00\x00"  # call helper (+6)
        + b"\x48\x83\xc4\x20"  # add rsp, 0x20
        + b"\x5d"  # pop rbp
        + b"\xc3"  # ret
        # helper:
        + b"\x53"  # push rbx
        + b"\xb8\xef\xbe\x00\x00"  # mov eax, 0xbeef
        + b"\x5b"  # pop rbx
        + b"\xc3"  # ret
    )

    res = emulate_bytes(code, arch="x86_64", stop_on_smc=True)

    assert res.ok is True
    assert res.stop_reason == "completed"
    assert res.return_value == 0xBEEF
    assert "__smc_oep__" not in res.memory_reads


def test_smc_tracks_writes_beyond_256_preview_cap() -> None:
    oep_addr = HEAP_BASE + 0x4000
    large_stage2 = b"\x90" * 320 + X64_STAGE2
    stub = _build_x64_xor_decrypt_stub(oep_addr, large_stage2)

    res = emulate_bytes(stub, arch="x86_64", stop_on_smc=True)

    assert res.ok is True
    assert res.stop_reason == "smc_oep_reached"
    assert res.end_address == oep_addr
    smc_info = res.memory_reads["__smc_oep__"]
    assert smc_info["size"] == len(large_stage2)
    assert bytes.fromhex(smc_info["hex"]) == large_stage2

    stage2_res = emulate_bytes(bytes.fromhex(smc_info["hex"]), arch="x86_64")
    assert stage2_res.ok is True
    assert stage2_res.return_value == 0x1337


def test_emulate_function_supports_stop_on_smc(tmp_path: Path) -> None:
    base_addr = 0x400000
    oep_addr = HEAP_BASE + 0x3000
    stub = _build_x64_xor_decrypt_stub(oep_addr, X64_STAGE2)
    sample_path = tmp_path / "packed_stub.bin"
    sample_path.write_bytes(stub)

    meta = BinaryMetadata(
        sha256="0" * 64,
        filename="packed_stub.bin",
        size=len(stub),
        file_format="raw",
        arch="x86_64",
        bits=64,
        endianness="little",
        image_base=base_addr,
        entry_point=base_addr,
    )

    res = emulate_function(
        sample_path,
        meta,
        start_address=base_addr,
        stop_on_smc=True,
    )
    assert res.ok is True
    assert res.stop_reason == "smc_oep_reached"
    assert res.end_address == oep_addr
    assert res.memory_reads["__smc_oep__"]["hex"] == X64_STAGE2.hex()

    res_full = emulate_function(
        sample_path,
        meta,
        start_address=base_addr,
        stop_on_smc=False,
    )
    assert res_full.ok is True
    assert res_full.stop_reason == "completed"
    assert res_full.return_value == 0x1337


def test_peb_module_reexports_backward_compatible() -> None:
    assert stubs_mod.WindowsPebLayout is peb_mod.WindowsPebLayout
    assert stubs_mod.setup_windows_peb is peb_mod.setup_windows_peb
    assert stubs_mod.PEB_BASE_64 == peb_mod.PEB_BASE_64
    assert stubs_mod.PEB_BASE_32 == peb_mod.PEB_BASE_32
    assert stubs_mod.SYNTHETIC_KERNEL32_BASE_64 == peb_mod.SYNTHETIC_KERNEL32_BASE_64
    assert stubs_mod.SYNTHETIC_KERNEL32_BASE_32 == peb_mod.SYNTHETIC_KERNEL32_BASE_32
    assert stubs_mod.SYNTHETIC_NTDLL_BASE_64 == peb_mod.SYNTHETIC_NTDLL_BASE_64
    assert stubs_mod.SYNTHETIC_NTDLL_BASE_32 == peb_mod.SYNTHETIC_NTDLL_BASE_32
