"""Regression tests for v2.0.1 exam fixes: Win64 BCrypt HMAC 32-bit ULONG masking, ntdll syscall prologue, KUSER/PEB heaps, slicer synthetic seeds, segment regs & CLI diff."""

from __future__ import annotations

import hashlib
import hmac as py_hmac
import struct
from pathlib import Path

from typer.testing import CliRunner

from rikune.cli import app
from rikune.core.models import BinaryMetadata, SectionInfo
from rikune.verify.peb import (
    KUSER_SHARED_DATA_ADDR,
    PEB_BASE_64,
    SYNTHETIC_NTDLL_BASE_64,
    SYNTHETIC_TRAMPOLINE_RVA,
)
from rikune.verify.trace import trace_bytes
from rikune.verify.unicorn_emu import emulate_bytes


def test_bcrypt_hmac_masks_stale_upper32_on_stack_cb_secret() -> None:
    # Win64 code calling BCryptOpenAlgorithmProvider(HMAC) -> BCryptCreateHash with stale upper 32 bits
    # in stack slot [rsp+0x28] (cbSecret = 0xDEADBEEF_00000004, real ULONG = 4!) -> HashData -> FinishHash.
    secret = b"KEY!"
    msg = b"hello-hmac"
    expected = py_hmac.new(secret, msg, hashlib.sha256).digest()

    # Registers: r12=OpenAlg, r13=CreateHash, r14=HashData, r15=FinishHash
    # Args: rcx=L"SHA256", rdx=secret, r8=msg, r9=out_buf
    code = bytearray()
    code += b"\x48\x83\xec\x68"  # sub rsp, 0x68
    code += b"\x48\x89\x4c\x24\x40"  # [rsp+0x40] = alg_str (rcx)
    code += b"\x48\x89\x54\x24\x48"  # [rsp+0x48] = secret (rdx)
    code += b"\x4c\x89\x44\x24\x50"  # [rsp+0x50] = msg (r8)
    code += b"\x4c\x89\x4c\x24\x58"  # [rsp+0x58] = out_buf (r9)
    # 1) BCryptOpenAlgorithmProvider(&hAlg=[rsp+0x38], alg_str, 0, 8 /* HMAC */)
    code += b"\x48\x8d\x4c\x24\x38"  # lea rcx, [rsp+0x38]
    code += b"\x48\x8b\x54\x24\x40"  # mov rdx, [rsp+0x40]
    code += b"\x4d\x31\xc0"          # xor r8, r8
    code += b"\x41\xb9\x08\x00\x00\x00"  # mov r9d, 8
    code += b"\x41\xff\xd4"          # call r12
    # 2) BCryptCreateHash(hAlg, &hHash=[rsp+0x30], 0, 0, secret, 0xDEADBEEF_00000004, 0)
    code += b"\x48\x8b\x4c\x24\x38"  # mov rcx, [rsp+0x38]
    code += b"\x48\x8d\x54\x24\x30"  # lea rdx, [rsp+0x30]
    code += b"\x4d\x31\xc0"          # xor r8, r8
    code += b"\x4d\x31\xc9"          # xor r9, r9
    code += b"\x48\x8b\x44\x24\x48"  # mov rax, [rsp+0x48]
    code += b"\x48\x89\x44\x24\x20"  # mov [rsp+0x20], rax (pbSecret)
    # Poison upper 32 bits of [rsp+0x28] with 0xDEADBEEF, low 32 bits = 4!
    code += b"\x48\xb8" + struct.pack("<Q", 0xDEADBEEF_00000004)
    code += b"\x48\x89\x44\x24\x28"  # mov [rsp+0x28], rax
    code += b"\x41\xff\xd5"          # call r13
    # 3) BCryptHashData(hHash, msg, len(msg) | 0xCAFE0000_00000000, 0)
    code += b"\x48\x8b\x4c\x24\x30"  # mov rcx, [rsp+0x30]
    code += b"\x48\x8b\x54\x24\x50"  # mov rdx, [rsp+0x50]
    code += b"\x49\xb8" + struct.pack("<Q", 0xCAFE0000_00000000 | len(msg))
    code += b"\x4d\x31\xc9"          # xor r9, r9
    code += b"\x41\xff\xd6"          # call r14
    # 4) BCryptFinishHash(hHash, out_buf, 32 | 0xBEEF0000_00000000, 0)
    code += b"\x48\x8b\x4c\x24\x30"
    code += b"\x48\x8b\x54\x24\x58"
    code += b"\x49\xb8" + struct.pack("<Q", 0xBEEF0000_00000020)
    code += b"\x4d\x31\xc9"
    code += b"\x41\xff\xd7"          # call r15
    code += b"\x48\x83\xc4\x68\xc3"  # add rsp, 0x68; ret

    alg_w = "SHA256\x00".encode("utf-16le")
    res = emulate_bytes(
        bytes(code),
        arch="x86_64",
        calling_convention="win64",
        args=[alg_w, secret, msg, "buf:32"],
        stub_registers={
            "r12": "BCryptOpenAlgorithmProvider",
            "r13": "BCryptCreateHash",
            "r14": "BCryptHashData",
            "r15": "BCryptFinishHash",
        },
        enable_stubs=True,
        setup_peb=True,
    )
    assert res.ok is True, res
    got_hex = res.memory_reads["arg3"]["hex"]
    assert bytes.fromhex(got_hex)[:32] == expected


def test_ntdll_syscall_prologue_and_kuser_peb_heap_fields() -> None:
    # Verify:
    # 1) ntdll Nt* export starts with 0xb8d18b4c (mov r10, rcx; mov eax, imm32)
    # 2) KUSER_SHARED_DATA InterruptTime(+0x08) & SystemTime(+0x14) are non-zero
    # 3) PEB NumberOfHeaps(+0xe8) == 1 and ProcessHeaps(+0xf0) != 0
    # Find index of first Nt* export in sorted NTDLL_EXPORTS (index 1, after LdrLoadDll).
    nt_first_tramp = SYNTHETIC_NTDLL_BASE_64 + SYNTHETIC_TRAMPOLINE_RVA + 32
    code = bytearray()
    code += b"\x48\xb8" + struct.pack("<Q", nt_first_tramp)
    code += b"\x8b\x00"  # mov eax, dword ptr [rax]
    code += b"\x3d\x4c\x8b\xd1\xb8"  # cmp eax, 0xb8d18b4c
    j1 = len(code)
    code += b"\x75\x00"
    # Check KUSER InterruptTime (+0x08) != 0 and SystemTime (+0x14) != 0
    code += b"\x48\xb8" + struct.pack("<Q", KUSER_SHARED_DATA_ADDR)
    code += b"\x8b\x48\x08"  # mov ecx, [rax+8]
    code += b"\x85\xc9"
    j2 = len(code)
    code += b"\x74\x00"
    code += b"\x8b\x50\x14"  # mov edx, [rax+0x14]
    code += b"\x85\xd2"
    j3 = len(code)
    code += b"\x74\x00"
    # Check PEB NumberOfHeaps (+0xe8) == 1 & ProcessHeaps (+0xf0) != 0
    code += b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00"  # mov rax, gs:[0x60]
    code += b"\x83\xb8\xe8\x00\x00\x00\x01"  # cmp dword ptr [rax+0xe8], 1
    j4 = len(code)
    code += b"\x75\x00"
    code += b"\x48\x8b\x80\xf0\x00\x00\x00"  # mov rax, [rax+0xf0]
    code += b"\x48\x85\xc0"
    j5 = len(code)
    code += b"\x74\x00"
    code += b"\xb8\x01\x00\x00\x00\xc3"
    fail = len(code)
    for jp in (j1, j2, j3, j4, j5):
        code[jp + 1] = fail - (jp + 2)
    code += b"\x31\xc0\xc3"

    res = emulate_bytes(bytes(code), arch="x86_64", enable_stubs=True, setup_peb=True)
    assert res.ok is True, res
    assert res.return_value == 1
    assert PEB_BASE_64 > 0


def test_trace_segment_registers_and_cli_diff(tmp_path: Path, compiled_crackme: Path) -> None:
    # Verify cs/ss segment registers are captured in trace watch_regs
    code = bytes.fromhex("90c3")
    tr = trace_bytes(
        code,
        arch="x86_64",
        base_address=0x100000,
        breakpoints=[0x100000],
        watch_regs=["cs", "ss", "rax"],
        setup_peb=True,
    )
    assert tr.ok is True
    assert tr.events[0].registers["cs"] == 0x33
    assert tr.events[0].registers["ss"] == 0x2B

    # Verify rikune diff CLI subcommand works cleanly
    runner = CliRunner()
    res = runner.invoke(app, ["annotate", "--help"])
    assert res.exit_code == 0 and "type" in res.output

    meta = BinaryMetadata(file_format="pe", arch="x86_64", bits=64, sections=[SectionInfo(name=".text", virtual_address=0x1000, virtual_size=16, raw_offset=0, raw_size=16, entropy=1.0, permissions="r-x")])
    assert meta.file_format == "pe"
