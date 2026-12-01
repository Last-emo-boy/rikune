"""Tests for Milestone 18: NtQueryInformationProcess semantics, VirtualQuery, 64-bit api-hash, RC5, exact section strings, full trace regs, and smc_cross_section."""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from rikune.core.models import BinaryMetadata, SectionInfo
from rikune.engine import RikuneEngine
from rikune.static.crypto_scan import scan_crypto_bytes
from rikune.static.formats import parse_binary_metadata
from rikune.static.strings import extract_strings
from rikune.verify.api_hash import resolve_custom_hash_with_unicorn
from rikune.verify.peb import STATUS_PORT_NOT_SET
from rikune.verify.trace import trace_bytes
from rikune.verify.unicorn_emu import emulate_bytes


def test_nt_query_information_process_anti_debug_semantics_and_virtual_query() -> None:
    # Win64 code:
    #   sub rsp, 0x38
    #   ; 1) NtQueryInformationProcess(-1, 0x1f /* ProcessDebugFlags */, rsp+0x28, 4, 0)
    #   mov rcx, -1
    #   mov edx, 0x1f
    #   lea r8, [rsp+0x28]
    #   mov r9d, 4
    #   mov qword ptr [rsp+0x20], 0
    #   call r10
    #   mov esi, dword ptr [rsp+0x28]  ; expect 1 (no debugger)
    #   ; 2) NtQueryInformationProcess(-1, 0x1e /* ProcessDebugObjectHandle */, rsp+0x28, 8, 0)
    #   mov rcx, -1
    #   mov edx, 0x1e
    #   lea r8, [rsp+0x28]
    #   mov r9d, 8
    #   call r10
    #   ; return (eax == 0xC0000353 && esi == 1) ? 0x1111 : 0
    #   cmp eax, 0xC0000353
    #   jne fail
    #   cmp esi, 1
    #   jne fail
    #   ; 3) VirtualQuery(0x140001000, rsp, 48) -> expect return == 48 and Type(rsp+40) == 0x1000000
    #   mov rcx, 0x140001000
    #   mov rdx, rsp
    #   mov r8d, 48
    #   call r11
    #   cmp eax, 48
    #   jne fail
    #   mov eax, dword ptr [rsp+40]
    #   add rsp, 0x38
    #   ret
    # fail: xor eax, eax; add rsp, 0x38; ret
    code = bytearray()
    code += b"\x48\x83\xec\x38"
    code += b"\x48\xc7\xc1\xff\xff\xff\xff"  # mov rcx, -1
    code += b"\xba\x1f\x00\x00\x00"  # mov edx, 0x1f
    code += b"\x4c\x8d\x44\x24\x28"  # lea r8, [rsp+0x28]
    code += b"\x41\xb9\x04\x00\x00\x00"  # mov r9d, 4
    code += b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00"  # mov qword [rsp+0x20], 0
    code += b"\x41\xff\xd2"  # call r10
    code += b"\x8b\x74\x24\x28"  # mov esi, [rsp+0x28]
    code += b"\x48\xc7\xc1\xff\xff\xff\xff"  # mov rcx, -1
    code += b"\xba\x1e\x00\x00\x00"  # mov edx, 0x1e
    code += b"\x4c\x8d\x44\x24\x28"  # lea r8, [rsp+0x28]
    code += b"\x41\xb9\x08\x00\x00\x00"  # mov r9d, 8
    code += b"\x41\xff\xd2"  # call r10
    code += b"\x3d" + struct.pack("<I", STATUS_PORT_NOT_SET)  # cmp eax, 0xC0000353
    j1 = len(code)
    code += b"\x75\x00"
    code += b"\x83\xfe\x01"  # cmp esi, 1
    j2 = len(code)
    code += b"\x75\x00"
    code += b"\x48\xb9" + struct.pack("<Q", 0x140001000)  # movabs rcx, 0x140001000
    code += b"\x48\x89\xe2"  # mov rdx, rsp
    code += b"\x41\xb8\x30\x00\x00\x00"  # mov r8d, 48
    code += b"\x41\xff\xd3"  # call r11
    code += b"\x83\xf8\x30"  # cmp eax, 48
    j3 = len(code)
    code += b"\x75\x00"
    code += b"\x8b\x44\x24\x28"  # mov eax, dword ptr [rsp+40] (MBI.Type)
    code += b"\x48\x83\xc4\x38\xc3"
    fail = len(code)
    code[j1 + 1] = fail - (j1 + 2)
    code[j2 + 1] = fail - (j2 + 2)
    code[j3 + 1] = fail - (j3 + 2)
    code += b"\x31\xc0\x48\x83\xc4\x38\xc3"

    res = emulate_bytes(
        bytes(code),
        arch="x86_64",
        calling_convention="win64",
        stub_registers={"r10": "NtQueryInformationProcess", "r11": "VirtualQuery"},
        enable_stubs=True,
        setup_peb=True,
    )
    assert res.ok is True, res
    assert res.return_value == 0x1000000


def test_strings_section_exact_match_prevents_prefix_bleed(tmp_path: Path) -> None:
    blob = b"AAAA_IN_S4_ONLY\x00" + b"BBBB_IN_S45_ONLY\x00"
    p = tmp_path / "secs.bin"
    p.write_bytes(blob)
    meta = BinaryMetadata(
        file_format="pe",
        arch="x86_64",
        bits=64,
        sections=[
            SectionInfo(name=".s4", virtual_address=0x1000, virtual_size=16, raw_offset=0, raw_size=16, entropy=3.0, permissions="r--"),
            SectionInfo(name=".s45", virtual_address=0x2000, virtual_size=17, raw_offset=16, raw_size=17, entropy=3.0, permissions="r--"),
        ],
    )
    hits_s4 = extract_strings(p, metadata=meta, section=".s4")
    assert [h.value for h in hits_s4] == ["AAAA_IN_S4_ONLY"]
    hits_s45 = extract_strings(p, metadata=meta, section=".s45")
    assert [h.value for h in hits_s45] == ["BBBB_IN_S45_ONLY"]


def test_rc5_p32_q32_detected_as_rc5_not_tea() -> None:
    buf = b"\x00" * 32 + struct.pack("<I", 0xB7E15163) + b"\x90" * 16 + struct.pack("<I", 0x9E3779B9) + b"\x00" * 32
    hits = scan_crypto_bytes(buf)
    algos = {h.algorithm for h in hits}
    assert "rc5" in algos
    assert "tea_xtea" not in algos


def test_trace_captures_r10_to_r15_and_all_regs() -> None:
    # mov r12, 0x1234; mov r15, 0x5678; nop; ret
    code = bytes.fromhex("49c7c43412000049c7c77856000090c3")
    bp_addr = 0x100000 + 14  # at nop
    tr = trace_bytes(code, arch="x86_64", base_address=0x100000, breakpoints=[bp_addr], watch_regs=["all"])
    assert tr.ok is True
    assert len(tr.events) == 1
    regs = tr.events[0].registers
    assert regs["r12"] == 0x1234
    assert regs["r15"] == 0x5678
    assert "rflags" in regs


def test_64bit_dynamic_api_hash_resolution(tmp_path: Path, engine: RikuneEngine) -> None:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available")
    src = tmp_path / "hash64.c"
    src.write_text(
        """
#include <stdint.h>
__attribute__((noinline, used))
uint64_t hash64_api(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 0x100000001b3ULL;
    }
    return h;
}
int main(void) { return (int)hash64_api("ExitProcess"); }
""",
        encoding="utf-8",
    )
    out = tmp_path / "hash64"
    subprocess.run([cc, "-O1", "-o", str(out), str(src)], check=True)
    # Compute expected 64-bit FNV-1a for "ExitProcess"
    h = 0xCBF29CE484222325
    for b in b"ExitProcess":
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    assert h > 0xFFFFFFFF

    s = engine.open_sample(out)
    meta = parse_binary_metadata(Path(s.stored_path))
    fns = engine.list_functions(s.sha256)
    hash_fn = next(f for f in fns if "hash64_api" in f.name)
    matches = resolve_custom_hash_with_unicorn(
        Path(s.stored_path),
        meta,
        hash_function_address=hash_fn.address,
        target_hashes=[h],
        candidate_names=["VirtualAlloc", "ExitProcess", "LoadLibraryA"],
    )
    assert len(matches) == 1
    assert matches[0].api_name == "ExitProcess"
    assert matches[0].hash_value == h
    assert matches[0].hash_hex == f"0x{h:016x}"


def test_carve_text_b85_gzip_script_payload_and_triage_finding(
    tmp_path: Path, engine: RikuneEngine
) -> None:
    import base64
    import gzip

    inner = "\n".join(
        f"def check_stage_{i}(x): return (x ^ 0x{(i * 7919 + 0x1337) & 0xFFFF:04x}) + {i * 31}"
        for i in range(60)
    ).encode("utf-8")
    encoded = base64.b85encode(gzip.compress(inner)).decode("ascii")
    assert len(encoded) >= 512
    wrapper = f"import base64, gzip\nexec(gzip.decompress(base64.b85decode(b'{encoded}')))\n"
    p = tmp_path / "dropper.py"
    p.write_text(wrapper, encoding="utf-8")

    s = engine.open_sample(p)
    tr = engine.static_triage(s.sha256)
    assert any(f.kind == "obfuscated_script_loader" for f in tr.findings)

    carved = engine.carve_payloads(s.sha256, derive=True)
    assert carved.total_found == 1
    assert carved.derived_count == 1
    assert carved.payloads[0].kind == "encoded_blob"
    assert carved.payloads[0].size == len(inner)
    assert carved.payloads[0].filename is not None and carved.payloads[0].filename.endswith(".py")
    lineage = engine.sample_lineage(s.sha256)
    assert len(lineage.children) == 1
