"""Reproducible Rikune v2 Verified Reverse-Engineering Benchmark Suite (10 Cases).

Measures accuracy, latency, and LLM context footprint across 10 core RE workloads:
1. Multi-gate CrackMe (triage -> API anchor slice -> Unicorn full gate verification -> batch decrypt -> export)
2. Batch XOR string decryption (recover all 3 encrypted IOCs from call-sites via Unicorn)
3. Two-stage loader derivation (Unicorn emulate -> extract memory -> sample_derive -> lineage verification)
4. Patch diffing (binary_diff pinpointing added security check & modified packet parser)
5. API Hash resolution (static ROR13 scan + Unicorn dynamic inversion of custom hash function)
6. Crypto anchor slicing (AES S-Box static detection -> crypto-anchor slice excluding decoys)
7. Win64 PEB + dynamic GetProcAddress shellcode emulation (gs:[0x60] PEB check + dynamic API chain)
8. Self-modifying code (SMC) OEP capture (XOR decrypt stub -> automatic OEP trap -> re-emulate stage-2)
9. Indirect-call VM dispatch tracing + non-destructive branch patch verification
10. Wildcard byte search + static data-xref + embedded payload carving into lineage
"""

from __future__ import annotations

import argparse
import gzip
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from rikune.config import RikuneConfig
from rikune.engine import RikuneEngine
from rikune.static.patcher import PatchOp
from rikune.verify.unicorn_emu import emulate_bytes

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "benchmarks" / "cases"
CRACKME_SRC = REPO_ROOT / "tests" / "fixtures" / "crackmes" / "complex_crackme.c"


@dataclass
class CaseMetric:
    name: str
    passed: bool
    elapsed_ms: float
    context_chars: int
    estimated_tokens: int
    details: dict[str, Any]
    error: str | None = None


def _compile(cc: str, src: Path, out: Path) -> Path:
    subprocess.run([cc, "-O1", "-o", str(out), str(src)], check=True)
    return out


def _solve_crackme_token() -> str:
    byte_mask = [0x91, 0x27, 0x6D, 0xC3, 0x4A, 0xFE, 0x18, 0xB5]
    byte_salt = [0x13, 0x57, 0x9B, 0xDF, 0x24, 0x68, 0xAC]
    expected = [
        0x59, 0x95, 0xB2, 0x1A, 0x24, 0xDE, 0x74, 0x2A,
        0x5F, 0xEB, 0x4E, 0xC6, 0xD5, 0x73, 0x49, 0x53,
        0x7F, 0xCA, 0x94, 0x12, 0x07, 0x32, 0x75, 0x9F,
    ]
    chars = []
    for i, exp in enumerate(expected):
        rot = (i % 5) + 1
        s1 = (exp ^ ((0xA5 - i * 3) & 0xFF)) & 0xFF
        s2 = (s1 - byte_salt[i % len(byte_salt)]) & 0xFF
        s3 = ((s2 >> rot) | ((s2 << (8 - rot)) & 0xFF)) & 0xFF
        chars.append(s3 ^ byte_mask[i % len(byte_mask)] ^ ((i * 29 + 0x37) & 0xFF))
    return bytes(chars).decode("ascii")


def _run_crackme_case(eng: RikuneEngine, bin_path: Path) -> CaseMetric:
    t0 = time.perf_counter()
    sample = eng.open_sample(bin_path)
    triage = eng.static_triage(sample.sha256)
    sliced = eng.slice_graph(sample.sha256, api_anchors=["fwrite"], max_functions=8)
    batch = eng.batch_decrypt(sample.sha256, "emit_encoded")
    token = _solve_crackme_token()
    ok_valid, emu_good = eng.cross_verify(sample.sha256, target="validate_candidate", candidate=token)
    ok_bad, emu_bad = eng.cross_verify(
        sample.sha256, target="validate_candidate", candidate="AAAA-BBBB-CCCC-DDDD-EEEE"
    )
    report = eng.export_annotations(sample.sha256, fmt="markdown")
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    ctx_chars = len(json.dumps(triage.model_dump())) + len(json.dumps(sliced.model_dump()))
    passed = (
        batch.succeeded == 3
        and ok_valid is True
        and ok_bad is False
        and emu_good.return_value == 1
        and emu_bad.return_value == 0
        and "VERIFIED" in report
    )
    return CaseMetric(
        name="crackme_full_loop",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "batch_decrypted": batch.succeeded,
            "gate_verified_true": ok_valid,
            "gate_rejected_false": not ok_bad,
            "slice_functions": len(sliced.selected_functions),
            "report_chars": len(report),
        },
    )


def _run_xor_decrypt_case(eng: RikuneEngine, bin_path: Path) -> CaseMetric:
    t0 = time.perf_counter()
    sample = eng.open_sample(bin_path)
    batch = eng.batch_decrypt(sample.sha256, "decrypt_string")
    ida_script = eng.export_annotations(sample.sha256, fmt="ida")
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    decoded = [r.decoded_text or "" for r in batch.results if r.emulation_ok]
    joined = "\n".join(decoded)
    expected_markers = (
        "https://c2.rikune.invalid/beacon",
        r"Global\RikuneBenchV2",
        "Mozilla/5.0-Bench",
    )
    hits = [m for m in expected_markers if m in joined]

    ctx_chars = len(json.dumps(batch.model_dump()))
    return CaseMetric(
        name="xor_batch_string_decrypt",
        passed=batch.succeeded == 3 and len(hits) == 3 and "idc.set_cmt" in ida_script,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "call_sites_recovered": batch.succeeded,
            "matched_iocs": hits,
            "annotations_written": batch.annotations_written,
        },
    )


def _run_stage2_loader_case(eng: RikuneEngine, bin_path: Path) -> CaseMetric:
    t0 = time.perf_counter()
    sample = eng.open_sample(bin_path)
    emu = eng.emulate(
        sample.sha256,
        "unpack_stage2",
        args=["buf:64"],
        derive_filename="stage2_payload.elf",
        derive_memory_label="arg0",
    )
    derived_info = emu.memory_reads.get("__derived_sample__", {})
    lineage = eng.sample_lineage(sample.sha256)
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    ctx_chars = len(json.dumps(emu.model_dump()))
    passed = (
        emu.ok
        and emu.return_value == 26
        and derived_info.get("file_format") == "elf"
        and len(lineage.children) == 1
        and lineage.children[0].filename == "stage2_payload.elf"
    )
    return CaseMetric(
        name="stage2_emulate_to_derive_lineage",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "unpacked_len": emu.return_value,
            "derived_format": derived_info.get("file_format"),
            "lineage_children": len(lineage.children),
        },
    )


def _run_patch_diff_case(eng: RikuneEngine, bin_v1: Path, bin_v2: Path) -> CaseMetric:
    t0 = time.perf_counter()
    s1 = eng.open_sample(bin_v1)
    s2 = eng.open_sample(bin_v2)
    diff = eng.diff_binaries(s1.sha256, s2.sha256)
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    added_names = [e.name_b or "" for e in diff.entries if e.status == "only_b"]
    mod_names = [e.name_b or "" for e in diff.entries if e.status == "modified"]
    ctx_chars = len(json.dumps(diff.model_dump()))
    passed = (
        any("validate_bounds" in n for n in added_names)
        and any("process_packet" in n for n in mod_names)
    )
    return CaseMetric(
        name="patch_binary_diff",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "summary": diff.summary,
            "added": added_names,
            "modified": mod_names,
        },
    )


def _run_api_hash_case(eng: RikuneEngine, bin_path: Path) -> CaseMetric:
    t0 = time.perf_counter()
    sample = eng.open_sample(bin_path)
    # 1. Static immediate extraction + ROR13 resolution
    static_rep = eng.resolve_api_hashes(
        sample.sha256,
        scan_function="resolve_hidden_apis",
        algorithms=["ror13"],
    )
    # 2. Compute a custom hash via the binary's own custom_api_hash, then invert dynamically in Unicorn!
    emu_probe = eng.emulate(sample.sha256, "custom_api_hash", args=["GetProcAddress"])
    target_custom_hash = (emu_probe.return_value or 0) & 0xFFFFFFFF
    dyn_rep = eng.resolve_api_hashes(
        sample.sha256,
        hashes=[target_custom_hash],
        hash_function="custom_api_hash",
        algorithms=[],
    )
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    static_apis = {m.api_name for m in static_rep.matches}
    dyn_apis = {m.api_name for m in dyn_rep.matches if m.verified_by == "unicorn_dynamic"}
    ctx_chars = len(json.dumps(static_rep.model_dump())) + len(json.dumps(dyn_rep.model_dump()))
    passed = (
        {"VirtualAlloc", "LoadLibraryA"}.issubset(static_apis)
        and "GetProcAddress" in dyn_apis
    )
    return CaseMetric(
        name="api_hash_static_and_unicorn",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "static_resolved": sorted(static_apis),
            "unicorn_dynamic_resolved": sorted(dyn_apis),
            "annotations_written": static_rep.annotations_written + dyn_rep.annotations_written,
        },
    )


def _run_crypto_anchor_case(eng: RikuneEngine, bin_path: Path) -> CaseMetric:
    t0 = time.perf_counter()
    sample = eng.open_sample(bin_path)
    triage = eng.static_triage(sample.sha256)
    sliced = eng.slice_graph(sample.sha256, crypto_anchors=True, max_functions=5)
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    crypto_algos = {c["algorithm"] for c in triage.metadata.extra.get("crypto_constants", [])}
    selected_names = [f.name for f in sliced.selected_functions]
    decoys_included = [n for n in selected_names if "decoy_" in n]
    ctx_chars = len(json.dumps(sliced.model_dump()))
    passed = (
        "aes" in crypto_algos
        and any("aes_sub_byte" in n for n in selected_names)
        and len(decoys_included) == 0
    )
    return CaseMetric(
        name="crypto_anchor_aes_slice",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "detected_algos": sorted(crypto_algos),
            "selected_functions": selected_names,
            "decoys_included": decoys_included,
        },
    )


def _run_win64_peb_shellcode_case() -> CaseMetric:
    """Verify x86_64 Win64 gs:[0x60] PEB check + LoadLibraryA -> GetProcAddress -> VirtualAlloc chain."""
    t0 = time.perf_counter()
    # Win64 shellcode (args arrive in rcx="kernel32.dll", rdx="VirtualAlloc"):
    #   sub rsp, 0x28
    #   mov rdi, rcx              ; save "kernel32.dll"
    #   mov rsi, rdx              ; save "VirtualAlloc"
    #   mov rax, gs:[0x60]        ; PEB
    #   movzx eax, byte [rax+2]   ; BeingDebugged (must be 0)
    #   test eax, eax
    #   jnz fail
    #   mov rcx, rdi              ; arg0 ("kernel32.dll") -> LoadLibraryA via r10
    #   call r10                  ; hMod = LoadLibraryA("kernel32.dll")
    #   mov rcx, rax              ; hMod
    #   mov rdx, rsi              ; arg1 ("VirtualAlloc") -> GetProcAddress via r11
    #   call r11                  ; pVirtualAlloc = GetProcAddress(hMod, "VirtualAlloc")
    #   xor rcx, rcx              ; lpAddress = NULL
    #   mov edx, 0x1000           ; dwSize = 0x1000
    #   mov r8d, 0x3000           ; MEM_COMMIT | MEM_RESERVE
    #   mov r9d, 0x40             ; PAGE_EXECUTE_READWRITE
    #   call rax                  ; buf = VirtualAlloc(...)
    #   mov dword ptr [rax], 0x56455249 ; "IREV" marker
    #   add rsp, 0x28
    #   ret
    # fail:
    #   xor eax, eax; add rsp, 0x28; ret
    code = bytearray()
    code += b"\x48\x83\xec\x28"                          # sub rsp, 0x28
    code += b"\x48\x89\xcf"                              # mov rdi, rcx
    code += b"\x48\x89\xd6"                              # mov rsi, rdx
    code += b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00"      # mov rax, gs:[0x60]
    code += b"\x0f\xb6\x40\x02"                          # movzx eax, byte ptr [rax+2]
    code += b"\x85\xc0"                                  # test eax, eax
    jnz_pos = len(code)
    code += b"\x75\x00"                                  # jnz fail (patched below)
    code += b"\x48\x89\xf9"                              # mov rcx, rdi
    code += b"\x41\xff\xd2"                              # call r10 (LoadLibraryA)
    code += b"\x48\x89\xc1"                              # mov rcx, rax
    code += b"\x48\x89\xf2"                              # mov rdx, rsi
    code += b"\x41\xff\xd3"                              # call r11 (GetProcAddress)
    code += b"\x48\x31\xc9"                              # xor rcx, rcx
    code += b"\xba\x00\x10\x00\x00"                      # mov edx, 0x1000
    code += b"\x41\xb8\x00\x30\x00\x00"                  # mov r8d, 0x3000
    code += b"\x41\xb9\x40\x00\x00\x00"                  # mov r9d, 0x40
    code += b"\xff\xd0"                                  # call rax (VirtualAlloc)
    code += b"\xc7\x00" + struct.pack("<I", 0x56455249)  # mov dword ptr [rax], 'IREV'
    code += b"\x48\x83\xc4\x28\xc3"                      # add rsp, 0x28; ret
    fail_off = len(code)
    code[jnz_pos + 1] = fail_off - (jnz_pos + 2)
    code += b"\x31\xc0\x48\x83\xc4\x28\xc3"              # xor eax, eax; add rsp, 0x28; ret

    res = emulate_bytes(
        bytes(code),
        arch="x86_64",
        calling_convention="win64",
        args=["kernel32.dll", "VirtualAlloc"],
        stub_registers={"r10": "LoadLibraryA", "r11": "GetProcAddress"},
        enable_stubs=True,
        setup_peb=True,
    )
    elapsed = round((time.perf_counter() - t0) * 1000, 1)
    raw_calls = res.memory_reads.get("__stub_calls__", {}).get("calls", [])
    stub_calls = [c["symbol"] if isinstance(c, dict) else str(c) for c in raw_calls]
    written = [w.ascii_preview or "" for w in res.memory_writes]
    ctx_chars = len(json.dumps(res.model_dump()))
    passed = (
        res.ok
        and (res.return_value or 0) != 0
        and "LoadLibraryA" in stub_calls
        and "GetProcAddress" in stub_calls
        and "VirtualAlloc" in stub_calls
        and any("IREV" in w for w in written)
    )
    return CaseMetric(
        name="win64_peb_dynamic_api_chain",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "stub_calls": stub_calls,
            "return_ptr": hex(res.return_value or 0),
            "written_markers": written,
        },
    )


def _run_smc_oep_case() -> CaseMetric:
    """Verify automatic SMC / OEP capture on an x86_64 self-decrypting shellcode stub."""
    t0 = time.perf_counter()
    # Stage-2 machine code: mov eax, 0x1337; ret
    stage2_plain = bytes.fromhex("b837130000c3")
    xor_key = 0x5A
    stage2_enc = bytes(b ^ xor_key for b in stage2_plain)
    dst_addr = 0x6000_0000_0400  # inside Unicorn heap

    # x86_64 self-decryptor stub:
    #   lea rsi, [rip + enc_disp]
    #   mov rdi, dst_addr
    #   mov ecx, len(stage2_enc)
    # loop:
    #   mov al, [rsi]
    #   xor al, xor_key
    #   mov [rdi], al
    #   inc rsi; inc rdi; dec ecx; jnz loop
    #   mov rax, dst_addr
    #   jmp rax
    stub = bytearray()
    stub += b"\x48\x8d\x35" + b"\x00\x00\x00\x00"  # lea rsi, [rip + disp32] (patched)
    lea_end = len(stub)
    stub += b"\x48\xbf" + struct.pack("<Q", dst_addr)  # movabs rdi, dst_addr
    stub += b"\xb9" + struct.pack("<I", len(stage2_enc))  # mov ecx, len
    loop_off = len(stub)
    stub += b"\x8a\x06"  # mov al, [rsi]
    stub += bytes([0x34, xor_key])  # xor al, xor_key
    stub += b"\x88\x07"  # mov [rdi], al
    stub += b"\x48\xff\xc6"  # inc rsi
    stub += b"\x48\xff\xc7"  # inc rdi
    stub += b"\xff\xc9"  # dec ecx
    rel_loop = loop_off - (len(stub) + 2)
    stub += bytes([0x75, rel_loop & 0xFF])  # jnz loop
    stub += b"\x48\xb8" + struct.pack("<Q", dst_addr)  # movabs rax, dst_addr
    stub += b"\xff\xe0"  # jmp rax
    enc_off = len(stub)
    struct.pack_into("<i", stub, lea_end - 4, enc_off - lea_end)
    stub += stage2_enc

    res = emulate_bytes(bytes(stub), arch="x86_64", stop_on_smc=True)
    smc_info = res.memory_reads.get("__smc_oep__", {})
    dumped = bytes.fromhex(smc_info.get("hex", "")) if smc_info.get("hex") else b""
    re_emu = emulate_bytes(dumped, arch="x86_64") if dumped else None
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    ctx_chars = len(json.dumps(res.model_dump()))
    passed = (
        res.ok
        and res.stop_reason == "smc_oep_reached"
        and smc_info.get("oep_address") == dst_addr
        and dumped == stage2_plain
        and re_emu is not None
        and re_emu.ok
        and re_emu.return_value == 0x1337
    )
    return CaseMetric(
        name="smc_self_decrypt_oep",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "stop_reason": res.stop_reason,
            "oep_address": hex(smc_info.get("oep_address", 0)),
            "stage2_size": len(dumped),
            "stage2_return": hex(re_emu.return_value or 0) if re_emu else None,
        },
    )


def _run_trace_and_patch_case(eng: RikuneEngine, crackme_bin: Path, tmp_dir: Path) -> CaseMetric:
    """Verify indirect-call tracing on validate_candidate + non-destructive branch inversion patch."""
    t0 = time.perf_counter()
    sample = eng.open_sample(crackme_bin)
    token = _solve_crackme_token()
    traced = eng.trace_emulation(
        sample.sha256,
        "validate_candidate",
        args=[token],
        trace_indirect_branches=True,
        max_events=64,
    )

    # Create a tiny x86_64 check blob: cmp edi, 0x1337; jne fail; mov eax, 1; ret; fail: xor eax, eax; ret
    raw_check = bytes.fromhex("81ff371300007506b801000000c331c0c3")
    raw_path = tmp_dir / "check_gate.bin"
    raw_path.write_bytes(raw_check)
    s_raw = eng.open_sample(raw_path)
    patched = eng.patch_binary(
        s_raw.sha256,
        [PatchOp(file_offset=6, kind="invert_branch")],
        filename="check_gate_patched.bin",
        arch_override="x86_64",
    )
    patched_bytes = Path(patched.derived_sample.stored_path).read_bytes()
    emu_orig = emulate_bytes(raw_check, arch="x86_64", args=[0])
    emu_patched = emulate_bytes(patched_bytes, arch="x86_64", args=[0])
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    ctx_chars = len(json.dumps(traced.model_dump()))
    passed = (
        traced.ok
        and len(traced.unique_indirect_targets) >= 3
        and emu_orig.return_value == 0
        and emu_patched.return_value == 1
    )
    return CaseMetric(
        name="indirect_trace_and_branch_patch",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "indirect_targets": len(traced.unique_indirect_targets),
            "orig_ret": emu_orig.return_value,
            "patched_ret": emu_patched.return_value,
        },
    )


def _run_pattern_xref_carve_case(eng: RikuneEngine, crypto_bin: Path, tmp_dir: Path) -> CaseMetric:
    """Verify wildcard pattern search, static data-xrefs, and embedded payload carving."""
    t0 = time.perf_counter()
    s_crypto = eng.open_sample(crypto_bin)
    triage = eng.static_triage(s_crypto.sha256)
    aes_hits = [c for c in triage.metadata.extra.get("crypto_constants", []) if c["algorithm"] == "aes"]
    sbox_va = int(aes_hits[0]["virtual_address"])
    # Wildcard search for AES S-Box prefix with wildcard middle bytes
    pat_hits = eng.search_bytes(s_crypto.sha256, "63 7c ?? 7b f2 ?? 6f c5")
    xrefs = eng.data_xrefs(s_crypto.sha256, sbox_va, range_size=256)

    # Build a blob with an embedded gzip payload at offset 64 and carve it into lineage
    gz_payload = gzip.compress(b"RIKUNE_CARVED_STAGE2_PAYLOAD_OK")
    carrier = tmp_dir / "carrier.bin"
    carrier.write_bytes(b"\x00" * 64 + gz_payload)
    s_carrier = eng.open_sample(carrier)
    carved = eng.carve_payloads(s_carrier.sha256, derive=True)
    lineage = eng.sample_lineage(s_carrier.sha256)
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    ctx_chars = len(json.dumps(carved.model_dump())) + len(json.dumps([x.model_dump() for x in xrefs]))
    passed = (
        len(pat_hits) >= 1
        and len(xrefs) >= 1
        and carved.derived_count >= 1
        and len(lineage.children) >= 1
    )
    return CaseMetric(
        name="pattern_data_xref_and_carve",
        passed=passed,
        elapsed_ms=elapsed,
        context_chars=ctx_chars,
        estimated_tokens=ctx_chars // 4,
        details={
            "pattern_hits": len(pat_hits),
            "data_xrefs": len(xrefs),
            "carved_derived": carved.derived_count,
        },
    )


def run_benchmarks(*, as_json: bool = False) -> int:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        print("ERROR: C compiler (cc/clang/gcc) is required to build benchmark binaries.", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="rikune-bench-") as tmp:
        tmp_dir = Path(tmp)
        eng = RikuneEngine(RikuneConfig(home=tmp_dir / "home"))
        try:
            if not eng.backends.status().get("rizin"):
                print("ERROR: rizin backend is required for benchmark suite.", file=sys.stderr)
                return 2

            crackme_bin = _compile(cc, CRACKME_SRC, tmp_dir / "complex_crackme")
            xor_bin = _compile(cc, CASES_DIR / "xor_decryptor.c", tmp_dir / "xor_decryptor")
            loader_bin = _compile(cc, CASES_DIR / "stage2_loader.c", tmp_dir / "stage2_loader")
            patch1_bin = _compile(cc, CASES_DIR / "patch_v1.c", tmp_dir / "patch_v1")
            patch2_bin = _compile(cc, CASES_DIR / "patch_v2.c", tmp_dir / "patch_v2")
            apihash_bin = _compile(cc, CASES_DIR / "api_hash_bench.c", tmp_dir / "api_hash_bench")
            crypto_bin = _compile(
                cc, CASES_DIR / "crypto_anchor_bench.c", tmp_dir / "crypto_anchor_bench"
            )

            metrics = [
                _run_crackme_case(eng, crackme_bin),
                _run_xor_decrypt_case(eng, xor_bin),
                _run_stage2_loader_case(eng, loader_bin),
                _run_patch_diff_case(eng, patch1_bin, patch2_bin),
                _run_api_hash_case(eng, apihash_bin),
                _run_crypto_anchor_case(eng, crypto_bin),
                _run_win64_peb_shellcode_case(),
                _run_smc_oep_case(),
                _run_trace_and_patch_case(eng, crackme_bin, tmp_dir),
                _run_pattern_xref_carve_case(eng, crypto_bin, tmp_dir),
            ]
        finally:
            eng.close()

    passed_count = sum(1 for m in metrics if m.passed)
    payload = {
        "total": len(metrics),
        "passed": passed_count,
        "pass_rate": round(passed_count / len(metrics), 3),
        "total_elapsed_ms": round(sum(m.elapsed_ms for m in metrics), 1),
        "cases": [asdict(m) for m in metrics],
    }

    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Rikune v2 Benchmark Results: {passed_count}/{len(metrics)} passed ({payload['total_elapsed_ms']} ms)")
        for m in metrics:
            mark = "PASS" if m.passed else "FAIL"
            print(
                f"  [{mark}] {m.name:34s} {m.elapsed_ms:7.1f} ms | ~{m.estimated_tokens:5d} tokens | {m.details}"
            )
    return 0 if passed_count == len(metrics) else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Rikune v2 verified reverse-engineering benchmarks.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args()
    raise SystemExit(run_benchmarks(as_json=args.json))


if __name__ == "__main__":
    main()
