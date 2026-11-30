"""Tests for M17: Rizin Capstone fallback & .rzdb cache, UTF-16LE DLL hashing,
synthetic PEB/stub return recognition in batch_decrypt, and JSON report export.
"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest

from rikune.backends.rizin import RizinBackend
from rikune.config import RikuneConfig
from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    EmulationResult,
    FunctionInfo,
    HeuristicFinding,
    SampleLineageNode,
    SampleRecord,
    SectionInfo,
    StaticTriageReport,
    XrefEntry,
)
from rikune.core.store import SQLiteStore
from rikune.graph.export import export_annotations, export_json_report
from rikune.static.formats import parse_binary_metadata
from rikune.verify.api_hash import (
    COMMON_MODULE_NAMES,
    HASH_ALGORITHMS,
    compute_api_hash,
    lookup_api_hashes,
)
from rikune.verify.batch_decrypt import (
    _extract_decoded_output,
    _resolve_synthetic_return_symbol,
    batch_decrypt_callsites,
)
from rikune.verify.peb import (
    KERNEL32_EXPORTS,
    NTDLL_EXPORTS,
    SYNTHETIC_KERNEL32_BASE_32,
    SYNTHETIC_KERNEL32_BASE_64,
    SYNTHETIC_NTDLL_BASE_32,
    SYNTHETIC_NTDLL_BASE_64,
    SYNTHETIC_TRAMPOLINE_RVA,
    SYNTHETIC_TRAMPOLINE_STRIDE,
)
from rikune.verify.stubs import STUB_BASE_32, STUB_BASE_64

# ---------------------------------------------------------------------------
# 1. RizinBackend.decompile Capstone Fallback
# ---------------------------------------------------------------------------


def test_rizin_decompile_capstone_fallback_when_pdf_empty(
    compiled_crackme: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    meta = parse_binary_metadata(compiled_crackme)
    entry = meta.entry_point
    assert entry > 0

    cfg = RikuneConfig(home=tmp_path / "home")
    rz = RizinBackend(cfg)
    sha = hashlib.sha256(compiled_crackme.read_bytes()).hexdigest()

    fake_aflj = json.dumps(
        [
            {
                "offset": entry,
                "name": "sym._main",
                "size": 128,
                "codexrefs": [],
                "callrefs": [],
            }
        ]
    )

    def fake_run(path: Path, commands: str, *, timeout: int | None = None) -> str:
        if "aflj" in commands:
            return fake_aflj
        if "pdg" in commands or "pdc" in commands or "pdf" in commands:
            return ""
        raise AssertionError(f"Unexpected command: {commands}")

    monkeypatch.setattr(rz, "_run", fake_run)

    res = rz.decompile(compiled_crackme, sha, hex(entry), include_disasm=True)
    assert res.output_kind == "disassembly_fallback"
    assert res.pseudocode.strip() != ""
    assert res.disassembly == res.pseudocode

    lines = res.pseudocode.splitlines()
    assert 1 <= len(lines) <= 60
    assert lines[0].startswith(f"0x{entry:x}: ")

    # disassemble_function should also fall back to Capstone when pdf is empty.
    dis = rz.disassemble_function(compiled_crackme, sha, hex(entry))
    assert dis == res.pseudocode


def test_rizin_decompile_never_returns_empty_even_on_unmapped_sample(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tiny = tmp_path / "tiny.bin"
    tiny.write_bytes(b"\x7fELF" + b"\x00" * 16)
    cfg = RikuneConfig(home=tmp_path / "home")
    rz = RizinBackend(cfg)
    sha = "e" * 64

    fake_aflj = json.dumps([{"offset": 0x99990000, "name": "fcn.99990000", "size": 32}])

    def fake_run(path: Path, commands: str, *, timeout: int | None = None) -> str:
        if "aflj" in commands:
            return fake_aflj
        return ""

    monkeypatch.setattr(rz, "_run", fake_run)
    res = rz.decompile(tiny, sha, "0x99990000")
    assert res.output_kind == "disassembly_fallback"
    assert res.pseudocode.strip() != ""


# ---------------------------------------------------------------------------
# 2. Persistent .rzdb Project Cache Creation, Reuse, and Corrupt Fallback
# ---------------------------------------------------------------------------


def test_rizin_rzdb_project_cache_create_reuse_and_corrupt_fallback(
    compiled_crackme: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = RikuneConfig(home=tmp_path / "home")
    if not cfg.rizin_bin:
        pytest.skip("rizin not installed on host")

    sha = hashlib.sha256(compiled_crackme.read_bytes()).hexdigest()
    expected_rzdb = cfg.home / "rizin-cache" / f"{sha[:16]}.rzdb"
    assert not expected_rzdb.exists()

    # First run creates the persistent .rzdb file via `aaa; Ps ...`.
    rz1 = RizinBackend(cfg)
    fns1 = rz1.list_functions(compiled_crackme, sha)
    assert len(fns1) > 0
    assert expected_rzdb.is_file()
    assert expected_rzdb.stat().st_size > 0

    # Second backend instance (without SQLiteStore) reuses `-p <rzdb>`.
    recorded_cmds: list[list[str]] = []
    real_subprocess_run = subprocess.run

    def spy_run(args: list[str], *pos: Any, **kw: Any) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(args))
        return real_subprocess_run(args, *pos, **kw)

    monkeypatch.setattr(subprocess, "run", spy_run)

    rz2 = RizinBackend(cfg)
    fns2 = rz2.list_functions(compiled_crackme, sha)
    assert len(fns2) == len(fns1)
    assert any("-p" in cmd and str(expected_rzdb) in cmd for cmd in recorded_cmds)

    target_fn = next((f for f in fns2 if not f.is_import and f.size > 0), fns2[0])
    dec = rz2.decompile(compiled_crackme, sha, hex(target_fn.address))
    assert dec.pseudocode.strip() != ""

    # Corrupt .rzdb must fall back cleanly to `aaa; aflj`.
    expected_rzdb.write_text("not a valid rizin project db", encoding="utf-8")
    recorded_cmds.clear()

    rz3 = RizinBackend(cfg)
    fns3 = rz3.list_functions(compiled_crackme, sha)
    assert len(fns3) == len(fns1)
    assert any("-p" in cmd for cmd in recorded_cmds)
    assert any(any("aaa; aflj" in tok for tok in cmd) for cmd in recorded_cmds)


# ---------------------------------------------------------------------------
# 3. UTF-16LE DLL Module Hashing
# ---------------------------------------------------------------------------


def test_utf16le_dll_module_hashing_and_lookup() -> None:
    for mod in ("kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "bcrypt.dll"):
        assert mod in COMMON_MODULE_NAMES

    for algo in (
        "ror13_utf16le",
        "ror13_utf16le_ci",
        "ror13_utf16le_ci_nul",
        "djb2_utf16le",
        "fnv1a_32_utf16le",
    ):
        assert algo in HASH_ALGORITHMS

    # Classic PEB module hashes:
    # - ASCII / uint16 code-unit ROR-13 (0x8fecd63f for kernel32.dll, 0xcef6e822 for ntdll.dll)
    assert compute_api_hash("kernel32.dll", "ror13") == 0x8FECD63F
    assert compute_api_hash("ntdll.dll", "ror13") == 0xCEF6E822

    # - UTF-16LE uppercased ROR-13 (Metasploit BaseDllName.Length: 0x6a4abc5b / 0x3cfa685d)
    assert compute_api_hash("kernel32.dll", "ror13_utf16le_ci") == 0x6A4ABC5B
    assert compute_api_hash("ntdll.dll", "ror13_utf16le_ci") == 0x3CFA685D

    # - UTF-16LE uppercased ROR-13 with trailing NUL (BaseDllName.MaximumLength: 0x92af16da)
    assert compute_api_hash("kernel32.dll", "ror13_utf16le_ci_nul") == 0x92AF16DA
    assert compute_api_hash("ntdll.dll", "ror13_utf16le_ci_nul") == 0x3E9A174F

    # - UTF-16LE exact-case ROR-13
    assert compute_api_hash("kernel32.dll", "ror13_utf16le") == 0xBF5AFD6F
    assert compute_api_hash("ntdll.dll", "ror13_utf16le") == 0x8E3B6971

    # Default lookup_api_hashes resolves all of them without needing extra_names.
    targets = [
        0x8FECD63F,
        0xCEF6E822,
        0x6A4ABC5B,
        0x3CFA685D,
        0x92AF16DA,
        0xBF5AFD6F,
        compute_api_hash("kernel32.dll", "djb2_utf16le"),
        compute_api_hash("ntdll.dll", "djb2_utf16le"),
        compute_api_hash("kernel32.dll", "fnv1a_32_utf16le"),
        compute_api_hash("ntdll.dll", "fnv1a_32_utf16le"),
    ]
    matches = lookup_api_hashes(targets)
    found_pairs = {(m.api_name, m.algorithm) for m in matches}

    assert ("kernel32.dll", "ror13") in found_pairs
    assert ("ntdll.dll", "ror13") in found_pairs
    assert ("kernel32.dll", "ror13_utf16le_ci") in found_pairs
    assert ("ntdll.dll", "ror13_utf16le_ci") in found_pairs
    assert ("kernel32.dll", "ror13_utf16le_ci_nul") in found_pairs
    assert ("kernel32.dll", "ror13_utf16le") in found_pairs
    assert ("kernel32.dll", "djb2_utf16le") in found_pairs
    assert ("ntdll.dll", "djb2_utf16le") in found_pairs
    assert ("kernel32.dll", "fnv1a_32_utf16le") in found_pairs
    assert ("ntdll.dll", "fnv1a_32_utf16le") in found_pairs


# ---------------------------------------------------------------------------
# 4. batch_decrypt Synthetic PEB / Stub Return Address Recognition
# ---------------------------------------------------------------------------


def test_batch_decrypt_synthetic_peb_and_stub_return_recognition(tmp_path: Path) -> None:
    k32_sorted = sorted(set(KERNEL32_EXPORTS))
    va_idx = k32_sorted.index("VirtualAlloc")
    va_tramp_64 = SYNTHETIC_KERNEL32_BASE_64 + SYNTHETIC_TRAMPOLINE_RVA + va_idx * SYNTHETIC_TRAMPOLINE_STRIDE

    nt_sorted = sorted(set(NTDLL_EXPORTS))
    nt_idx = nt_sorted.index("NtAllocateVirtualMemory")
    nt_tramp_32 = SYNTHETIC_NTDLL_BASE_32 + SYNTHETIC_TRAMPOLINE_RVA + nt_idx * SYNTHETIC_TRAMPOLINE_STRIDE

    base_emu = EmulationResult(
        ok=True,
        arch="x86_64",
        start_address=0x401000,
        end_address=0x5FFF_0000_0000,
        instructions_executed=12,
        stop_reason="completed",
        return_value=va_tramp_64,
    )
    assert _resolve_synthetic_return_symbol(va_tramp_64, base_emu) == "kernel32.dll!VirtualAlloc"
    assert _resolve_synthetic_return_symbol(SYNTHETIC_KERNEL32_BASE_64, base_emu) == "kernel32.dll"
    assert _resolve_synthetic_return_symbol(SYNTHETIC_NTDLL_BASE_64, base_emu) == "ntdll.dll"
    assert _resolve_synthetic_return_symbol(nt_tramp_32, base_emu) == "ntdll.dll!NtAllocateVirtualMemory"
    assert _resolve_synthetic_return_symbol(SYNTHETIC_NTDLL_BASE_32, base_emu) == "ntdll.dll"
    assert _resolve_synthetic_return_symbol(SYNTHETIC_KERNEL32_BASE_32, base_emu) == "kernel32.dll"
    assert _resolve_synthetic_return_symbol(0x7FF0_0003_0000, base_emu) == "resolved_ptr:0x7ff000030000"
    assert _resolve_synthetic_return_symbol(STUB_BASE_64 + 0x20, base_emu) == f"resolved_ptr:0x{STUB_BASE_64 + 0x20:x}"
    assert _resolve_synthetic_return_symbol(STUB_BASE_32 + 0x10, base_emu) == f"resolved_ptr:0x{STUB_BASE_32 + 0x10:x}"
    assert _resolve_synthetic_return_symbol(0x42, base_emu) is None

    # Stub slot resolved via __stub_calls__ metadata.
    stub_addr = STUB_BASE_64 + 0x40
    emu_with_stub = base_emu.model_copy(
        update={
            "return_value": stub_addr,
            "memory_reads": {
                "__stub_calls__": {
                    "count": 1,
                    "calls": [{"symbol": "VirtualProtect", "address": stub_addr}],
                }
            },
        }
    )
    assert _resolve_synthetic_return_symbol(stub_addr, emu_with_stub) == "VirtualProtect"

    # End-to-end _extract_decoded_output returns symbol + hex for synthetic PEB return value.
    dummy_bin = tmp_path / "dummy.bin"
    dummy_bin.write_bytes(b"\x90" * 64)
    meta = BinaryMetadata(file_format="raw", arch="x86_64", bits=64)
    text, hx = _extract_decoded_output(
        dummy_bin,
        meta,
        b"\x90" * 64,
        0x401000,
        base_emu,
        emu_regs={},
        cdecl_args=[],
        scratch_labels=[],
        writable_arg_addrs={},
        arch="x86_64",
        cc="win64",
        max_instructions=1000,
    )
    assert text == "kernel32.dll!VirtualAlloc"
    assert hx == f"{va_tramp_64:016x}"


def test_batch_decrypt_callsites_counts_peb_resolver_as_succeeded(tmp_path: Path) -> None:
    """End-to-end batch_decrypt_callsites over a raw x86_64 API-hash resolver returning synthetic PEB pointers."""
    base_va = 0x140001000
    k32_sorted = sorted(set(KERNEL32_EXPORTS))
    va_idx = k32_sorted.index("VirtualAlloc")
    va_tramp = SYNTHETIC_KERNEL32_BASE_64 + SYNTHETIC_TRAMPOLINE_RVA + va_idx * SYNTHETIC_TRAMPOLINE_STRIDE
    nt_base = SYNTHETIC_NTDLL_BASE_64

    # resolver(ecx=tag) at base_va + 0x00:
    #   cmp ecx, 1; jne .L2
    #   movabs rax, va_tramp; ret
    # .L2:
    #   movabs rax, nt_base; ret
    resolver_code = (
        b"\x83\xf9\x01"  # cmp ecx, 1
        b"\x75\x0b"  # jne +11
        b"\x48\xb8" + struct.pack("<Q", va_tramp) + b"\xc3"  # movabs rax, va_tramp; ret
        b"\x48\xb8" + struct.pack("<Q", nt_base) + b"\xc3"  # movabs rax, nt_base; ret
    )

    # caller() at base_va + 0x40:
    #   mov ecx, 1; call resolver
    #   mov ecx, 2; call resolver
    #   ret
    caller_off = 0x40
    call1_next = base_va + caller_off + 5 + 5
    call2_next = call1_next + 5 + 5
    caller_code = (
        b"\xb9" + struct.pack("<I", 1)  # mov ecx, 1
        + b"\xe8" + struct.pack("<i", base_va - call1_next)  # call resolver
        + b"\xb9" + struct.pack("<I", 2)  # mov ecx, 2
        + b"\xe8" + struct.pack("<i", base_va - call2_next)  # call resolver
        + b"\xc3"  # ret
    )

    img = bytearray(b"\x90" * 0x100)
    img[0 : len(resolver_code)] = resolver_code
    img[caller_off : caller_off + len(caller_code)] = caller_code

    bin_path = tmp_path / "peb_resolver.bin"
    bin_path.write_bytes(bytes(img))
    sha = hashlib.sha256(bytes(img)).hexdigest()

    meta = BinaryMetadata(
        file_format="pe",
        arch="x86_64",
        bits=64,
        endianness="little",
        entry_point=base_va + caller_off,
        image_base=base_va,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=base_va,
                virtual_size=len(img),
                raw_offset=0,
                raw_size=len(img),
                entropy=4.0,
                permissions="r-x",
            )
        ],
    )

    class _StubBackend:
        name = "stub"

        def list_functions(self, _p: Path, _s: str) -> list[FunctionInfo]:
            return [
                FunctionInfo(address=base_va, name="resolve_api_hash", size=len(resolver_code)),
                FunctionInfo(
                    address=base_va + caller_off, name="caller", size=len(caller_code)
                ),
            ]

        def xrefs(self, _p: Path, _s: str, _t: str) -> dict[str, list[XrefEntry]]:
            return {
                "callers": [
                    XrefEntry(
                        from_addr=base_va + caller_off,
                        to_addr=base_va,
                        xref_type="call",
                        from_name="caller",
                        to_name="resolve_api_hash",
                    )
                ],
                "callees": [],
            }

    store = SQLiteStore(tmp_path / "rikune.db")
    try:
        res = batch_decrypt_callsites(
            bin_path,
            sha,
            meta,
            _StubBackend(),  # type: ignore[arg-type]
            "resolve_api_hash",
            store=store,
            persist_annotations=True,
        )
        assert res.total_call_sites == 2
        assert res.succeeded == 2
        assert res.annotations_written == 2
        assert {r.decoded_text for r in res.results} == {
            "kernel32.dll!VirtualAlloc",
            "ntdll.dll",
        }
        anns = store.list_annotations(sha, kind="decoded_value")
        assert {a.value for a in anns} == {"kernel32.dll!VirtualAlloc", "ntdll.dll"}
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 5. JSON Export Format
# ---------------------------------------------------------------------------


def test_export_annotations_json_report_complete_and_empty() -> None:
    sample = SampleRecord(
        sha256="a" * 64,
        filename="stage2.dll",
        size=8192,
        file_format="pe",
        arch="x86_64",
        bits=64,
        endianness="little",
        stored_path="/samples/stage2.dll",
        parent_sha256="b" * 64,
        derivation_note="Unpacked from loader",
    )
    annotations = [
        AnnotationRecord(
            id="ann2",
            sample_sha256=sample.sha256,
            address=0x140001200,
            kind="decoded_value",
            value="kernel32.dll!VirtualAlloc",
            verified=True,
            source="unicorn_batch",
        ),
        AnnotationRecord(
            id="ann1",
            sample_sha256=sample.sha256,
            address=0x140001000,
            kind="rename",
            value="resolve_api",
            verified=True,
            source="analyst",
        ),
    ]
    lineage = SampleLineageNode(
        sha256="b" * 64,
        filename="loader.exe",
        file_format="pe",
        size=32768,
        children=[
            SampleLineageNode(
                sha256=sample.sha256,
                filename=sample.filename,
                file_format=sample.file_format,
                size=sample.size,
                derivation_note="Unpacked from loader",
            )
        ],
    )
    triage = StaticTriageReport(
        sample=sample,
        metadata=BinaryMetadata(
            file_format="pe",
            arch="x86_64",
            bits=64,
            entry_point=0x140001000,
            image_base=0x140000000,
        ),
        overall_entropy=6.42,
        suspicious_imports={"memory": ["VirtualAlloc"]},
        findings=[
            HeuristicFinding(
                kind="api_hashing",
                severity="high",
                summary="PEB-walking ROR-13 resolver detected",
            )
        ],
    )

    raw_json = export_annotations("json", sample, annotations, lineage=lineage, triage=triage)
    assert raw_json == export_json_report(sample, annotations, lineage=lineage, triage=triage)

    parsed = json.loads(raw_json)
    assert parsed["schema_version"] == 1
    assert parsed["sample"]["sha256"] == sample.sha256
    assert parsed["sample"]["filename"] == "stage2.dll"
    assert len(parsed["annotations"]) == 2
    assert parsed["annotations"][0]["address"] == 0x140001000
    assert parsed["annotations"][0]["address_hex"] == "0x140001000"
    assert parsed["annotations"][0]["value"] == "resolve_api"
    assert parsed["annotations"][1]["value"] == "kernel32.dll!VirtualAlloc"
    assert parsed["lineage"]["filename"] == "loader.exe"
    assert parsed["lineage"]["children"][0]["sha256"] == sample.sha256
    assert parsed["triage"]["overall_entropy"] == pytest.approx(6.42)
    assert parsed["triage"]["findings"][0]["kind"] == "api_hashing"

    # Empty case with no lineage/triage produces valid JSON with nulls and empty list.
    empty_parsed = json.loads(export_annotations("json", sample, []))
    assert empty_parsed["annotations"] == []
    assert empty_parsed["lineage"] is None
    assert empty_parsed["triage"] is None
