"""Unit and end-to-end tests for static and Unicorn-dynamic API hash resolution."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

import lief
import pytest

from rikune.core.models import DecompileResult
from rikune.core.store import SQLiteStore
from rikune.graph.overlay import apply_overlay_to_decompile
from rikune.static.formats import parse_binary_metadata
from rikune.verify.api_hash import (
    COMMON_API_NAMES,
    HASH_ALGORITHMS,
    ApiHashMatch,
    ApiHashReport,
    compute_api_hash,
    extract_candidate_hashes_from_function,
    lookup_api_hashes,
    resolve_custom_hash_with_unicorn,
    resolve_sample_api_hashes,
)


def _py_custom_api_hash(name: str) -> int:
    """Reference Python implementation matching custom_api_hash() in the compiled C fixture."""
    h = 0xCAFEBABE
    for b in name.encode("utf-8"):
        x = (h ^ b) & 0xFFFFFFFF
        rot = ((x << 5) | (x >> 27)) & 0xFFFFFFFF
        h = (rot * 0x45D9F3B + 0x1337) & 0xFFFFFFFF
    return h


def _build_api_hash_fixture_c() -> str:
    ror13_valloc = compute_api_hash("VirtualAlloc", "ror13")
    djb2_createproc = compute_api_hash("CreateProcessA", "djb2")
    custom_urldownload = _py_custom_api_hash("URLDownloadToFileA")
    return f"""
#include <stdint.h>
#include <stdio.h>

#define NOINLINE __attribute__((noinline))

static volatile uint32_t g_sink = 0;

NOINLINE uint32_t custom_api_hash(const char *s) {{
    uint32_t h = 0xCAFEBABEU;
    while (*s) {{
        uint32_t x = h ^ (uint32_t)(uint8_t)(*s++);
        uint32_t rot = (x << 5) | (x >> 27);
        h = rot * 0x45D9F3BU + 0x1337U;
    }}
    return h;
}}

NOINLINE void record_resolved_hash(uint32_t h) {{
    g_sink ^= h;
}}

NOINLINE uint32_t resolve_static_apis(uint32_t selector) {{
    uint32_t h_valloc = 0x{ror13_valloc:08X}U;
    uint32_t h_createproc = 0x{djb2_createproc:08X}U;
    record_resolved_hash(h_valloc);
    record_resolved_hash(h_createproc);
    if (selector == 1U) {{
        return h_valloc;
    }}
    if (selector == 2U) {{
        return h_createproc;
    }}
    return h_valloc ^ h_createproc;
}}

NOINLINE uint32_t resolve_mixed_apis(uint32_t selector) {{
    uint32_t h_valloc = 0x{ror13_valloc:08X}U;
    uint32_t h_createproc = 0x{djb2_createproc:08X}U;
    uint32_t h_custom = 0x{custom_urldownload:08X}U;
    record_resolved_hash(h_valloc);
    record_resolved_hash(h_createproc);
    record_resolved_hash(h_custom);
    return (selector & 1U) ? h_custom : (h_valloc ^ h_createproc);
}}

int main(int argc, char **argv) {{
    uint32_t a = resolve_static_apis((uint32_t)argc);
    uint32_t b = resolve_mixed_apis((uint32_t)argc);
    uint32_t c = custom_api_hash(argc > 1 ? argv[1] : "VirtualAlloc");
    printf("%08x %08x %08x\\n", a, b, c);
    return 0;
}}
"""


def _compile_fixture(tmp_path: Path, *, arch: str | None = None) -> Path:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available")
    src = tmp_path / "api_hash_fixture.c"
    src.write_text(_build_api_hash_fixture_c(), encoding="utf-8")
    out_bin = tmp_path / f"api_hash_fixture_{arch or 'native'}"
    cmd = [cc, "-O1"]
    if arch:
        cmd.extend(["-arch", arch])
    cmd.extend(["-o", str(out_bin), str(src)])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        if arch:
            pytest.skip(f"Cross-compilation for {arch} not supported: {proc.stderr.strip()}")
        raise RuntimeError(f"Compilation failed: {proc.stderr}")
    return out_bin


def _find_symbol_address(binary_path: Path, symbol_name: str) -> int:
    parsed = lief.parse(str(binary_path))
    assert parsed is not None
    targets = {symbol_name, f"_{symbol_name}"}
    for sym in getattr(parsed, "symbols", []):
        if sym.name in targets and int(sym.value) > 0:
            return int(sym.value)
    raise AssertionError(f"Symbol {symbol_name!r} not found in {binary_path}")


# ---------------------------------------------------------------------------
# 1. Dictionary & All 7 Static Hash Algorithms
# ---------------------------------------------------------------------------


def test_common_api_names_coverage_and_uniqueness() -> None:
    assert len(COMMON_API_NAMES) >= 300
    assert len(COMMON_API_NAMES) == len(set(COMMON_API_NAMES))

    required = {
        "LoadLibraryA",
        "LoadLibraryW",
        "GetProcAddress",
        "VirtualAlloc",
        "VirtualAllocEx",
        "VirtualProtect",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "CreateProcessA",
        "CreateProcessW",
        "WinExec",
        "IsDebuggerPresent",
        "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory",
        "NtWriteVirtualMemory",
        "InternetOpenA",
        "InternetConnectA",
        "HttpOpenRequestA",
        "HttpSendRequestA",
        "WinHttpOpen",
        "URLDownloadToFileA",
        "WSAStartup",
        "connect",
        "send",
        "recv",
        "CryptAcquireContextA",
        "CryptDecrypt",
        "CryptEncrypt",
        "RegSetValueExA",
        "CreateServiceA",
        "Sleep",
        "ExitProcess",
        "OpenProcess",
        "GetModuleHandleA",
        "dlopen",
        "dlsym",
        "mprotect",
        "execve",
        "ptrace",
    }
    missing = required - set(COMMON_API_NAMES)
    assert not missing, f"Missing required API names: {sorted(missing)}"


def test_all_seven_static_algorithms_resolve_core_apis() -> None:
    expected_algos = {
        "ror13",
        "ror13_ascii_ci",
        "ror7",
        "djb2",
        "sdbm",
        "fnv1a_32",
        "crc32",
    }
    assert expected_algos.issubset(set(HASH_ALGORITHMS.keys()))

    target_apis = [
        "LoadLibraryA",
        "VirtualAlloc",
        "GetProcAddress",
        "WinExec",
        "InternetOpenA",
    ]

    for algo in sorted(expected_algos):
        hashes = [compute_api_hash(api, algo) for api in target_apis]
        # Verify lookup with algorithm subset selection
        matches = lookup_api_hashes(hashes, algorithms=[algo])
        assert len(matches) == len(target_apis), f"Unexpected match count for {algo}: {matches}"
        by_hash = {m.hash_value: m for m in matches}
        for api, hv in zip(target_apis, hashes, strict=True):
            m = by_hash[hv]
            assert isinstance(m, ApiHashMatch)
            assert m.api_name == api
            assert m.algorithm == algo
            assert m.hash_hex == f"0x{hv:08x}"
            assert m.verified_by == "static_table"

        # Also verify full multi-algorithm lookup resolves every hash cleanly
        all_algo_matches = lookup_api_hashes(hashes)
        resolved_pairs = {(m.api_name, m.algorithm) for m in all_algo_matches}
        for api in target_apis:
            assert (api, algo) in resolved_pairs


def test_case_insensitive_ror13_seed_override_extra_names_and_validation() -> None:
    # ror13_ascii_ci matches regardless of input case
    assert compute_api_hash("LoadLibraryA", "ror13_ascii_ci") == compute_api_hash(
        "loadlibrarya", "ror13_ascii_ci"
    )
    assert compute_api_hash("LoadLibraryA", "ror13_ascii_ci") == compute_api_hash(
        "LOADLIBRARYA", "ror13"
    )

    # Custom seed override changes hash and lookup honors it
    custom_seed = 0x1337C0DE
    seeded_hash = compute_api_hash("VirtualAlloc", "djb2", seed=custom_seed)
    assert seeded_hash != compute_api_hash("VirtualAlloc", "djb2")
    assert lookup_api_hashes([seeded_hash], algorithms=["djb2"]) == []
    seeded_matches = lookup_api_hashes([seeded_hash], algorithms=["djb2"], seed=custom_seed)
    assert len(seeded_matches) == 1
    assert seeded_matches[0].api_name == "VirtualAlloc"
    assert seeded_matches[0].algorithm == "djb2"

    # Extra custom API names are resolved cleanly
    custom_name = "MyCustomMalwareExportEx"
    custom_hv = compute_api_hash(custom_name, "fnv1a_32")
    assert lookup_api_hashes([custom_hv], algorithms=["fnv1a_32"]) == []
    extra_matches = lookup_api_hashes(
        [custom_hv], algorithms=["fnv1a_32"], extra_names=[custom_name]
    )
    assert len(extra_matches) == 1
    assert extra_matches[0].api_name == custom_name

    # Unknown algorithm raises ValueError
    with pytest.raises(ValueError, match="Unknown API hash algorithm"):
        compute_api_hash("VirtualAlloc", "nonexistent_algo")
    with pytest.raises(ValueError, match="Unknown API hash algorithm"):
        lookup_api_hashes([0x12345678], algorithms=["nonexistent_algo"])


# ---------------------------------------------------------------------------
# 2. End-to-End Compiled C Binary: Unicorn Custom Hash + Capstone Extraction + Store
# ---------------------------------------------------------------------------


def test_unicorn_dynamic_custom_hash_and_sample_resolution_native(tmp_path: Path) -> None:
    bin_path = _compile_fixture(tmp_path)
    meta = parse_binary_metadata(bin_path)
    sha256 = hashlib.sha256(bin_path.read_bytes()).hexdigest()

    custom_hash_addr = _find_symbol_address(bin_path, "custom_api_hash")
    static_resolver_addr = _find_symbol_address(bin_path, "resolve_static_apis")
    mixed_resolver_addr = _find_symbol_address(bin_path, "resolve_mixed_apis")

    # A) Direct Unicorn dynamic resolution of custom_api_hash()
    dyn_targets_apis = ["LoadLibraryA", "VirtualAlloc", "URLDownloadToFileA"]
    dyn_target_hashes = [_py_custom_api_hash(api) for api in dyn_targets_apis]
    dyn_matches = resolve_custom_hash_with_unicorn(
        bin_path,
        meta,
        hash_function_address=custom_hash_addr,
        target_hashes=dyn_target_hashes,
        max_instructions=4000,
    )
    assert len(dyn_matches) == len(dyn_targets_apis)
    assert {m.api_name for m in dyn_matches} == set(dyn_targets_apis)
    assert all(m.verified_by == "unicorn_dynamic" for m in dyn_matches)
    assert all(m.algorithm == f"custom@0x{custom_hash_addr:x}" for m in dyn_matches)

    # B) Capstone immediate extraction from resolve_static_apis()
    extracted = extract_candidate_hashes_from_function(
        bin_path,
        meta,
        static_resolver_addr,
        function_size=256,
    )
    extracted_vals = {imm for _addr, imm in extracted}
    expected_valloc = compute_api_hash("VirtualAlloc", "ror13")
    expected_createproc = compute_api_hash("CreateProcessA", "djb2")
    assert expected_valloc in extracted_vals
    assert expected_createproc in extracted_vals

    # C) Unified resolve_sample_api_hashes: scans immediates, resolves statically + dynamically,
    #    and persists verified annotations into SQLiteStore.
    store = SQLiteStore(tmp_path / "rikune.db")
    try:
        report: ApiHashReport = resolve_sample_api_hashes(
            bin_path,
            sha256,
            meta,
            scan_function_address=mixed_resolver_addr,
            scan_function_size=256,
            hash_function_address=custom_hash_addr,
            store=store,
            persist_annotations=True,
        )
        assert report.sample_sha256 == sha256
        assert report.hashes_queried >= 3
        assert f"custom@0x{custom_hash_addr:x}" in report.algorithms_checked
        assert "ror13" in report.algorithms_checked
        assert "djb2" in report.algorithms_checked

        resolved_map = {m.api_name: m for m in report.matches}
        assert "VirtualAlloc" in resolved_map
        assert resolved_map["VirtualAlloc"].algorithm == "ror13"
        assert resolved_map["VirtualAlloc"].verified_by == "static_table"
        assert resolved_map["VirtualAlloc"].address is not None

        assert "CreateProcessA" in resolved_map
        assert resolved_map["CreateProcessA"].algorithm == "djb2"
        assert resolved_map["CreateProcessA"].verified_by == "static_table"
        assert resolved_map["CreateProcessA"].address is not None

        assert "URLDownloadToFileA" in resolved_map
        assert resolved_map["URLDownloadToFileA"].algorithm == f"custom@0x{custom_hash_addr:x}"
        assert resolved_map["URLDownloadToFileA"].verified_by == "unicorn_dynamic"
        assert resolved_map["URLDownloadToFileA"].address is not None

        # Verify SQLiteStore annotations were written with verified=True and source="api_hash"
        anns = store.list_annotations(sha256, kind="decoded_value")
        assert report.annotations_written == len(report.matches)
        assert len(anns) == report.annotations_written
        assert all(a.verified is True for a in anns)
        assert all(a.source == "api_hash" for a in anns)
        ann_values = " | ".join(a.value for a in anns)
        assert "VirtualAlloc" in ann_values
        assert "CreateProcessA" in ann_values
        assert "URLDownloadToFileA" in ann_values

        # Verify live overlay renders [VERIFIED] banner for persisted annotations
        first_ann = anns[0]
        overlaid = apply_overlay_to_decompile(
            DecompileResult(
                backend="test",
                address=first_ann.address,
                name="resolve_mixed_apis",
                pseudocode="void resolve_mixed_apis(void) {}",
            ),
            anns,
        )
        assert "[VERIFIED] DECODED (api_hash):" in overlaid.pseudocode

        # Verify persist_annotations=False does not add extra annotations
        count_before = len(store.list_annotations(sha256, kind="decoded_value"))
        report_nopersist = resolve_sample_api_hashes(
            bin_path,
            sha256,
            meta,
            scan_function_address=static_resolver_addr,
            scan_function_size=256,
            store=store,
            persist_annotations=False,
        )
        assert report_nopersist.annotations_written == 0
        assert len(store.list_annotations(sha256, kind="decoded_value")) == count_before
    finally:
        store.close()


def test_x86_64_cross_compiled_extraction_and_unicorn_resolution(tmp_path: Path) -> None:
    bin_path = _compile_fixture(tmp_path, arch="x86_64")
    meta = parse_binary_metadata(bin_path)
    assert meta.arch == "x86_64"
    sha256 = hashlib.sha256(bin_path.read_bytes()).hexdigest()

    custom_hash_addr = _find_symbol_address(bin_path, "custom_api_hash")
    mixed_resolver_addr = _find_symbol_address(bin_path, "resolve_mixed_apis")

    report = resolve_sample_api_hashes(
        bin_path,
        sha256,
        meta,
        scan_function_address=mixed_resolver_addr,
        scan_function_size=256,
        hash_function_address=custom_hash_addr,
    )
    resolved = {m.api_name: m for m in report.matches}
    assert resolved["VirtualAlloc"].algorithm == "ror13"
    assert resolved["CreateProcessA"].algorithm == "djb2"
    assert resolved["URLDownloadToFileA"].verified_by == "unicorn_dynamic"
    assert all(m.address is not None for m in report.matches)
