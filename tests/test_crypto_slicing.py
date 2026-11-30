"""Unit and E2E tests for crypto constant triage integration and crypto-anchor call-graph slicing."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

from rikune.backends.rizin import RizinBackend
from rikune.config import RikuneConfig
from rikune.core.models import (
    BinaryDiffResult,
    BinaryMetadata,
    CfgResult,
    DecompileResult,
    FunctionInfo,
    SampleRecord,
    XrefEntry,
)
from rikune.graph.slicer import find_crypto_anchor_functions, slice_call_graph
from rikune.static import (
    CryptoConstantHit,
    build_static_triage,
    parse_binary_metadata,
    scan_crypto_bytes,
    scan_crypto_constants,
)
from rikune.static.crypto_scan import AES_SBOX, CHACHA20_SIGMA


class FakeDecompilerBackend:
    """In-memory DecompilerBackend for deterministic crypto-anchor slicing unit tests."""

    name = "fake"

    def __init__(
        self,
        functions: list[FunctionInfo],
        edges: list[tuple[int, int]],
        *,
        data_xrefs: dict[int, list[int]] | None = None,
    ) -> None:
        self._functions = functions
        self._by_addr = {f.address: f for f in functions}
        self._callers: dict[int, list[XrefEntry]] = {}
        self._callees: dict[int, list[XrefEntry]] = {}
        for src, dst in edges:
            src_name = self._by_addr[src].name if src in self._by_addr else hex(src)
            dst_name = self._by_addr[dst].name if dst in self._by_addr else hex(dst)
            entry = XrefEntry(
                from_addr=src,
                to_addr=dst,
                xref_type="call",
                from_name=src_name,
                to_name=dst_name,
            )
            self._callees.setdefault(src, []).append(entry)
            self._callers.setdefault(dst, []).append(entry)

        for data_addr, fn_addrs in (data_xrefs or {}).items():
            for fn_addr in fn_addrs:
                fn_name = self._by_addr[fn_addr].name if fn_addr in self._by_addr else hex(fn_addr)
                self._callers.setdefault(data_addr, []).append(
                    XrefEntry(
                        from_addr=fn_addr,
                        to_addr=data_addr,
                        xref_type="data",
                        from_name=fn_name,
                        to_name=hex(data_addr),
                    )
                )

        self.decompile_calls: int = 0

    def is_available(self) -> bool:
        return True

    def list_functions(self, sample_path: Path, sample_sha256: str) -> list[FunctionInfo]:
        return list(self._functions)

    def _parse_addr(self, target: str) -> int:
        if target.startswith(("0x", "0X")):
            return int(target, 16)
        for fn in self._functions:
            if fn.name == target:
                return fn.address
        raise KeyError(target)

    def xrefs(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> dict[str, list[XrefEntry]]:
        addr = self._parse_addr(target)
        return {
            "callers": list(self._callers.get(addr, [])),
            "callees": list(self._callees.get(addr, [])),
        }

    def disassemble_function(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> str:
        return ""

    def decompile(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
        *,
        include_disasm: bool = False,
    ) -> DecompileResult:
        self.decompile_calls += 1
        addr = self._parse_addr(target)
        fn = self._by_addr[addr]
        return DecompileResult(
            backend=self.name,
            address=addr,
            name=fn.name,
            pseudocode=f"void {fn.name}(void) {{}}",
        )

    def cfg(self, sample_path: Path, sample_sha256: str, target: str) -> CfgResult:
        addr = self._parse_addr(target)
        return CfgResult(backend=self.name, address=addr, name=self._by_addr[addr].name)

    def diff(
        self,
        sample_a_path: Path,
        sample_a_sha256: str,
        sample_b_path: Path,
        sample_b_sha256: str,
    ) -> BinaryDiffResult:
        return BinaryDiffResult(
            sample_a=sample_a_sha256,
            sample_b=sample_b_sha256,
            backend=self.name,
        )


def test_static_package_exports_crypto_scanner() -> None:
    assert CryptoConstantHit is not None
    assert callable(scan_crypto_bytes)
    assert callable(scan_crypto_constants)


def test_build_static_triage_populates_empty_crypto_constants_when_absent(tmp_path: Path) -> None:
    sample_path = tmp_path / "benign.bin"
    raw = b"hello world benign payload without any cipher tables\x00" * 4
    sample_path.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    sample = SampleRecord(
        sha256=sha,
        filename=sample_path.name,
        size=len(raw),
        stored_path=str(sample_path),
    )
    metadata = BinaryMetadata(file_format="raw")

    report = build_static_triage(sample, sample_path, metadata)
    assert report.metadata.extra["crypto_constants"] == []
    assert not any(f.kind == "crypto_constant" for f in report.findings)


def test_unit_crypto_anchors_with_fake_backend(tmp_path: Path) -> None:
    payload = b"\x00" * 64 + AES_SBOX + b"\x00" * 32 + CHACHA20_SIGMA + b"\x00" * 32
    sample_path = tmp_path / "fake_crypto.bin"
    sample_path.write_bytes(payload)
    sha = hashlib.sha256(payload).hexdigest()
    sbox_offset = payload.index(AES_SBOX)
    chacha_offset = payload.index(CHACHA20_SIGMA)

    functions = [
        FunctionInfo(address=0x401000, name="main", size=128, callees_count=5),
        FunctionInfo(address=0x401100, name="encrypt_payload", size=96, callers_count=1, callees_count=1),
        FunctionInfo(address=0x401200, name="aes_sub_bytes", size=112, callers_count=1, callees_count=0),
        FunctionInfo(address=0x401300, name="stream_init", size=96, callers_count=1, callees_count=0),
        FunctionInfo(address=0x401400, name="win_crypt_wrapper", size=80, callers_count=1, callees_count=1),
        FunctionInfo(address=0x402000, name="decoy_1", size=100, callers_count=1, callees_count=2),
        FunctionInfo(address=0x402100, name="decoy_2", size=100, callers_count=1, callees_count=1),
        FunctionInfo(address=0x402200, name="decoy_3", size=100, callers_count=1, callees_count=0),
        FunctionInfo(address=0x409000, name="sym.imp.CryptEncrypt", size=12, is_import=True, callers_count=1),
        FunctionInfo(address=0x409020, name="sym.imp.puts", size=12, is_import=True, callers_count=1),
    ]
    edges = [
        (0x401000, 0x401100),
        (0x401100, 0x401200),
        (0x401000, 0x401300),
        (0x401000, 0x401400),
        (0x401400, 0x409000),
        (0x401000, 0x402000),
        (0x402000, 0x402100),
        (0x402100, 0x402200),
        (0x402000, 0x409020),
    ]
    backend = FakeDecompilerBackend(
        functions,
        edges,
        data_xrefs={
            sbox_offset: [0x401200],
            chacha_offset: [0x401300],
        },
    )

    # All crypto anchors: both constant xrefs and crypto-category import callers.
    all_anchors = find_crypto_anchor_functions(backend, sample_path, sha, functions)
    assert set(all_anchors) == {0x401200, 0x401300, 0x401400}

    # Algorithm filter narrows to AES only.
    aes_only = find_crypto_anchor_functions(
        backend,
        sample_path,
        sha,
        functions,
        algorithms=["aes"],
    )
    assert aes_only == [0x401200]

    # Slice with crypto_anchors=True prioritizes Entry -> Crypto paths and excludes decoys.
    result = slice_call_graph(
        backend,
        sample_path,
        sha,
        crypto_anchors=True,
        max_functions=5,
        max_depth=4,
        include_decompile=False,
    )
    selected_names = {f.name for f in result.selected_functions}
    assert {"main", "encrypt_payload", "aes_sub_bytes"} <= selected_names
    assert not any(name.startswith("decoy_") for name in selected_names)
    assert ["main", "encrypt_payload", "aes_sub_bytes"] in result.paths
    assert backend.decompile_calls == 0

    # Slice with api_anchors=["crypto"] automatically triggers crypto anchor resolution.
    via_api = slice_call_graph(
        backend,
        sample_path,
        sha,
        api_anchors=["crypto"],
        max_functions=5,
        max_depth=4,
        include_decompile=False,
    )
    via_api_names = {f.name for f in via_api.selected_functions}
    assert {"main", "encrypt_payload", "aes_sub_bytes"} <= via_api_names
    assert not any(name.startswith("decoy_") for name in via_api_names)
    assert ["main", "encrypt_payload", "aes_sub_bytes"] in via_api.paths


@pytest.fixture(scope="module")
def compiled_aes_binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available")

    sbox_c = ", ".join(f"0x{b:02x}" for b in AES_SBOX)
    out_dir = tmp_path_factory.mktemp("aes_slicing_bin")
    src = out_dir / "aes_slicing_sample.c"
    src.write_text(
        f"""\
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

static const uint8_t AES_SBOX[256] = {{ {sbox_c} }};

__attribute__((noinline, used))
static uint8_t aes_sub_bytes(uint8_t *buf, size_t len) {{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) {{
        buf[i] = AES_SBOX[buf[i]];
        acc ^= buf[i];
    }}
    return acc;
}}

__attribute__((noinline, used))
static uint8_t encrypt_payload(uint8_t *buf, size_t len, uint8_t key) {{
    for (size_t i = 0; i < len; ++i) {{
        buf[i] ^= key;
    }}
    return aes_sub_bytes(buf, len);
}}

__attribute__((noinline, used))
static int decoy_1(int x) {{
    return (x * 3) + 7;
}}

__attribute__((noinline, used))
static int decoy_2(int x) {{
    return decoy_1(x) ^ 0x55;
}}

__attribute__((noinline, used))
static int decoy_3(int x) {{
    return decoy_2(x) - 11;
}}

int main(int argc, char **argv) {{
    uint8_t block[16];
    for (size_t i = 0; i < sizeof(block); ++i) {{
        block[i] = (uint8_t)((argc + (int)i) & 0xff);
    }}
    if (argc == 42) {{
        printf("decoy=%d\\n", decoy_3(argc));
        return 0;
    }}
    if (argc == 43) {{
        printf("decoy1=%d\\n", decoy_1(argc));
        return 0;
    }}
    if (argc == 44) {{
        printf("decoy2=%d\\n", decoy_2(argc));
        return 0;
    }}
    uint8_t tag = encrypt_payload(block, sizeof(block), (uint8_t)(argc & 0xff));
    printf("tag=%02x arg=%s\\n", tag, argv[0]);
    return 0;
}}
""",
        encoding="utf-8",
    )
    out_bin = out_dir / "aes_slicing_sample"
    subprocess.run([cc, "-O1", "-o", str(out_bin), str(src)], check=True)
    return out_bin


def _require_rizin() -> RizinBackend:
    backend = RizinBackend(RikuneConfig())
    if not backend.is_available():
        pytest.skip("rizin binary not available on this host")
    return backend


def test_e2e_static_triage_detects_aes_constant(compiled_aes_binary: Path) -> None:
    raw = compiled_aes_binary.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    metadata = parse_binary_metadata(compiled_aes_binary)
    sample = SampleRecord(
        sha256=sha,
        filename=compiled_aes_binary.name,
        size=len(raw),
        file_format=metadata.file_format,
        arch=metadata.arch,
        bits=metadata.bits,
        endianness=metadata.endianness,
        stored_path=str(compiled_aes_binary),
    )

    report = build_static_triage(sample, compiled_aes_binary, metadata)

    crypto_constants = report.metadata.extra.get("crypto_constants")
    assert isinstance(crypto_constants, list)
    assert any(
        entry.get("algorithm") == "aes" and entry.get("signature") == "aes_sbox"
        for entry in crypto_constants
    ), crypto_constants

    aes_findings = [
        f
        for f in report.findings
        if f.kind == "crypto_constant" and f.evidence.get("algorithm") == "aes"
    ]
    assert len(aes_findings) == 1
    assert aes_findings[0].severity == "medium"
    assert aes_findings[0].evidence.get("category") == "symmetric_cipher"
    assert "aes_sbox" in aes_findings[0].evidence.get("signatures", [])


def test_e2e_crypto_anchor_slicing_on_compiled_aes_binary(compiled_aes_binary: Path) -> None:
    backend = _require_rizin()
    sha = hashlib.sha256(compiled_aes_binary.read_bytes()).hexdigest()
    metadata = parse_binary_metadata(compiled_aes_binary)
    fns = backend.list_functions(compiled_aes_binary, sha)
    by_addr = {f.address: f for f in fns}

    anchor_addrs = find_crypto_anchor_functions(
        backend,
        compiled_aes_binary,
        sha,
        fns,
        metadata=metadata,
        algorithms=["aes"],
    )
    anchor_names = [by_addr[a].name for a in anchor_addrs if a in by_addr]
    assert any("aes_sub_bytes" in name for name in anchor_names), anchor_names

    entry_names = {"entry0", "main", "sym._main", "_main", "sym.main"}

    for label, kwargs in (
        ("api_anchors=['crypto']", {"api_anchors": ["crypto"]}),
        ("crypto_anchors=True", {"crypto_anchors": True}),
    ):
        result = slice_call_graph(
            backend,
            compiled_aes_binary,
            sha,
            max_functions=5,
            max_depth=4,
            include_decompile=False,
            **kwargs,
        )
        selected_names = [f.name for f in result.selected_functions]
        assert any("aes_sub_bytes" in name for name in selected_names), (label, selected_names)
        assert any("encrypt_payload" in name for name in selected_names), (label, selected_names)
        assert any(name in entry_names for name in selected_names), (label, selected_names)
        assert not any("decoy_" in name for name in selected_names), (label, selected_names)
        assert any(
            p[0] in entry_names
            and "aes_sub_bytes" in p[-1]
            and any("encrypt_payload" in step for step in p)
            for p in result.paths
        ), f"Expected entry -> encrypt_payload -> aes_sub_bytes path for {label}, got {result.paths}"
