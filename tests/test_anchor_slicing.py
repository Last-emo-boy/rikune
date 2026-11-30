"""Unit and E2E tests for API/string anchor slicing and shortest Entry-to-Sink paths."""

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
    CfgResult,
    DecompileResult,
    FunctionInfo,
    XrefEntry,
)
from rikune.graph.slicer import (
    find_api_anchor_functions,
    find_string_anchor_functions,
    slice_call_graph,
)


class FakeDecompilerBackend:
    """In-memory DecompilerBackend for deterministic call-graph and anchor slicing unit tests."""

    name = "fake"

    def __init__(
        self,
        functions: list[FunctionInfo],
        edges: list[tuple[int, int]],
        *,
        data_xrefs: dict[int, list[int]] | None = None,
        disasm_map: dict[int, str] | None = None,
        decompile_map: dict[int, str] | None = None,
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

        self._disasm_map = disasm_map or {}
        self._decompile_map = decompile_map or {}
        self.disasm_calls: int = 0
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
        self.disasm_calls += 1
        addr = self._parse_addr(target)
        return self._disasm_map.get(addr, "")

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
        code = self._decompile_map.get(addr, f"void {fn.name}(void) {{}}")
        return DecompileResult(
            backend=self.name,
            address=addr,
            name=fn.name,
            pseudocode=code,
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


def _build_fake_fixture(tmp_path: Path) -> tuple[FakeDecompilerBackend, Path, str]:
    payload = b"\x00" * 64 + b"SECRET_C2_HOST_ALPHA\x00" + b"\x00" * 32 + b"BENIGN_BANNER\x00"
    sample_path = tmp_path / "fake_sample.bin"
    sample_path.write_bytes(payload)
    sha = hashlib.sha256(payload).hexdigest()
    c2_offset = payload.index(b"SECRET_C2_HOST_ALPHA")

    functions = [
        FunctionInfo(address=0x401000, name="main", size=120, callees_count=5),
        FunctionInfo(address=0x401100, name="short_dispatch", size=80, callers_count=1, callees_count=1),
        FunctionInfo(address=0x401150, name="long_step_a", size=80, callers_count=1, callees_count=1),
        FunctionInfo(address=0x401180, name="long_step_b", size=80, callers_count=1, callees_count=1),
        FunctionInfo(address=0x401200, name="inject_payload", size=160, callers_count=2, callees_count=1),
        FunctionInfo(address=0x401300, name="beacon_loop", size=96, callers_count=1, callees_count=1),
        FunctionInfo(address=0x401350, name="send_c2_marker", size=112, callers_count=1, callees_count=0),
        FunctionInfo(address=0x402000, name="decoy_1", size=100, callers_count=1, callees_count=2),
        FunctionInfo(address=0x402100, name="decoy_2", size=100, callers_count=1, callees_count=1),
        FunctionInfo(address=0x402200, name="decoy_3", size=100, callers_count=1, callees_count=1),
        FunctionInfo(address=0x402300, name="decoy_4", size=100, callers_count=1, callees_count=0),
        FunctionInfo(address=0x409000, name="sym.imp.VirtualAlloc", size=12, is_import=True, callers_count=1),
        FunctionInfo(address=0x409020, name="sym.imp.puts", size=12, is_import=True, callers_count=1),
    ]
    edges = [
        # Two paths from main -> inject_payload (2 hops vs 3 hops)
        (0x401000, 0x401100),
        (0x401100, 0x401200),
        (0x401000, 0x401150),
        (0x401150, 0x401180),
        (0x401180, 0x401200),
        (0x401200, 0x409000),
        # String anchor path: main -> beacon_loop -> send_c2_marker
        (0x401000, 0x401300),
        (0x401300, 0x401350),
        # Unrelated decoy branch hanging off main
        (0x401000, 0x402000),
        (0x402000, 0x402100),
        (0x402100, 0x402200),
        (0x402200, 0x402300),
        (0x402000, 0x409020),
    ]
    backend = FakeDecompilerBackend(
        functions,
        edges,
        data_xrefs={c2_offset: [0x401350]},
    )
    return backend, sample_path, sha


def test_api_anchors_and_suspicious_keyword_extract_shortest_path_excluding_decoys(
    tmp_path: Path,
) -> None:
    backend, sample_path, sha = _build_fake_fixture(tmp_path)

    # Helper finds only the caller of the suspicious API, ignoring benign puts/decoy_1.
    suspicious_callers = find_api_anchor_functions(backend, sample_path, sha, ["suspicious"])
    assert [f.name for f in suspicious_callers] == ["inject_payload"]

    direct_callers = find_api_anchor_functions(backend, sample_path, sha, ["VirtualAlloc"])
    assert [f.name for f in direct_callers] == ["inject_payload"]

    # Bounded slice with api_anchors=["suspicious"] excludes all decoys and extracts shortest path.
    result = slice_call_graph(
        backend,
        sample_path,
        sha,
        api_anchors=["suspicious"],
        max_functions=5,
        max_depth=4,
        include_decompile=False,
    )

    selected_names = {f.name for f in result.selected_functions}
    assert "main" in selected_names
    assert "short_dispatch" in selected_names
    assert "inject_payload" in selected_names
    assert not any(name.startswith("decoy_") for name in selected_names)
    assert result.paths[0] == ["main", "short_dispatch", "inject_payload"]
    assert backend.decompile_calls == 0


def test_string_anchors_extract_shortest_path_and_exclude_decoys(tmp_path: Path) -> None:
    backend, sample_path, sha = _build_fake_fixture(tmp_path)

    string_fns = find_string_anchor_functions(backend, sample_path, sha, ["SECRET_C2_HOST"])
    assert [f.name for f in string_fns] == ["send_c2_marker"]
    assert backend.decompile_calls == 0

    result = slice_call_graph(
        backend,
        sample_path,
        sha,
        string_anchors=["SECRET_C2_HOST"],
        max_functions=4,
        max_depth=4,
        include_decompile=False,
    )

    selected_names = {f.name for f in result.selected_functions}
    assert selected_names == {"main", "beacon_loop", "send_c2_marker"}
    assert not any(name.startswith("decoy_") for name in selected_names)
    assert result.paths[0] == ["main", "beacon_loop", "send_c2_marker"]
    assert backend.decompile_calls == 0


def test_string_anchor_fallback_inspection_is_strictly_bounded(tmp_path: Path) -> None:
    sample_path = tmp_path / "fallback.bin"
    sample_path.write_bytes(b"FALLBACK_MARKER_XYZ\x00")
    sha = hashlib.sha256(sample_path.read_bytes()).hexdigest()

    functions = [
        FunctionInfo(address=0x401000 + i * 0x40, name=f"sub_{i}", size=64)
        for i in range(40)
    ]
    # Place marker in function #3 (inside bounded candidate window) with no data xrefs.
    backend = FakeDecompilerBackend(
        functions,
        [],
        disasm_map={0x401000 + 3 * 0x40: 'lea rdi, [rip + 0x10] ; "FALLBACK_MARKER_XYZ"'},
    )

    matched = find_string_anchor_functions(
        backend,
        sample_path,
        sha,
        ["FALLBACK_MARKER_XYZ"],
        max_candidates_to_inspect=8,
    )
    assert [f.name for f in matched] == ["sub_3"]
    assert backend.disasm_calls <= 8
    assert backend.decompile_calls == 0


def test_slice_call_graph_remains_backward_compatible_without_anchors(tmp_path: Path) -> None:
    backend, sample_path, sha = _build_fake_fixture(tmp_path)
    result = slice_call_graph(
        backend,
        sample_path,
        sha,
        seed_targets=["main"],
        max_functions=4,
        max_depth=2,
        include_decompile=False,
    )
    assert "main" in {f.name for f in result.selected_functions}
    assert len(result.selected_functions) <= 4
    assert result.backend == "fake"


def _require_rizin() -> RizinBackend:
    backend = RizinBackend(RikuneConfig())
    if not backend.is_available():
        pytest.skip("rizin binary not available on this host")
    return backend


def test_e2e_crackme_api_anchor_fwrite(compiled_crackme: Path) -> None:
    backend = _require_rizin()
    sha = hashlib.sha256(compiled_crackme.read_bytes()).hexdigest()

    result = slice_call_graph(
        backend,
        compiled_crackme,
        sha,
        api_anchors=["fwrite"],
        max_functions=8,
        max_depth=3,
        include_decompile=False,
    )

    selected_names = [f.name for f in result.selected_functions]
    assert any("emit_encoded" in name for name in selected_names), selected_names
    assert any(name in ("entry0", "main", "sym._main", "_main") for name in selected_names), (
        selected_names
    )
    assert any(
        p[0] in ("entry0", "main", "sym._main", "_main") and "emit_encoded" in p[-1]
        for p in result.paths
    ), f"Expected entry -> emit_encoded path, got {result.paths}"


def test_e2e_crackme_api_anchor_strlen(compiled_crackme: Path) -> None:
    backend = _require_rizin()
    sha = hashlib.sha256(compiled_crackme.read_bytes()).hexdigest()

    anchor_fns = find_api_anchor_functions(backend, compiled_crackme, sha, ["strlen"])
    assert any("gate_shape" in f.name for f in anchor_fns), [f.name for f in anchor_fns]

    result = slice_call_graph(
        backend,
        compiled_crackme,
        sha,
        api_anchors=["strlen"],
        max_functions=8,
        max_depth=3,
        include_decompile=False,
    )
    selected_names = [f.name for f in result.selected_functions]
    assert any("gate_shape" in name for name in selected_names), selected_names


def test_e2e_string_anchor_on_compiled_binary(tmp_path: Path) -> None:
    backend = _require_rizin()
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available")

    src = tmp_path / "string_anchor_sample.c"
    src.write_text(
        """
#include <stdio.h>

__attribute__((noinline))
static void emit_secret_beacon(void) {
    puts("SECRET_C2_MARKER_9911");
}

__attribute__((noinline, used))
static void unrelated_decoy(void) {
    puts("harmless_decoy_string_0000");
}

int main(int argc, char **argv) {
    if (argc > 1) {
        emit_secret_beacon();
    }
    return 0;
}
""",
        encoding="utf-8",
    )
    out_bin = tmp_path / "string_anchor_sample"
    subprocess.run([cc, "-O1", "-o", str(out_bin), str(src)], check=True)
    sha = hashlib.sha256(out_bin.read_bytes()).hexdigest()

    matched = find_string_anchor_functions(backend, out_bin, sha, ["SECRET_C2_MARKER"])
    assert any("emit_secret_beacon" in f.name for f in matched), [f.name for f in matched]

    result = slice_call_graph(
        backend,
        out_bin,
        sha,
        string_anchors=["SECRET_C2_MARKER"],
        max_functions=6,
        max_depth=3,
        include_decompile=False,
    )
    selected_names = [f.name for f in result.selected_functions]
    assert any("emit_secret_beacon" in name for name in selected_names), selected_names
    assert any(name in ("entry0", "main", "sym._main", "_main") for name in selected_names), (
        selected_names
    )
    assert not any("unrelated_decoy" in name for name in selected_names), selected_names
    assert any(
        p[0] in ("entry0", "main", "sym._main", "_main") and "emit_secret_beacon" in p[-1]
        for p in result.paths
    ), f"Expected entry -> emit_secret_beacon path, got {result.paths}"
