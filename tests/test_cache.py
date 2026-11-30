"""Unit and integration tests for SQLite backend caching in Rizin and Ghidra backends."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from rikune.backends.ghidra import GhidraBackend
from rikune.backends.rizin import RizinBackend
from rikune.config import RikuneConfig
from rikune.core.models import SampleRecord
from rikune.core.store import SQLiteStore


def _make_store(tmp_path: Path) -> SQLiteStore:
    return SQLiteStore(tmp_path / "rikune.db")


def test_store_cache_crud_and_clear(tmp_path: Path) -> None:
    store = _make_store(tmp_path)
    try:
        assert store.get_cached("sha_a", "rizin", "raw_functions") is None

        store.set_cached("sha_a", "rizin", "raw_functions", [{"name": "main", "offset": 4096}])
        store.set_cached("sha_a", "rizin", "decompile", {"pseudocode": "int main() {}"}, target="0x1000")
        store.set_cached("sha_a", "ghidra", "list_functions", [])
        store.set_cached("sha_b", "rizin", "raw_functions", [{"name": "other", "offset": 8192}])

        assert store.get_cached("sha_a", "rizin", "raw_functions") == [
            {"name": "main", "offset": 4096}
        ]
        assert store.get_cached("sha_a", "rizin", "decompile", target="0x1000") == {
            "pseudocode": "int main() {}"
        }
        assert store.get_cached("sha_a", "rizin", "decompile", target="0x2000") is None
        assert store.get_cached("sha_a", "ghidra", "list_functions") == []

        # Upsert overwrites existing key.
        store.set_cached("sha_a", "rizin", "decompile", {"pseudocode": "updated"}, target="0x1000")
        assert store.get_cached("sha_a", "rizin", "decompile", target="0x1000") == {
            "pseudocode": "updated"
        }

        # Sample-scoped clear removes only matching sample rows.
        removed_a = store.clear_cache("sha_a")
        assert removed_a == 3
        assert store.get_cached("sha_a", "rizin", "raw_functions") is None
        assert store.get_cached("sha_b", "rizin", "raw_functions") == [
            {"name": "other", "offset": 8192}
        ]

        # Global clear removes all remaining cache rows.
        removed_all = store.clear_cache()
        assert removed_all == 1
        assert store.get_cached("sha_b", "rizin", "raw_functions") is None
        assert store.clear_cache() == 0
    finally:
        store.close()


def test_store_delete_sample_cascades_backend_cache(tmp_path: Path) -> None:
    store = _make_store(tmp_path)
    try:
        s1 = store.upsert_sample(
            SampleRecord(
                sha256="a" * 64,
                filename="one.bin",
                size=16,
                stored_path=str(tmp_path / "one.bin"),
            )
        )
        s2 = store.upsert_sample(
            SampleRecord(
                sha256="b" * 64,
                filename="two.bin",
                size=16,
                stored_path=str(tmp_path / "two.bin"),
            )
        )

        store.set_cached(s1.sha256, "rizin", "raw_functions", [{"offset": 0x1000, "name": "main"}])
        store.set_cached(s1.sha256, "ghidra", "cfg", {"blocks": []}, target="0x1000")
        store.set_cached(s2.sha256, "rizin", "raw_functions", [{"offset": 0x2000, "name": "sub"}])

        assert store.delete_sample(s1.sha256) is True
        assert store.get_cached(s1.sha256, "rizin", "raw_functions") is None
        assert store.get_cached(s1.sha256, "ghidra", "cfg", target="0x1000") is None
        assert store.get_cached(s2.sha256, "rizin", "raw_functions") == [
            {"offset": 0x2000, "name": "sub"}
        ]
    finally:
        store.close()


def test_rizin_backend_cache_across_instances_and_without_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = RikuneConfig(home=tmp_path / "home")
    store = _make_store(tmp_path)
    sample_path = tmp_path / "sample.bin"
    sample_path.write_bytes(b"\x7fELF" + b"\x00" * 32)
    sha256 = "c" * 64

    fake_aflj = json.dumps(
        [
            {
                "offset": 0x1000,
                "name": "sym._main",
                "size": 64,
                "calltype": "amd64",
                "signature": "int main(int argc, char **argv)",
                "codexrefs": [],
                "callrefs": [{"addr": 0x1080, "type": "CALL"}],
            },
            {
                "offset": 0x1080,
                "name": "sym._helper",
                "size": 32,
                "codexrefs": [{"addr": 0x1010, "type": "CALL"}],
                "callrefs": [],
            },
        ]
    )
    fake_pdg = "int main(int argc, char **argv) {\n    return helper();\n}\n"
    fake_pdf = "0x00001000 push rbp\n0x00001001 call sym._helper\n0x00001006 ret\n"
    fake_agj = json.dumps(
        [
            {
                "blocks": [
                    {
                        "offset": 0x1000,
                        "size": 16,
                        "ops": [{"opcode": "push rbp"}, {"opcode": "call sym._helper"}],
                        "jump": 0x1010,
                    },
                    {
                        "offset": 0x1010,
                        "size": 4,
                        "ops": [{"opcode": "ret"}],
                    },
                ]
            }
        ]
    )

    calls: list[str] = []

    def fake_run(path: Path, commands: str, *, timeout: int | None = None) -> str:
        calls.append(commands)
        if "aflj" in commands:
            return fake_aflj
        if "pdg" in commands:
            return fake_pdg
        if "pdf" in commands:
            return fake_pdf
        if "agj" in commands:
            return fake_agj
        raise AssertionError(f"Unexpected rizin command: {commands}")

    try:
        # Instance 1 populates the SQLite backend_cache.
        rz1 = RizinBackend(cfg, store=store)
        monkeypatch.setattr(rz1, "_run", fake_run)

        fns1 = rz1.list_functions(sample_path, sha256)
        dec1 = rz1.decompile(sample_path, sha256, "main", include_disasm=False)
        dec1_dis = rz1.decompile(sample_path, sha256, "main", include_disasm=True)
        cfg1 = rz1.cfg(sample_path, sha256, "main")

        assert len(fns1) == 2
        assert dec1.address == 0x1000
        assert dec1.disassembly is None
        assert dec1_dis.disassembly == fake_pdf.strip()
        assert len(cfg1.blocks) == 2
        assert len(calls) > 0

        # Instance 2 shares the same SQLiteStore; _run must NOT be called.
        rz2 = RizinBackend(cfg, store=store)

        def fail_run(path: Path, commands: str, *, timeout: int | None = None) -> str:
            raise AssertionError(f"rizin subprocess invoked unexpectedly: {commands}")

        monkeypatch.setattr(rz2, "_run", fail_run)

        fns2 = rz2.list_functions(sample_path, sha256)
        dec2 = rz2.decompile(sample_path, sha256, "main", include_disasm=False)
        dec2_by_hex = rz2.decompile(sample_path, sha256, "0x1000", include_disasm=False)
        dec2_dis = rz2.decompile(sample_path, sha256, "0x1000", include_disasm=True)
        xrefs2 = rz2.xrefs(sample_path, sha256, "main")
        cfg2 = rz2.cfg(sample_path, sha256, "main")

        assert fns2 == fns1
        assert dec2 == dec1
        assert dec2_by_hex == dec1
        assert dec2_dis == dec1_dis
        assert cfg2 == cfg1
        assert len(xrefs2["callees"]) == 1
        assert xrefs2["callees"][0].to_addr == 0x1080

        # Backward compatibility: RizinBackend with store=None still works cleanly.
        rz_no_store = RizinBackend(cfg)
        monkeypatch.setattr(rz_no_store, "_run", fake_run)
        assert len(rz_no_store.list_functions(sample_path, sha256)) == 2
        assert rz_no_store.decompile(sample_path, sha256, "main").address == 0x1000
        assert len(rz_no_store.cfg(sample_path, sha256, "main").blocks) == 2
    finally:
        store.close()


def test_rizin_backend_real_binary_cache_hit_across_instances(
    compiled_crackme: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = RikuneConfig(home=tmp_path / "home")
    if not cfg.rizin_bin:
        pytest.skip("rizin not installed on host")

    store = _make_store(tmp_path)
    sha256 = hashlib.sha256(compiled_crackme.read_bytes()).hexdigest()
    try:
        rz1 = RizinBackend(cfg, store=store)
        fns1 = rz1.list_functions(compiled_crackme, sha256)
        assert len(fns1) > 0
        target_fn = next((f for f in fns1 if not f.is_import and f.size > 0), fns1[0])
        dec1 = rz1.decompile(compiled_crackme, sha256, hex(target_fn.address))

        rz2 = RizinBackend(cfg, store=store)

        def fail_run(path: Path, commands: str, *, timeout: int | None = None) -> str:
            raise AssertionError(f"rizin subprocess invoked unexpectedly: {commands}")

        monkeypatch.setattr(rz2, "_run", fail_run)

        fns2 = rz2.list_functions(compiled_crackme, sha256)
        dec2 = rz2.decompile(compiled_crackme, sha256, hex(target_fn.address))

        assert fns2 == fns1
        assert dec2 == dec1
    finally:
        store.close()


def test_ghidra_backend_cache_across_instances_and_without_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = RikuneConfig(home=tmp_path / "home")
    store = _make_store(tmp_path)
    sample_path = tmp_path / "sample.bin"
    sample_path.write_bytes(b"MZ" + b"\x00" * 32)
    sha256 = "d" * 64

    script_calls: list[tuple[str, list[str] | None]] = []

    def fake_run_script(
        path: Path,
        sample_hash: str,
        script_name: str,
        script_args: list[str] | None = None,
    ) -> dict[str, Any]:
        script_calls.append((script_name, script_args))
        if script_name == "ExtractFunctions.java":
            return {
                "functions": [
                    {
                        "address": "0x401000",
                        "name": "main",
                        "size": 80,
                        "calling_convention": "__cdecl",
                        "signature": "int main(void)",
                        "callers": [],
                        "callees": [{"address": "0x401100", "name": "verify"}],
                        "is_external": False,
                        "is_thunk": False,
                    }
                ]
            }
        if script_name == "DecompileFunction.java":
            return {
                "address": "0x401000",
                "name": "main",
                "signature": "int main(void)",
                "pseudocode": "int main(void) { return verify(); }",
                "disassembly": "0x401000: call verify\n0x401005: ret",
                "callers": [],
                "callees": [{"address": "0x401100", "name": "verify"}],
            }
        if script_name == "AnalyzeCrossReferences.java":
            return {
                "address": "0x401000",
                "inbound": [{"address": "0x400f00", "name": "_start", "type": "CALL"}],
                "outbound": [{"address": "0x401100", "name": "verify", "type": "CALL"}],
            }
        if script_name == "ExtractCFG.java":
            return {
                "address": "0x401000",
                "name": "main",
                "blocks": [
                    {
                        "address": "0x401000",
                        "size": 12,
                        "instructions": ["call verify", "ret"],
                    }
                ],
            }
        raise AssertionError(f"Unexpected Ghidra script: {script_name}")

    try:
        gh1 = GhidraBackend(cfg, store=store)
        monkeypatch.setattr(gh1, "_run_script", fake_run_script)

        fns1 = gh1.list_functions(sample_path, sha256)
        dec1 = gh1.decompile(sample_path, sha256, "0x401000", include_disasm=False)
        dec1_dis = gh1.decompile(sample_path, sha256, "0x401000", include_disasm=True)
        xrefs1 = gh1.xrefs(sample_path, sha256, "0x401000")
        cfg1 = gh1.cfg(sample_path, sha256, "0x401000")

        assert len(fns1) == 1
        assert dec1.disassembly is None
        assert dec1_dis.disassembly == "0x401000: call verify\n0x401005: ret"
        assert len(xrefs1["callers"]) == 1
        assert len(xrefs1["callees"]) == 1
        assert len(cfg1.blocks) == 1
        assert len(script_calls) == 5

        # Fresh GhidraBackend instance with same SQLiteStore: _run_script must NOT be invoked.
        gh2 = GhidraBackend(cfg, store=store)

        def fail_run_script(
            path: Path,
            sample_hash: str,
            script_name: str,
            script_args: list[str] | None = None,
        ) -> dict[str, Any]:
            raise AssertionError(f"Ghidra script invoked unexpectedly: {script_name}")

        monkeypatch.setattr(gh2, "_run_script", fail_run_script)

        assert gh2.list_functions(sample_path, sha256) == fns1
        assert gh2.decompile(sample_path, sha256, "0X401000", include_disasm=False) == dec1
        assert gh2.decompile(sample_path, sha256, "0x401000", include_disasm=True) == dec1_dis
        assert gh2.xrefs(sample_path, sha256, "0X401000") == xrefs1
        assert gh2.cfg(sample_path, sha256, "0x401000") == cfg1

        # Backward compatibility: GhidraBackend with store=None still works cleanly.
        gh_no_store = GhidraBackend(cfg)
        monkeypatch.setattr(gh_no_store, "_run_script", fake_run_script)
        assert gh_no_store.list_functions(sample_path, sha256) == fns1
        assert gh_no_store.decompile(sample_path, sha256, "0x401000") == dec1
        assert gh_no_store.xrefs(sample_path, sha256, "0x401000") == xrefs1
        assert gh_no_store.cfg(sample_path, sha256, "0x401000") == cfg1
    finally:
        store.close()
