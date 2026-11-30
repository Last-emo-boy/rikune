"""End-to-end integration tests for IDA Pro and Ghidra companion HTTP bridges.

Wires both ``bridges/ida_rikune_bridge.py`` and ``bridges/ghidra_rikune_bridge.py``
directly to the real ``ExternalBridgeBackend`` over loopback HTTP on port 0.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from rikune.backends.bridge import ExternalBridgeBackend
from rikune.core.models import AnnotationRecord

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGES_DIR = REPO_ROOT / "bridges"
IDA_BRIDGE_PATH = BRIDGES_DIR / "ida_rikune_bridge.py"
GHIDRA_BRIDGE_PATH = BRIDGES_DIR / "ghidra_rikune_bridge.py"

SAMPLE_SHA = "c" * 64


def _load_bridge_module(path: Path, module_name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


@dataclass
class FakeIDEAdapter:
    """In-memory fake IDE database implementing the bridge adapter contract."""

    backend_tag: str
    version_str: str
    functions: dict[int, dict[str, Any]] = field(default_factory=dict)
    renames: dict[int, str] = field(default_factory=dict)
    comments: dict[int, list[str]] = field(default_factory=dict)
    decoded_values: dict[int, list[str]] = field(default_factory=dict)
    tags: dict[int, list[str]] = field(default_factory=dict)
    types: dict[int, str] = field(default_factory=dict)
    applied_records: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.functions:
            self.functions = {
                0x401000: {
                    "address": "0x401000",
                    "name": "main",
                    "size": 96,
                    "calling_convention": "amd64",
                    "signature": "int main(int argc, char **argv)",
                    "callers_count": 1,
                    "callees_count": 2,
                    "is_import": False,
                    "is_thunk": False,
                    "pseudocode": "int main(int argc, char **argv) {\n  return decrypt_cfg(argv[1]);\n}",
                    "disassembly": (
                        "0x401000: push rbp\n"
                        "0x401001: mov rbp, rsp\n"
                        "0x401004: call decrypt_cfg\n"
                        "0x401009: ret"
                    ),
                    "callers": [{"address": "0x400f00", "name": "_start", "type": "call"}],
                    "callees": [
                        {"address": "0x401100", "name": "decrypt_cfg", "type": "call"},
                        {"address": "0x400800", "name": "puts", "type": "call"},
                    ],
                    "blocks": [
                        {
                            "address": "0x401000",
                            "size": 16,
                            "instructions": ["push rbp", "cmp edi, 1", "jz 0x401020"],
                            "jump_target": "0x401020",
                            "fail_target": "0x401010",
                        },
                        {
                            "address": "0x401010",
                            "size": 12,
                            "instructions": ["call decrypt_cfg", "ret"],
                            "jump_target": None,
                            "fail_target": None,
                        },
                    ],
                },
                0x401100: {
                    "address": "0x401100",
                    "name": "decrypt_cfg",
                    "size": 64,
                    "calling_convention": "amd64",
                    "signature": "int decrypt_cfg(char *buf)",
                    "callers_count": 1,
                    "callees_count": 0,
                    "is_import": False,
                    "is_thunk": False,
                    "pseudocode": "int decrypt_cfg(char *buf) { return buf[0] ^ 0x42; }",
                    "disassembly": "0x401100: xor byte ptr [rdi], 0x42\n0x401103: ret",
                    "callers": [{"address": "0x401000", "name": "main", "type": "call"}],
                    "callees": [],
                    "blocks": [
                        {
                            "address": "0x401100",
                            "size": 4,
                            "instructions": ["xor byte ptr [rdi], 0x42", "ret"],
                            "jump_target": None,
                            "fail_target": None,
                        }
                    ],
                },
                0x400800: {
                    "address": "0x400800",
                    "name": "puts",
                    "size": 16,
                    "calling_convention": "amd64",
                    "signature": "int puts(const char *s)",
                    "callers_count": 1,
                    "callees_count": 0,
                    "is_import": True,
                    "is_thunk": True,
                    "pseudocode": "int puts(const char *s);",
                    "disassembly": "0x400800: jmp qword ptr [rip + 0x2000]",
                    "callers": [{"address": "0x401000", "name": "main", "type": "call"}],
                    "callees": [],
                    "blocks": [],
                },
            }

    def version(self) -> str:
        return self.version_str

    def _lookup(self, target: str) -> dict[str, Any]:
        cleaned = target.strip()
        try:
            addr = int(cleaned, 16) if cleaned.lower().startswith("0x") else int(cleaned, 0)
            if addr in self.functions:
                return self.functions[addr]
        except ValueError:
            pass
        for fn in self.functions.values():
            if fn["name"] == cleaned:
                return fn
        raise LookupError(f"Function not found: {target}")

    def list_functions(self) -> list[dict[str, Any]]:
        return [
            {
                "address": fn["address"],
                "name": fn["name"],
                "size": fn["size"],
                "calling_convention": fn["calling_convention"],
                "signature": fn["signature"],
                "callers_count": fn["callers_count"],
                "callees_count": fn["callees_count"],
                "is_import": fn["is_import"],
                "is_thunk": fn["is_thunk"],
            }
            for fn in self.functions.values()
        ]

    def decompile(self, target: str, *, include_disasm: bool = False) -> dict[str, Any]:
        fn = self._lookup(target)
        return {
            "address": fn["address"],
            "name": fn["name"],
            "signature": fn["signature"],
            "pseudocode": fn["pseudocode"],
            "disassembly": fn["disassembly"] if include_disasm else None,
            "callers": fn["callers"],
            "callees": fn["callees"],
        }

    def disassemble(self, target: str) -> dict[str, Any]:
        fn = self._lookup(target)
        return {
            "address": fn["address"],
            "name": fn["name"],
            "disassembly": fn["disassembly"],
        }

    def xrefs(self, target: str) -> dict[str, Any]:
        fn = self._lookup(target)
        return {
            "address": fn["address"],
            "name": fn["name"],
            "callers": fn["callers"],
            "callees": fn["callees"],
        }

    def cfg(self, target: str) -> dict[str, Any]:
        fn = self._lookup(target)
        return {
            "address": fn["address"],
            "name": fn["name"],
            "blocks": fn["blocks"],
        }

    def apply_annotations(self, annotations: list[dict[str, Any]]) -> dict[str, Any]:
        applied = 0
        failed = 0
        errors: list[str] = []
        for idx, ann in enumerate(annotations):
            addr_raw = ann.get("address")
            kind = str(ann.get("kind", "")).strip().lower()
            value = str(ann.get("value", "")).strip()
            try:
                addr = int(str(addr_raw), 16) if str(addr_raw).lower().startswith("0x") else int(str(addr_raw), 0)
            except (TypeError, ValueError):
                failed += 1
                errors.append(f"annotation[{idx}]: bad address {addr_raw!r}")
                continue

            if kind == "rename":
                self.renames[addr] = value
                if addr in self.functions:
                    self.functions[addr]["name"] = value
            elif kind == "comment":
                self.comments.setdefault(addr, []).append(value)
            elif kind == "decoded_value":
                self.decoded_values.setdefault(addr, []).append(value)
            elif kind == "tag":
                self.tags.setdefault(addr, []).append(value)
            elif kind == "type":
                self.types[addr] = value
                if addr in self.functions:
                    self.functions[addr]["signature"] = value
            else:
                failed += 1
                errors.append(f"annotation[{idx}]: unsupported kind {kind!r}")
                continue

            self.applied_records.append(dict(ann))
            applied += 1

        return {"ok": failed == 0, "applied": applied, "failed": failed, "errors": errors}


@pytest.mark.parametrize(
    "script_path",
    [IDA_BRIDGE_PATH, GHIDRA_BRIDGE_PATH],
    ids=["ida_rikune_bridge", "ghidra_rikune_bridge"],
)
def test_bridge_scripts_compile_cleanly(script_path: Path) -> None:
    source = script_path.read_text(encoding="utf-8")
    code = compile(source, str(script_path), "exec")
    assert code is not None


@pytest.mark.parametrize(
    ("script_path", "expected_backend", "expected_default_port", "version_str"),
    [
        (IDA_BRIDGE_PATH, "ida", 18765, "ida-9.0"),
        (GHIDRA_BRIDGE_PATH, "ghidra", 18766, "ghidra-11.3"),
    ],
    ids=["ida", "ghidra"],
)
def test_bridge_end_to_end_with_external_bridge_backend(
    tmp_path: Path,
    script_path: Path,
    expected_backend: str,
    expected_default_port: int,
    version_str: str,
) -> None:
    mod = _load_bridge_module(script_path, f"test_mod_{expected_backend}_bridge")
    assert mod.DEFAULT_HOST == "127.0.0.1"
    assert int(mod.DEFAULT_PORT) == expected_default_port

    sample_path = tmp_path / "target.bin"
    sample_path.write_bytes(b"\x7fELF" + b"\x00" * 16)

    api_key = f"secret-{expected_backend}-key"
    adapter = FakeIDEAdapter(backend_tag=expected_backend, version_str=version_str)

    with mod.create_bridge_server(
        adapter=adapter,
        host="127.0.0.1",
        port=0,
        api_key=api_key,
    ) as server:
        # 1. Health endpoint raw JSON contract + auth verification.
        health_req = urllib.request.Request(
            f"{server.url}/health",
            headers={"Authorization": f"Bearer {api_key}"},
            method="GET",
        )
        with urllib.request.urlopen(health_req, timeout=2.0) as resp:
            health_payload = json.loads(resp.read().decode("utf-8"))
        assert health_payload == {
            "ok": True,
            "backend": expected_backend,
            "version": version_str,
        }

        # X-API-Key-only auth also works.
        xkey_req = urllib.request.Request(
            f"{server.url}/health",
            headers={"X-API-Key": api_key},
            method="GET",
        )
        with urllib.request.urlopen(xkey_req, timeout=2.0) as resp:
            assert resp.status == 200

        # 2. Real ExternalBridgeBackend availability and auth failure checks.
        backend = ExternalBridgeBackend(server.url, api_key=api_key, name=f"{expected_backend}-bridge")
        assert backend.is_available() is True

        wrong_key_backend = ExternalBridgeBackend(server.url, api_key="wrong-key")
        assert wrong_key_backend.is_available() is False
        with pytest.raises(RuntimeError, match="HTTP 401"):
            wrong_key_backend.list_functions(sample_path, SAMPLE_SHA)

        no_key_backend = ExternalBridgeBackend(server.url, api_key=None)
        assert no_key_backend.is_available() is False

        # 3. list_functions()
        functions = backend.list_functions(sample_path, SAMPLE_SHA)
        assert len(functions) == 3
        by_addr = {fn.address: fn for fn in functions}
        assert by_addr[0x401000].name == "main"
        assert by_addr[0x401000].size == 96
        assert by_addr[0x401000].callers_count == 1
        assert by_addr[0x401000].callees_count == 2
        assert by_addr[0x401000].is_import is False
        assert by_addr[0x400800].is_import is True
        assert by_addr[0x400800].is_thunk is True

        # 4. decompile() with and without disassembly
        dec = backend.decompile(sample_path, SAMPLE_SHA, "0x401000", include_disasm=False)
        assert dec.backend == f"{expected_backend}-bridge"
        assert dec.address == 0x401000
        assert dec.name == "main"
        assert dec.signature == "int main(int argc, char **argv)"
        assert "decrypt_cfg(argv[1])" in dec.pseudocode
        assert dec.disassembly is None
        assert len(dec.callers) == 1
        assert dec.callers[0].from_addr == 0x400F00
        assert len(dec.callees) == 2

        dec_with_dis = backend.decompile(sample_path, SAMPLE_SHA, "main", include_disasm=True)
        assert dec_with_dis.disassembly is not None
        assert "call decrypt_cfg" in dec_with_dis.disassembly

        # 5. disassemble_function()
        disasm = backend.disassemble_function(sample_path, SAMPLE_SHA, "0x401100")
        assert "xor byte ptr [rdi], 0x42" in disasm

        # 6. xrefs()
        xrefs = backend.xrefs(sample_path, SAMPLE_SHA, "0x401000")
        assert len(xrefs["callers"]) == 1
        assert xrefs["callers"][0].from_addr == 0x400F00
        assert xrefs["callers"][0].to_addr == 0x401000
        assert len(xrefs["callees"]) == 2
        assert {e.to_addr for e in xrefs["callees"]} == {0x401100, 0x400800}

        # 7. cfg()
        cfg = backend.cfg(sample_path, SAMPLE_SHA, "0x401000")
        assert cfg.backend == f"{expected_backend}-bridge"
        assert cfg.address == 0x401000
        assert cfg.name == "main"
        assert len(cfg.blocks) == 2
        assert cfg.blocks[0].address == 0x401000
        assert cfg.blocks[0].jump_target == 0x401020
        assert cfg.blocks[0].fail_target == 0x401010
        assert cfg.blocks[1].instructions == ["call decrypt_cfg", "ret"]

        # 8. push_annotations() for ALL 5 annotation kinds:
        #    rename, comment, decoded_value, tag, AND type.
        annotations = [
            AnnotationRecord(
                id="a1",
                sample_sha256=SAMPLE_SHA,
                address=0x401100,
                kind="rename",
                value="xor_decrypt_config",
                verified=True,
                source="unicorn",
            ),
            AnnotationRecord(
                id="a2",
                sample_sha256=SAMPLE_SHA,
                address=0x401100,
                kind="comment",
                value="Single-byte XOR key 0x42 verified via micro-emulation",
                verified=True,
                source="unicorn",
            ),
            AnnotationRecord(
                id="a3",
                sample_sha256=SAMPLE_SHA,
                address=0x401103,
                kind="decoded_value",
                value="https://c2.example.invalid/beacon",
                verified=True,
                source="unicorn",
            ),
            AnnotationRecord(
                id="a4",
                sample_sha256=SAMPLE_SHA,
                address=0x401000,
                kind="tag",
                value="crypto-config-loader",
                verified=False,
                source="analyst",
            ),
            AnnotationRecord(
                id="a5",
                sample_sha256=SAMPLE_SHA,
                address=0x401100,
                kind="type",
                value="int xor_decrypt_config(unsigned char *buf)",
                verified=True,
                source="analyst",
            ),
        ]

        push_resp = backend.push_annotations(annotations)
        assert push_resp["ok"] is True
        assert push_resp["applied"] == 5
        assert push_resp["failed"] == 0
        assert push_resp["errors"] == []

        assert adapter.renames == {0x401100: "xor_decrypt_config"}
        assert adapter.comments == {
            0x401100: ["Single-byte XOR key 0x42 verified via micro-emulation"]
        }
        assert adapter.decoded_values == {0x401103: ["https://c2.example.invalid/beacon"]}
        assert adapter.tags == {0x401000: ["crypto-config-loader"]}
        assert adapter.types == {0x401100: "int xor_decrypt_config(unsigned char *buf)"}

        # Verify rename & type are reflected when querying functions again.
        updated_fns = {fn.address: fn for fn in backend.list_functions(sample_path, SAMPLE_SHA)}
        assert updated_fns[0x401100].name == "xor_decrypt_config"
        assert updated_fns[0x401100].signature == "int xor_decrypt_config(unsigned char *buf)"

        # 9. Missing target returns 404 cleanly.
        with pytest.raises(RuntimeError, match="HTTP 404"):
            backend.decompile(sample_path, SAMPLE_SHA, "0xdeadbeef")


@pytest.mark.parametrize(
    ("script_path", "expected_backend"),
    [
        (IDA_BRIDGE_PATH, "ida"),
        (GHIDRA_BRIDGE_PATH, "ghidra"),
    ],
    ids=["ida", "ghidra"],
)
def test_bridge_without_api_key_and_error_handling(
    script_path: Path,
    expected_backend: str,
) -> None:
    mod = _load_bridge_module(script_path, f"test_mod_{expected_backend}_noauth")
    adapter = FakeIDEAdapter(backend_tag=expected_backend, version_str="2.0.0")

    with mod.create_bridge_server(
        adapter=adapter,
        host="127.0.0.1",
        port=0,
        api_key="",
    ) as server:
        backend = ExternalBridgeBackend(server.url)
        assert backend.is_available() is True

        # Query parameter ?limit=1 works for health/list probing.
        with urllib.request.urlopen(f"{server.url}/functions?limit=1", timeout=2.0) as resp:
            limited = json.loads(resp.read().decode("utf-8"))
        assert len(limited["functions"]) == 1

        # Invalid JSON returns HTTP 400.
        bad_req = urllib.request.Request(
            f"{server.url}/decompile",
            data=b"{not-json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad_req, timeout=2.0)
        assert exc_info.value.code == 400
