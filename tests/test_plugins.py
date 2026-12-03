"""Unit tests for the Rikune v2.7.0 microkernel & declarative plugin system."""

from __future__ import annotations

import importlib.metadata
import types
from pathlib import Path
from typing import Any

import pytest

from rikune.core.models import BinaryMetadata, HeuristicFinding
from rikune.core.plugins import (
    PLUGIN_ENTRYPOINT_GROUP,
    BackendPlugin,
    InspectorPlugin,
    PluginKind,
    PluginRegistry,
    PluginTriageOutput,
    StubPlugin,
    ToolPlugin,
    scaffold_plugin_template,
)


class _SampleInspector:
    def __init__(self, name: str, priority: int = 50, *, handle: bool = True) -> None:
        self.name = name
        self.version = "1.2.3"
        self.description = f"Inspector {name}"
        self.priority = priority
        self._handle = handle

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return self._handle

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        return PluginTriageOutput(
            extra_key=self.name,
            extra_value={"priority": self.priority, "file": path.name},
            findings=[
                HeuristicFinding(
                    kind=f"finding:{self.name}",
                    severity="low",
                    summary=f"{self.name} saw {metadata.file_format}",
                )
            ],
            recommended_action={"tool": "inspect_plugin", "plugin": self.name},
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return {
            "inspector": self.name,
            "path": path.name,
            "format": metadata.file_format if metadata else None,
            "options": options,
        }


class _SampleBackendPlugin:
    name = "mock-backend"
    version = "0.9.0"
    description = "Mock backend factory"

    def create_backend(self, config: Any) -> Any:
        return {"backend_name": self.name, "config": config}


class _SampleStubPlugin:
    name = "mock-stubs"
    version = "2.0.0"
    description = "Mock Unicorn stubs"

    def register_stubs(self, stub_registry: dict[str, Any]) -> None:
        stub_registry["CustomXorCipher"] = lambda data, key: bytes(b ^ key for b in data)


class _SampleToolPlugin:
    name = "mock-tool"
    version = "1.1.0"
    description = "Mock high-level tool"

    def execute(
        self,
        engine: Any,
        sample: str | None = None,
        **params: Any,
    ) -> dict[str, Any]:
        return {
            "engine_tag": getattr(engine, "tag", None),
            "sample": sample,
            "params": params,
        }


class _FakeEntryPoint:
    def __init__(self, name: str, target: Any, *, error: Exception | None = None) -> None:
        self.name = name
        self.group = PLUGIN_ENTRYPOINT_GROUP
        self._target = target
        self._error = error

    def load(self) -> Any:
        if self._error is not None:
            raise self._error
        return self._target


def test_builtin_protocols_registration_and_priority_order(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x7fELF\x02\x01\x01\x00")
    meta = BinaryMetadata(file_format="elf", arch="x86_64", bits=64)

    late = _SampleInspector("late", priority=80)
    early = _SampleInspector("early", priority=10)
    mid = _SampleInspector("mid", priority=50)
    skipped = _SampleInspector("skipped", priority=5, handle=False)
    backend = _SampleBackendPlugin()
    stub = _SampleStubPlugin()
    tool = _SampleToolPlugin()

    assert isinstance(early, InspectorPlugin)
    assert isinstance(backend, BackendPlugin)
    assert isinstance(stub, StubPlugin)
    assert isinstance(tool, ToolPlugin)

    registry = PluginRegistry(plugin_dir=tmp_path / "plugins", allow_external=False)
    registry.register_inspector(late)
    registry.register_inspector(early)
    registry.register_inspector(mid)
    registry.register_inspector(skipped)
    registry.register_backend(backend)
    registry.register_stub(stub)
    registry.register_tool(tool)

    status = registry.status()
    assert status.loaded_count == 7
    assert status.errors == []
    assert [d.name for d in registry.list_plugins("inspector")] == ["skipped", "early", "mid", "late"]
    assert [d.name for d in registry.list_plugins("backend")] == ["mock-backend"]
    assert [d.name for d in registry.list_plugins("stub")] == ["mock-stubs"]
    assert [d.name for d in registry.list_plugins("tool")] == ["mock-tool"]
    assert registry.list_plugins("nonexistent") == []

    # Priority order in triage execution (skipped returns can_handle=False)
    triage_outputs = registry.run_triage_inspectors(sample, meta)
    assert [out.extra_key for out in triage_outputs] == ["early", "mid", "late"]
    assert triage_outputs[0].findings[0].kind == "finding:early"

    # only_external skips builtin inspectors
    assert registry.run_triage_inspectors(sample, meta, only_external=True) == []

    # Direct inspector & tool execution
    inspected = registry.run_inspector("mid", sample, meta, depth=2)
    assert inspected == {
        "inspector": "mid",
        "path": "sample.bin",
        "format": "elf",
        "options": {"depth": 2},
    }

    fake_engine = types.SimpleNamespace(tag="engine-v27")
    tool_res = registry.run_tool("mock-tool", fake_engine, sample="abc123", limit=5)
    assert tool_res == {"engine_tag": "engine-v27", "sample": "abc123", "params": {"limit": 5}}

    # Backend & stub helpers
    registered_backends: list[Any] = []

    class _FakeBackendRegistry:
        def register(self, item: Any) -> None:
            registered_backends.append(item)

    assert registry.apply_backends(_FakeBackendRegistry(), {"home": str(tmp_path)}) == [
        "mock-backend"
    ]
    assert registered_backends == [{"backend_name": "mock-backend", "config": {"home": str(tmp_path)}}]

    stub_table: dict[str, Any] = {}
    assert registry.apply_stubs(stub_table) == ["mock-stubs"]
    assert stub_table["CustomXorCipher"](b"\x01\x02", 0xFF) == b"\xfe\xfd"

    with pytest.raises(KeyError, match="Unknown inspector plugin"):
        registry.run_inspector("missing", sample)
    with pytest.raises(KeyError, match="Unknown tool plugin"):
        registry.run_tool("missing", fake_engine)


def test_drop_in_local_scripts_both_styles_and_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda **kwargs: [])
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()

    # Underscore-prefixed helper must be ignored
    (plugin_dir / "_ignored_helper.py").write_text(
        "raise RuntimeError('underscore file must never execute')\n",
        encoding="utf-8",
    )

    # Style 1: def register(registry)
    (plugin_dir / "01_register_style.py").write_text(
        """
from pathlib import Path
from typing import Any
from rikune.core.models import BinaryMetadata, HeuristicFinding
from rikune.core.plugins import PluginTriageOutput


class RegisterInspector:
    name = "dropin-register-inspector"
    version = "1.0.0"
    description = "Loaded via register(registry)"
    priority = 15

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return path.suffix == ".fw"

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        return PluginTriageOutput(
            extra_key="firmware_magic",
            extra_value=path.read_bytes()[:4].hex(),
            findings=[
                HeuristicFinding(
                    kind="firmware_dropin",
                    severity="medium",
                    summary="Matched custom firmware blob",
                )
            ],
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return {"magic": path.read_bytes()[:4].hex(), "tag": options.get("tag")}


class RegisterTool:
    name = "dropin-register-tool"
    version = "1.0.0"
    description = "Tool via register(registry)"

    def execute(self, engine: Any, sample: str | None = None, **params: Any) -> dict[str, Any]:
        return {"ok": True, "sample": sample, "mode": params.get("mode", "fast")}


def register(registry):
    registry.register_inspector(RegisterInspector())
    registry.register_tool(RegisterTool())
""",
        encoding="utf-8",
    )

    # Style 2: PLUGIN = ...
    (plugin_dir / "02_plugin_const.py").write_text(
        """
from pathlib import Path
from typing import Any
from rikune.core.models import BinaryMetadata
from rikune.core.plugins import PluginTriageOutput


class ConstInspector:
    name = "dropin-const-inspector"
    version = "2.1.0"
    description = "Loaded via PLUGIN constant"
    priority = 30

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return True

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        return PluginTriageOutput(
            extra_key="const_info",
            extra_value={"size": path.stat().st_size},
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return {"bytes": path.stat().st_size}


PLUGIN = ConstInspector()
""",
        encoding="utf-8",
    )

    # Security guardrail check: a plugin placed in CWD must NOT be loaded
    cwd_dir = tmp_path / "untrusted_cwd"
    cwd_dir.mkdir()
    (cwd_dir / "evil.py").write_text("raise RuntimeError('CWD must never be scanned!')\n")
    monkeypatch.chdir(cwd_dir)

    registry = PluginRegistry(plugin_dir=plugin_dir)
    registry.register_inspector(_SampleInspector("builtin-one", priority=5))
    registry.discover_external()
    # Second call must be a no-op (idempotent)
    registry.discover_external()

    status = registry.status()
    assert not status.plugins_disabled
    assert status.errors == []
    assert status.loaded_count == 4

    by_name = {d.name: d for d in status.plugins}
    assert by_name["builtin-one"].source == "builtin"
    assert by_name["dropin-register-inspector"].source == "local_file"
    assert by_name["dropin-register-tool"].source == "local_file"
    assert by_name["dropin-const-inspector"].source == "local_file"

    fw_sample = tmp_path / "router.fw"
    fw_sample.write_bytes(b"\xde\xad\xbe\xefpayload")
    meta = BinaryMetadata(file_format="raw")

    all_triage = registry.run_triage_inspectors(fw_sample, meta)
    assert [o.extra_key for o in all_triage] == ["builtin-one", "firmware_magic", "const_info"]
    assert all_triage[1].extra_value == "deadbeef"

    ext_only = registry.run_triage_inspectors(fw_sample, meta, only_external=True)
    assert [o.extra_key for o in ext_only] == ["firmware_magic", "const_info"]

    assert registry.run_inspector("dropin-register-inspector", fw_sample, meta, tag="v1") == {
        "magic": "deadbeef",
        "tag": "v1",
    }
    assert registry.run_tool("dropin-register-tool", None, sample="router.fw", mode="deep") == {
        "ok": True,
        "sample": "router.fw",
        "mode": "deep",
    }


@pytest.mark.parametrize("env_val", ["1", "true", "YES"])
def test_env_disable_plugins_blocks_external_but_keeps_builtins(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    env_val: str,
) -> None:
    monkeypatch.setenv("RIKUNE_DISABLE_PLUGINS", env_val)

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / "should_not_load.py").write_text(
        "raise RuntimeError('should never run when disabled')\n",
        encoding="utf-8",
    )

    ep_called = False

    def _fail_ep(**kwargs: Any) -> list[Any]:
        nonlocal ep_called
        ep_called = True
        return []

    monkeypatch.setattr(importlib.metadata, "entry_points", _fail_ep)

    registry = PluginRegistry(plugin_dir=plugin_dir)
    registry.register_inspector(_SampleInspector("builtin-safe", priority=10))
    registry.discover_external()

    assert not ep_called
    status = registry.status()
    assert status.plugins_disabled is True
    assert status.loaded_count == 1
    assert [p.name for p in status.plugins] == ["builtin-safe"]
    assert status.errors == []


def test_fault_isolation_for_broken_dropins_and_crashing_inspectors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda **kwargs: [])
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()

    # 1) Syntax error at import time
    (plugin_dir / "01_syntax_error.py").write_text("def broken(:\n", encoding="utf-8")

    # 2) Runtime error inside register()
    (plugin_dir / "02_register_boom.py").write_text(
        "def register(registry):\n    raise RuntimeError('init kaboom')\n",
        encoding="utf-8",
    )

    # 3) Crashing inspector during triage() + healthy inspector in PLUGINS list
    (plugin_dir / "03_mixed_inspectors.py").write_text(
        """
from pathlib import Path
from typing import Any
from rikune.core.models import BinaryMetadata
from rikune.core.plugins import PluginTriageOutput


class CrashInTriage:
    name = "crash-triage"
    version = "1.0.0"
    description = "Explodes during triage"
    priority = 10

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return True

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        raise ValueError("triage exploded")

    def inspect(
        self, path: Path, metadata: BinaryMetadata | None = None, **options: Any
    ) -> dict[str, Any]:
        return {}


class HealthyInspector:
    name = "healthy-after-crash"
    version = "1.0.0"
    description = "Still runs despite earlier failures"
    priority = 20

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return True

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        return PluginTriageOutput(extra_key="survived", extra_value=True)

    def inspect(
        self, path: Path, metadata: BinaryMetadata | None = None, **options: Any
    ) -> dict[str, Any]:
        return {"ok": True}


PLUGINS = [CrashInTriage(), HealthyInspector()]
""",
        encoding="utf-8",
    )

    registry = PluginRegistry(plugin_dir=plugin_dir)
    registry.discover_external()

    status_before = registry.status()
    assert status_before.loaded_count == 2
    assert len(status_before.errors) == 2
    assert any("01_syntax_error.py" in e.source for e in status_before.errors)
    assert any("init kaboom" in e.error for e in status_before.errors)

    sample = tmp_path / "target.bin"
    sample.write_bytes(b"ABCD")
    outputs = registry.run_triage_inspectors(sample, BinaryMetadata(file_format="raw"))

    assert [o.extra_key for o in outputs] == ["survived"]
    status_after = registry.status()
    assert any(
        e.source == "inspector:crash-triage" and "triage exploded" in e.error
        for e in status_after.errors
    )


def test_entrypoint_discovery_via_monkeypatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    ep_inspector = _SampleInspector("ep-inspector", priority=25)

    def _register_ep_tool(reg: PluginRegistry) -> None:
        reg.register_tool(_SampleToolPlugin())

    fake_eps = [
        _FakeEntryPoint("good_instance", ep_inspector),
        _FakeEntryPoint("good_class", _SampleStubPlugin),
        _FakeEntryPoint("good_register_fn", _register_ep_tool),
        _FakeEntryPoint("broken_pkg", None, error=ImportError("missing optional dep")),
    ]

    def _fake_entry_points(*, group: str | None = None) -> list[Any]:
        assert group == PLUGIN_ENTRYPOINT_GROUP
        return fake_eps

    monkeypatch.setattr(importlib.metadata, "entry_points", _fake_entry_points)

    registry = PluginRegistry(plugin_dir=tmp_path / "empty_plugins")
    registry.discover_external()

    status = registry.status()
    assert status.loaded_count == 3
    assert all(p.source == "entrypoint" for p in status.plugins)
    assert {p.name for p in status.plugins} == {"ep-inspector", "mock-stubs", "mock-tool"}
    assert len(status.errors) == 1
    assert status.errors[0].source == "entrypoint:broken_pkg"
    assert "missing optional dep" in status.errors[0].error


@pytest.mark.parametrize("kind", ["inspector", "backend", "stub", "tool"])
def test_scaffold_plugin_template_compiles_and_loads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: PluginKind,
) -> None:
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda **kwargs: [])
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    code = scaffold_plugin_template(f"my-{kind}", kind=kind)
    compile(code, f"<scaffold:{kind}>", "exec")

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / f"my_{kind}.py").write_text(code, encoding="utf-8")

    registry = PluginRegistry(plugin_dir=plugin_dir)
    registry.discover_external()

    status = registry.status()
    assert status.errors == []
    assert status.loaded_count == 1
    assert status.plugins[0].name == f"my-{kind}"
    assert status.plugins[0].kind == kind
    assert status.plugins[0].source == "local_file"


def test_scaffold_plugin_template_validation() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        scaffold_plugin_template("   ")
    with pytest.raises(ValueError, match="Unsupported plugin kind"):
        scaffold_plugin_template("demo", kind="invalid")  # type: ignore[arg-type]
