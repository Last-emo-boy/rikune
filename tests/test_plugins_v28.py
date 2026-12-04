"""Unit tests for Rikune v2.8.0 microkernel lifecycle hooks, governance, and declarative rules."""

from __future__ import annotations

import importlib.metadata
import json
from pathlib import Path
from typing import Any, Literal

import pytest

from rikune.core.models import BinaryMetadata
from rikune.core.plugins import (
    DeclarativeRuleInspector,
    DeclarativeRuleSpec,
    DeobfPassPlugin,
    ExporterPlugin,
    InspectorPlugin,
    PluginKind,
    PluginRegistry,
    PluginTriageOutput,
    PostAnnotationHook,
    parse_simple_yaml,
    scaffold_plugin_template,
)


class _JsReplacePass:
    def __init__(
        self,
        name: str,
        priority: int,
        old: str,
        new: str,
        *,
        target: Literal["js", "cfg", "mba"] = "js",
    ) -> None:
        self.name = name
        self.version = "1.0.0"
        self.description = f"Replace {old!r} with {new!r}"
        self.target = target
        self.priority = priority
        self._old = old
        self._new = new

    def apply(self, content: Any, context: dict[str, Any]) -> tuple[Any, bool]:
        if isinstance(content, str) and self._old in content:
            context.setdefault("trace", []).append(self.name)
            return content.replace(self._old, self._new), True
        return content, False


class _CrashingDeobfPass:
    name = "crash-deobf"
    version = "1.0.0"
    description = "Always raises inside apply()"
    target: Literal["js", "cfg", "mba"] = "js"
    priority = 15

    def apply(self, content: Any, context: dict[str, Any]) -> tuple[Any, bool]:
        raise RuntimeError("deobf boom")


class _SarifExporter:
    name = "sarif-exporter"
    version = "1.0.0"
    description = "Exports triage findings as minimal SARIF JSON"
    format_name = "sarif"
    extension = ".sarif.json"

    def export(
        self,
        triage: Any,
        annotations: list[Any],
        lineage: Any = None,
        **options: Any,
    ) -> str:
        payload = {
            "version": "2.1.0",
            "triage": triage,
            "annotations": annotations,
            "lineage": lineage,
            "pretty": bool(options.get("pretty", False)),
        }
        return json.dumps(payload, sort_keys=True)


class _RecordingHook:
    def __init__(self, name: str, events: list[tuple[str, str, Any]]) -> None:
        self.name = name
        self.version = "1.0.0"
        self.description = f"Records annotations for {name}"
        self._events = events

    def on_annotation(self, sample_sha256: str, annotation: Any) -> None:
        self._events.append((self.name, sample_sha256, annotation))


class _CrashingHook:
    name = "a-crash-hook"
    version = "1.0.0"
    description = "Explodes during on_annotation"

    def on_annotation(self, sample_sha256: str, annotation: Any) -> None:
        raise ValueError("hook kaboom")


class _SimpleInspector:
    name = "simple-inspector"
    version = "1.0.0"
    description = "Minimal inspector for governance tests"
    priority = 20

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return True

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        return PluginTriageOutput(extra_key="simple", extra_value={"file": path.name})

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return {"ok": True, "file": path.name}


class _SimpleTool:
    name = "simple-tool"
    version = "1.0.0"
    description = "Minimal tool for governance tests"

    def execute(
        self,
        engine: Any,
        sample: str | None = None,
        **params: Any,
    ) -> dict[str, Any]:
        return {"sample": sample, "params": params}


class _SimpleStub:
    name = "simple-stub"
    version = "1.0.0"
    description = "Minimal stub for governance tests"

    def register_stubs(self, stub_registry: dict[str, Any]) -> None:
        stub_registry["DemoApi"] = lambda: 42


class _SimpleBackend:
    name = "simple-backend"
    version = "1.0.0"
    description = "Minimal backend for governance tests"

    def create_backend(self, config: Any) -> Any:
        return {"backend": "simple"}


def test_deobf_pass_chaining_priority_and_fault_isolation(tmp_path: Path) -> None:
    p_late = _JsReplacePass("late-pass", priority=30, old="STEP2", new="FINAL")
    p_early = _JsReplacePass("early-pass", priority=10, old="RAW", new="STEP2")
    p_noop = _JsReplacePass("noop-pass", priority=20, old="NEVER_MATCHES", new="X")
    p_cfg = _JsReplacePass("cfg-only", priority=5, old="RAW", new="WRONG", target="cfg")
    p_crash = _CrashingDeobfPass()

    assert isinstance(p_early, DeobfPassPlugin)
    assert isinstance(p_crash, DeobfPassPlugin)

    registry = PluginRegistry(plugin_dir=tmp_path / "plugins", allow_external=False)
    registry.register_deobf_pass(p_late)
    registry.register_deobf_pass(p_early)
    registry.register_deobf_pass(p_noop)
    registry.register_deobf_pass(p_cfg)
    registry.register_deobf_pass(p_crash)

    ctx: dict[str, Any] = {}
    output, applied = registry.run_deobf_passes("js", "var x = 'RAW';", context=ctx)

    assert output == "var x = 'FINAL';"
    assert applied == ["early-pass", "late-pass"]
    assert ctx["trace"] == ["early-pass", "late-pass"]
    assert any(
        err.source == "deobf_pass:crash-deobf" and "deobf boom" in err.error
        for err in registry.status().errors
    )

    # CFG target only invokes cfg passes
    cfg_out, cfg_applied = registry.run_deobf_passes("cfg", "RAW")
    assert cfg_out == "WRONG"
    assert cfg_applied == ["cfg-only"]


def test_exporter_registration_lookup_and_invocation(tmp_path: Path) -> None:
    exporter = _SarifExporter()
    assert isinstance(exporter, ExporterPlugin)

    registry = PluginRegistry(plugin_dir=tmp_path / "plugins", allow_external=False)
    desc = registry.register_exporter(exporter)

    assert desc.kind == "exporter"
    assert registry.list_exporter_formats() == ["sarif"]
    found = registry.get_exporter("SARIF")
    assert found is exporter
    assert registry.get_exporter("unknown") is None

    rendered = found.export(
        triage={"sha256": "abc123"},
        annotations=[{"note": "packed"}],
        lineage={"parent": "root"},
        pretty=True,
    )
    parsed = json.loads(rendered)
    assert parsed["version"] == "2.1.0"
    assert parsed["triage"] == {"sha256": "abc123"}
    assert parsed["annotations"] == [{"note": "packed"}]
    assert parsed["lineage"] == {"parent": "root"}
    assert parsed["pretty"] is True


def test_post_annotation_hook_firing_and_fault_isolation(tmp_path: Path) -> None:
    events: list[tuple[str, str, Any]] = []
    hook_a = _RecordingHook("b-hook-one", events)
    hook_b = _RecordingHook("c-hook-two", events)
    crash_hook = _CrashingHook()

    assert isinstance(hook_a, PostAnnotationHook)
    assert isinstance(crash_hook, PostAnnotationHook)

    registry = PluginRegistry(plugin_dir=tmp_path / "plugins", allow_external=False)
    registry.register_hook(hook_b)
    registry.register_hook(crash_hook)
    registry.register_hook(hook_a)

    ran = registry.fire_post_annotation("deadbeef" * 8, {"kind": "rename", "name": "decrypt"})
    assert ran == ["b-hook-one", "c-hook-two"]
    assert events == [
        ("b-hook-one", "deadbeef" * 8, {"kind": "rename", "name": "decrypt"}),
        ("c-hook-two", "deadbeef" * 8, {"kind": "rename", "name": "decrypt"}),
    ]
    assert any(
        err.source == "hook:a-crash-hook" and "hook kaboom" in err.error
        for err in registry.status().errors
    )


def test_declarative_yaml_and_json_rules_discovery_triage_and_inspect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda **kwargs: [])
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()

    # Underscore-prefixed JSON/YAML files MUST be skipped
    (plugin_dir / "_config.json").write_text('{"disabled": []}\n', encoding="utf-8")
    (plugin_dir / "_ignored.yaml").write_text("not: valid: [[\n", encoding="utf-8")

    # Declarative YAML rule matching magic_hex + extension + contains_ascii
    (plugin_dir / "custom_pak.yaml").write_text(
        """# Custom PAK archive rule
name: custom-pak
version: "1.2.0"
description: "Detects Custom PAK containers"
priority: 15
magic_hex: "50414b30"  # PAK0
magic_offset: 4
extensions:
  - .pak
  - ".mypak"
contains_ascii:
  - "INDEX_V2"
  - 'END_HDR'
finding_kind: custom_pak_detected
severity: high
summary: "Detected custom PAK v2 archive"
recommended_tool: plugin_inspect
cli_hint: "rikune plugins inspect custom-pak sample.pak"
""",
        encoding="utf-8",
    )

    # Declarative JSON rule matching magic_ascii + contains_ascii
    (plugin_dir / "firmware_blob.json").write_text(
        json.dumps(
            {
                "name": "fw-header",
                "version": "2.0.0",
                "description": "Detects FW! header",
                "priority": 25,
                "magic_ascii": "FW!HDR",
                "magic_offset": 0,
                "contains_ascii": ["BOARD=ALPHA"],
                "finding_kind": "firmware_custom_hdr",
                "severity": "medium",
                "summary": "Matched custom FW!HDR firmware image",
            }
        ),
        encoding="utf-8",
    )

    # Broken rule file should be fault-isolated into errors
    (plugin_dir / "broken_rule.yaml").write_text(
        "name: bad-hex\nmagic_hex: ZZZZ\n",
        encoding="utf-8",
    )

    registry = PluginRegistry(plugin_dir=plugin_dir)
    registry.discover_external()

    status = registry.status()
    assert status.loaded_count == 2
    assert len(status.errors) == 1
    assert "broken_rule.yaml" in status.errors[0].source

    by_name = {d.name: d for d in status.plugins}
    assert by_name["custom-pak"].source == "declarative_rule"
    assert by_name["custom-pak"].kind == "inspector"
    assert by_name["fw-header"].source == "declarative_rule"
    assert isinstance(registry.get_inspector("custom-pak"), InspectorPlugin)
    assert isinstance(registry.get_inspector("custom-pak"), DeclarativeRuleInspector)

    # Matching .pak sample
    pak_file = tmp_path / "game.pak"
    pak_file.write_bytes(b"\x00\x01\x02\x03PAK0payload_INDEX_V2_and_END_HDR_tail")
    meta = BinaryMetadata(file_format="raw")

    triage_outputs = registry.run_triage_inspectors(pak_file, meta, only_external=True)
    assert len(triage_outputs) == 1
    out = triage_outputs[0]
    assert out.extra_key == "rule_custom-pak"
    assert out.findings[0].kind == "custom_pak_detected"
    assert out.findings[0].severity == "high"
    assert out.findings[0].summary == "Detected custom PAK v2 archive"
    assert out.recommended_action is not None
    assert out.recommended_action["tool"] == "plugin_inspect"
    assert out.recommended_action["cli_hint"] == "rikune plugins inspect custom-pak sample.pak"

    inspected = registry.run_inspector("custom-pak", pak_file, meta)
    assert inspected["matched"] is True
    assert inspected["rule_name"] == "custom-pak"
    assert inspected["size"] == pak_file.stat().st_size
    assert inspected["magic_offset"] == 4
    assert inspected["preview_hex"].startswith("50414b30")
    assert inspected["matched_markers"] == ["INDEX_V2", "END_HDR"]

    # Non-matching extension fails cleanly
    wrong_ext = tmp_path / "game.bin"
    wrong_ext.write_bytes(pak_file.read_bytes())
    assert registry.run_triage_inspectors(wrong_ext, meta) == []
    assert registry.run_inspector("custom-pak", wrong_ext, meta)["matched"] is False

    # Matching JSON rule sample (marker beyond 64 KiB must NOT match bounded read)
    fw_ok = tmp_path / "router.img"
    fw_ok.write_bytes(b"FW!HDR\x00\x00BOARD=ALPHA\x00")
    fw_outputs = registry.run_triage_inspectors(fw_ok, meta)
    assert [o.extra_key for o in fw_outputs] == ["rule_fw-header"]
    assert fw_outputs[0].recommended_action is None

    fw_far = tmp_path / "router_far.img"
    fw_far.write_bytes(b"FW!HDR" + (b"\x00" * 70_000) + b"BOARD=ALPHA")
    assert registry.run_triage_inspectors(fw_far, meta) == []


def test_parse_simple_yaml_features() -> None:
    parsed = parse_simple_yaml(
        """---
# Comment line
name: "demo:rule"
enabled: true
disabled_flag: false
count: 42
hex_offset: 0x10
empty_val: null
inline_list: [".a", '.b', .c]
block_list:
  - "first # not comment"
  - 'it''s second'
  - plain_item  # inline comment
...
"""
    )
    assert parsed == {
        "name": "demo:rule",
        "enabled": True,
        "disabled_flag": False,
        "count": 42,
        "hex_offset": 16,
        "empty_val": None,
        "inline_list": [".a", ".b", ".c"],
        "block_list": ["first # not comment", "it's second", "plain_item"],
    }


def test_governance_disable_enable_persistence_and_skipping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda **kwargs: [])
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / "my_rule.yaml").write_text(
        'name: persisted-rule\nmagic_ascii: "MAGIC"\n',
        encoding="utf-8",
    )

    sample = tmp_path / "blob.bin"
    sample.write_bytes(b"MAGIC1234")
    meta = BinaryMetadata(file_format="raw")

    reg1 = PluginRegistry(plugin_dir=plugin_dir)
    reg1.discover_external()
    reg1.register_inspector(_SimpleInspector())
    reg1.register_tool(_SimpleTool())
    reg1.register_stub(_SimpleStub())
    reg1.register_backend(_SimpleBackend())
    reg1.register_deobf_pass(_JsReplacePass("js-pass", 10, "A", "B"))
    reg1.register_exporter(_SarifExporter())
    events: list[tuple[str, str, Any]] = []
    reg1.register_hook(_RecordingHook("rec-hook", events))

    # Disable every registered plugin
    for pname in (
        "persisted-rule",
        "simple-inspector",
        "simple-tool",
        "simple-stub",
        "simple-backend",
        "js-pass",
        "sarif-exporter",
        "rec-hook",
    ):
        assert reg1.disable_plugin(pname) is True

    # Config file persisted cleanly
    config_file = plugin_dir / "_config.json"
    assert config_file.is_file()
    saved_cfg = json.loads(config_file.read_text(encoding="utf-8"))
    assert "persisted-rule" in saved_cfg["disabled"]
    assert "simple-inspector" in saved_cfg["disabled"]

    # Disabled plugins remain listed with enabled=False
    status = reg1.status()
    assert status.loaded_count == 8
    assert all(p.enabled is False for p in status.plugins)

    # Disabled plugins are skipped across all lifecycle runners
    assert reg1.run_triage_inspectors(sample, meta) == []
    assert reg1.run_deobf_passes("js", "A") == ("A", [])
    stub_table: dict[str, Any] = {}
    assert reg1.apply_stubs(stub_table) == []
    assert stub_table == {}

    class _FakeBackends:
        def __init__(self) -> None:
            self.items: list[Any] = []

        def register(self, b: Any) -> None:
            self.items.append(b)

    fb = _FakeBackends()
    assert reg1.apply_backends(fb, {}) == []
    assert fb.items == []
    assert reg1.fire_post_annotation("0" * 64, {"k": "v"}) == []
    assert events == []
    assert reg1.get_exporter("sarif") is None
    assert reg1.list_exporter_formats() == []

    # Explicit invocation raises RuntimeError
    with pytest.raises(RuntimeError, match="Plugin 'simple-inspector' is disabled."):
        reg1.run_inspector("simple-inspector", sample, meta)
    with pytest.raises(RuntimeError, match="Plugin 'simple-tool' is disabled."):
        reg1.run_tool("simple-tool", None, sample="x")

    # Persistence across fresh PluginRegistry instance
    reg2 = PluginRegistry(plugin_dir=plugin_dir)
    reg2.discover_external()
    reg2_status = reg2.status()
    assert reg2_status.loaded_count == 1
    assert reg2_status.plugins[0].name == "persisted-rule"
    assert reg2_status.plugins[0].enabled is False
    assert reg2.run_triage_inspectors(sample, meta) == []

    # Re-enable restores execution and persists
    assert reg2.enable_plugin("persisted-rule") is True
    assert reg2.status().plugins[0].enabled is True
    assert [o.extra_key for o in reg2.run_triage_inspectors(sample, meta)] == [
        "rule_persisted-rule"
    ]
    saved_after = json.loads(config_file.read_text(encoding="utf-8"))
    assert "persisted-rule" not in saved_after["disabled"]


def test_doctor_health_report_healthy_and_unhealthy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda **kwargs: [])
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / "good.yaml").write_text('name: good-rule\nmagic_ascii: "OK"\n', encoding="utf-8")

    # 1) Healthy registry with one enabled and one disabled plugin
    reg = PluginRegistry(plugin_dir=plugin_dir)
    reg.register_inspector(_SimpleInspector())
    reg.register_exporter(_SarifExporter())
    reg.discover_external()
    reg.disable_plugin("simple-inspector")

    report = reg.doctor()
    assert report.healthy is True
    assert report.plugins_disabled is False
    assert report.total_plugins == 3
    assert report.enabled_count == 2
    assert report.disabled_count == 1
    assert report.error_count == 0
    assert report.errors == []
    assert all(check.ok and check.issues == [] for check in report.checks)

    by_name = {c.name: c for c in report.checks}
    assert by_name["good-rule"].source == "declarative_rule"
    assert by_name["good-rule"].kind == "inspector"
    assert by_name["simple-inspector"].enabled is False
    assert by_name["sarif-exporter"].kind == "exporter"

    # 2) Unhealthy registry with a broken drop-in script
    (plugin_dir / "broken.py").write_text("raise RuntimeError('import failure')\n", encoding="utf-8")
    reg_bad = PluginRegistry(plugin_dir=plugin_dir)
    reg_bad.discover_external()

    bad_report = reg_bad.doctor()
    assert bad_report.healthy is False
    assert bad_report.error_count == 1
    assert any("import failure" in err.error for err in bad_report.errors)

    # 3) Protocol violation detected by doctor()
    class _MalformedExporter:
        name = "bad-exporter"
        version = "1.0.0"
        description = "Missing extension attribute"
        format_name = "brokenfmt"
        extension = ""

        def export(
            self,
            triage: Any,
            annotations: list[Any],
            lineage: Any = None,
            **options: Any,
        ) -> str:
            return ""

    reg_proto = PluginRegistry(plugin_dir=tmp_path / "clean_plugins", allow_external=False)
    reg_proto.register_exporter(_MalformedExporter())
    proto_report = reg_proto.doctor()
    assert proto_report.healthy is False
    assert proto_report.checks[0].ok is False
    assert any("extension" in issue for issue in proto_report.checks[0].issues)


@pytest.mark.parametrize(
    "kind",
    ["inspector", "backend", "stub", "tool", "deobf_pass", "exporter", "hook"],
)
def test_scaffold_all_python_kinds_compile_load_and_pass_doctor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: PluginKind,
) -> None:
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda **kwargs: [])
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    code = scaffold_plugin_template(f"demo-{kind}", kind=kind)
    compile(code, f"<scaffold:{kind}>", "exec")

    plugin_dir = tmp_path / f"plugins_{kind}"
    plugin_dir.mkdir()
    (plugin_dir / f"demo_{kind}.py").write_text(code, encoding="utf-8")

    registry = PluginRegistry(plugin_dir=plugin_dir)
    registry.discover_external()

    status = registry.status()
    assert status.errors == []
    assert status.loaded_count == 1
    assert status.plugins[0].name == f"demo-{kind}"
    assert status.plugins[0].kind == kind
    assert status.plugins[0].source == "local_file"

    doctor = registry.doctor()
    assert doctor.healthy is True
    assert doctor.checks[0].ok is True


def test_scaffold_rule_yaml_parses_loads_and_matches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda **kwargs: [])
    monkeypatch.delenv("RIKUNE_DISABLE_PLUGINS", raising=False)

    yaml_text = scaffold_plugin_template("my-custom-rule", kind="rule_yaml")
    parsed = parse_simple_yaml(yaml_text)
    spec = DeclarativeRuleSpec.model_validate(parsed)
    assert spec.name == "my-custom-rule"
    assert spec.magic_hex == "52494b55"

    plugin_dir = tmp_path / "plugins_yaml"
    plugin_dir.mkdir()
    (plugin_dir / "my_custom_rule.yaml").write_text(yaml_text, encoding="utf-8")

    registry = PluginRegistry(plugin_dir=plugin_dir)
    registry.discover_external()

    status = registry.status()
    assert status.errors == []
    assert status.loaded_count == 1
    assert status.plugins[0].name == "my-custom-rule"
    assert status.plugins[0].source == "declarative_rule"
    assert registry.doctor().healthy is True

    sample = tmp_path / "artifact.bin"
    sample.write_bytes(b"RIKU_header_RIKUNE_payload")
    outputs = registry.run_triage_inspectors(sample, BinaryMetadata(file_format="raw"))
    assert [o.extra_key for o in outputs] == ["rule_my-custom-rule"]
