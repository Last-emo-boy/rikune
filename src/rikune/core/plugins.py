"""Microkernel & lightweight declarative plugin system for Rikune.

Supports seven runtime-checkable extension protocols:
- ``InspectorPlugin``: format-specific triage & deep inspection
- ``BackendPlugin``: custom decompiler/analysis backend factories
- ``StubPlugin``: custom Unicorn API stubs & cipher handlers
- ``ToolPlugin``: custom high-level engine/CLI/MCP tools
- ``DeobfPassPlugin``: custom JS/CFG/MBA deobfuscation passes
- ``ExporterPlugin``: custom report/artifact exporters (SARIF, STIX, XML, ...)
- ``PostAnnotationHook``: lifecycle hooks fired after sample annotations

Plus zero-code declarative rule plugins (``*.yaml``, ``*.yml``, ``*.json``)
placed in ``plugin_dir`` and plugin governance (enable/disable/doctor).

Security guardrail: external plugin discovery ONLY loads installed Python entry
points under ``group="rikune.plugins"`` and user drop-in scripts or declarative
rule files located inside the configured ``plugin_dir`` (default
``~/.rikune/plugins``). It NEVER scans the current working directory or
untrusted sample directories.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import json
import os
import re
import sys
import types
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, Field, field_validator

from rikune.core.models import BinaryMetadata, HeuristicFinding

PLUGIN_ENTRYPOINT_GROUP = "rikune.plugins"
PluginKind = Literal[
    "inspector",
    "backend",
    "stub",
    "tool",
    "deobf_pass",
    "exporter",
    "hook",
]
ScaffoldKind = Literal[
    "inspector",
    "backend",
    "stub",
    "tool",
    "deobf_pass",
    "exporter",
    "hook",
    "rule_yaml",
]
DeobfTarget = Literal["js", "cfg", "mba"]

_DISABLE_TRUTHY = frozenset({"1", "true", "yes"})
_KIND_ORDER: dict[str, int] = {
    "inspector": 0,
    "backend": 1,
    "stub": 2,
    "tool": 3,
    "deobf_pass": 4,
    "exporter": 5,
    "hook": 6,
}
_VALID_KINDS = frozenset(_KIND_ORDER)
_VALID_SCAFFOLD_KINDS = frozenset((*_KIND_ORDER.keys(), "rule_yaml"))
_VALID_DEOBF_TARGETS = frozenset({"js", "cfg", "mba"})
_IDENT_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")
_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")
_HEX_INT_RE = re.compile(r"^-?0[xX][0-9a-fA-F]+$")
_RULE_READ_LIMIT = 65_536
_PREVIEW_LEN = 32
_CONFIG_FILENAME = "_config.json"


def _default_plugin_dir() -> Path:
    env_home = os.environ.get("RIKUNE_HOME")
    base = Path(env_home).expanduser().resolve() if env_home else (Path.home() / ".rikune").resolve()
    return base / "plugins"


def _env_plugins_disabled() -> bool:
    return os.environ.get("RIKUNE_DISABLE_PLUGINS", "").strip().lower() in _DISABLE_TRUTHY


def _to_class_name(name: str, suffix: str) -> str:
    parts = [p for p in _IDENT_SPLIT_RE.split(name) if p]
    stem = "".join(p[:1].upper() + p[1:] for p in parts) or "Custom"
    if stem[0].isdigit():
        stem = f"Plugin{stem}"
    return f"{stem}{suffix}"


# ---------------------------------------------------------------------------
# Pure-Python Subset YAML Parser (zero third-party dependencies)
# ---------------------------------------------------------------------------


def _strip_inline_comment(text: str) -> str:
    """Strip an unquoted ``# ...`` comment from a YAML value expression."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (idx == 0 or text[idx - 1].isspace()):
            return text[:idx].rstrip()
    return text.rstrip()


def _split_flow_list(inner: str) -> list[str]:
    """Split a comma-separated YAML inline list respecting quoted strings."""
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch == ",":
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if in_single or in_double:
        raise ValueError("Unterminated quoted string in inline YAML list")
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_yaml_scalar(raw: str) -> Any:
    """Parse a single YAML scalar or inline list value."""
    val = _strip_inline_comment(raw.strip()).strip()
    if not val:
        return None

    # Double-quoted string
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val[1:-1]

    # Single-quoted string (YAML escapes '' -> ')
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")

    # Inline list: [...]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _split_flow_list(inner)]

    lower = val.lower()
    if lower in ("null", "~", "none"):
        return None
    if lower == "true":
        return True
    if lower == "false":
        return False

    if _INT_RE.match(val):
        return int(val, 10)
    if _HEX_INT_RE.match(val):
        return int(val, 16)

    return val


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse a flat subset of YAML (key/value pairs, scalars, and ``- item`` string lists).

    Designed for zero-dependency declarative Rikune rule files without PyYAML.
    """
    cleaned = text.lstrip("\ufeff")
    result: dict[str, Any] = {}
    current_list_key: str | None = None

    for lineno, raw_line in enumerate(cleaned.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue

        if stripped.startswith("- ") or stripped == "-":
            if current_list_key is None:
                raise ValueError(f"Unexpected YAML list item at line {lineno}: {raw_line!r}")
            item_raw = stripped[1:].strip()
            existing = result.get(current_list_key)
            if existing is None:
                result[current_list_key] = [_parse_yaml_scalar(item_raw)]
            elif isinstance(existing, list):
                existing.append(_parse_yaml_scalar(item_raw))
            else:
                raise ValueError(
                    f"Cannot append list item to scalar key '{current_list_key}' at line {lineno}"
                )
            continue

        if ":" not in stripped:
            raise ValueError(f"Invalid YAML syntax at line {lineno}: {raw_line!r}")

        key_raw, _, val_raw = stripped.partition(":")
        key = key_raw.strip().strip('"').strip("'")
        if not key:
            raise ValueError(f"Empty YAML key at line {lineno}: {raw_line!r}")

        val_stripped = _strip_inline_comment(val_raw.strip()).strip()
        if not val_stripped:
            result[key] = None
            current_list_key = key
        else:
            result[key] = _parse_yaml_scalar(val_raw)
            current_list_key = None

    return result


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class PluginTriageOutput(BaseModel):
    """Structured triage contribution returned by an ``InspectorPlugin``."""

    extra_key: str
    extra_value: Any
    findings: list[HeuristicFinding] = Field(default_factory=list)
    recommended_action: dict[str, Any] | None = None


class PluginDescriptor(BaseModel):
    """Metadata describing a registered plugin."""

    name: str
    kind: PluginKind
    version: str = "1.0.0"
    description: str = ""
    source: str = "builtin"
    enabled: bool = True
    priority: int = 50


class PluginLoadError(BaseModel):
    """Recorded load or execution failure for fault-isolated plugins."""

    source: str
    error: str


class PluginRegistryStatus(BaseModel):
    """Snapshot of the plugin registry state for diagnostics and CLI/MCP status."""

    plugins_disabled: bool
    plugin_dir: str
    loaded_count: int
    plugins: list[PluginDescriptor] = Field(default_factory=list)
    errors: list[PluginLoadError] = Field(default_factory=list)


class PluginDoctorCheck(BaseModel):
    """Per-plugin health verification entry produced by ``PluginRegistry.doctor()``."""

    name: str
    kind: PluginKind
    source: str
    enabled: bool
    ok: bool
    issues: list[str] = Field(default_factory=list)


class PluginDoctorReport(BaseModel):
    """Comprehensive health diagnostic report for the plugin registry."""

    healthy: bool
    plugins_disabled: bool
    plugin_dir: str
    total_plugins: int
    enabled_count: int
    disabled_count: int
    error_count: int
    checks: list[PluginDoctorCheck] = Field(default_factory=list)
    errors: list[PluginLoadError] = Field(default_factory=list)


class DeclarativeRuleSpec(BaseModel):
    """Zero-code declarative rule definition loaded from YAML or JSON."""

    name: str
    version: str = "1.0.0"
    description: str = ""
    priority: int = 50
    magic_hex: str | None = None
    magic_ascii: str | None = None
    magic_offset: int = 0
    extensions: list[str] = Field(default_factory=list)
    contains_ascii: list[str] = Field(default_factory=list)
    finding_kind: str = "custom_rule_match"
    severity: Literal["info", "low", "medium", "high"] = "info"
    summary: str = ""
    recommended_tool: str | None = None
    cli_hint: str | None = None

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Declarative rule 'name' must be a non-empty string")
        return cleaned

    @field_validator("magic_offset")
    @classmethod
    def _validate_magic_offset(cls, value: int) -> int:
        if value < 0:
            raise ValueError("magic_offset must be >= 0")
        return value

    @field_validator("magic_hex", mode="before")
    @classmethod
    def _validate_magic_hex(cls, value: Any) -> str | None:
        if value is None:
            return None
        raw = str(value).strip()
        if not raw:
            return None
        if raw.lower().startswith("0x"):
            raw = raw[2:]
        cleaned = re.sub(r"\s+", "", raw)
        # Validate hex syntax eagerly so broken rules fail at load time.
        bytes.fromhex(cleaned)
        return cleaned.lower()

    @field_validator("extensions", mode="before")
    @classmethod
    def _normalize_extensions(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            items: list[Any] = [value]
        elif isinstance(value, list):
            items = value
        else:
            raise ValueError("extensions must be a list of file extension strings")
        normalized: list[str] = []
        for item in items:
            ext = str(item).strip().lower()
            if not ext:
                continue
            if not ext.startswith("."):
                ext = f".{ext}"
            normalized.append(ext)
        return normalized

    @field_validator("contains_ascii", mode="before")
    @classmethod
    def _normalize_contains_ascii(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            items: list[Any] = [value]
        elif isinstance(value, list):
            items = value
        else:
            raise ValueError("contains_ascii must be a list of strings")
        return [str(item) for item in items if str(item)]


# ---------------------------------------------------------------------------
# Extension Protocols
# ---------------------------------------------------------------------------


@runtime_checkable
class InspectorPlugin(Protocol):
    """Format- or domain-specific static triage and deep inspection plugin."""

    name: str
    version: str
    description: str
    priority: int

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool: ...

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None: ...

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]: ...


@runtime_checkable
class BackendPlugin(Protocol):
    """Factory plugin providing an ``AnalysisBackend`` / ``DecompilerBackend`` instance."""

    name: str
    version: str
    description: str

    def create_backend(self, config: Any) -> Any: ...


@runtime_checkable
class StubPlugin(Protocol):
    """Plugin registering custom Unicorn API stubs or cipher handlers."""

    name: str
    version: str
    description: str

    def register_stubs(self, stub_registry: dict[str, Any]) -> None: ...


@runtime_checkable
class ToolPlugin(Protocol):
    """Plugin providing an invocable high-level tool over the Rikune engine."""

    name: str
    version: str
    description: str

    def execute(
        self,
        engine: Any,
        sample: str | None = None,
        **params: Any,
    ) -> dict[str, Any]: ...


@runtime_checkable
class DeobfPassPlugin(Protocol):
    """Plugin contributing a deobfuscation pass for JS, CFG, or MBA pipelines."""

    name: str
    version: str
    description: str
    target: DeobfTarget
    priority: int

    def apply(self, content: Any, context: dict[str, Any]) -> tuple[Any, bool]: ...


@runtime_checkable
class ExporterPlugin(Protocol):
    """Plugin exporting Rikune triage & annotation artifacts into custom formats."""

    name: str
    version: str
    description: str
    format_name: str
    extension: str

    def export(
        self,
        triage: Any,
        annotations: list[Any],
        lineage: Any = None,
        **options: Any,
    ) -> str: ...


@runtime_checkable
class PostAnnotationHook(Protocol):
    """Lifecycle hook invoked after an annotation is recorded for a sample."""

    name: str
    version: str
    description: str

    def on_annotation(self, sample_sha256: str, annotation: Any) -> None: ...


# ---------------------------------------------------------------------------
# Declarative Rule Inspector
# ---------------------------------------------------------------------------


class DeclarativeRuleInspector:
    """``InspectorPlugin`` adapter backed by a zero-code ``DeclarativeRuleSpec``."""

    def __init__(self, spec: DeclarativeRuleSpec) -> None:
        self.spec: DeclarativeRuleSpec = spec
        self.name: str = spec.name
        self.version: str = spec.version
        self.description: str = spec.description or f"Declarative rule '{spec.name}'"
        self.priority: int = spec.priority

        self._magic_bytes: bytes | None = (
            bytes.fromhex(spec.magic_hex) if spec.magic_hex is not None else None
        )
        self._magic_ascii_bytes: bytes | None = (
            spec.magic_ascii.encode("utf-8") if spec.magic_ascii else None
        )
        self._extensions: frozenset[str] = frozenset(spec.extensions)
        self._contains_markers: list[tuple[str, bytes]] = [
            (marker, marker.encode("utf-8")) for marker in spec.contains_ascii
        ]

    def _has_criteria(self) -> bool:
        return bool(
            self._extensions
            or self._magic_bytes is not None
            or self._magic_ascii_bytes is not None
            or self._contains_markers
        )

    def _read_bounded(self, path: Path) -> tuple[bytes, int] | None:
        try:
            if not path.is_file():
                return None
            size = path.stat().st_size
            with path.open("rb") as fh:
                data = fh.read(_RULE_READ_LIMIT)
            return data, size
        except OSError:
            return None

    def _evaluate(self, path: Path) -> dict[str, Any]:
        loaded = self._read_bounded(path)
        if loaded is None:
            return {
                "matched": False,
                "rule_name": self.name,
                "size": 0,
                "magic_offset": self.spec.magic_offset,
                "preview_hex": "",
                "matched_markers": [],
            }

        data, size = loaded
        offset = self.spec.magic_offset
        preview = data[offset : offset + _PREVIEW_LEN].hex() if offset < len(data) else ""
        matched_markers = [
            marker for marker, marker_bytes in self._contains_markers if marker_bytes in data
        ]

        matched = self._has_criteria()
        if matched and self._extensions and path.suffix.lower() not in self._extensions:
            matched = False
        if matched and self._magic_bytes is not None:
            end = offset + len(self._magic_bytes)
            if len(data) < end or data[offset:end] != self._magic_bytes:
                matched = False
        if matched and self._magic_ascii_bytes is not None:
            end = offset + len(self._magic_ascii_bytes)
            if len(data) < end or data[offset:end] != self._magic_ascii_bytes:
                matched = False
        if matched and self._contains_markers and len(matched_markers) != len(self._contains_markers):
            matched = False

        return {
            "matched": matched,
            "rule_name": self.name,
            "size": size,
            "magic_offset": offset,
            "preview_hex": preview,
            "matched_markers": matched_markers,
        }

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        if not self._has_criteria():
            return False
        if self._extensions and path.suffix.lower() not in self._extensions:
            return False
        if (
            self._magic_bytes is None
            and self._magic_ascii_bytes is None
            and not self._contains_markers
        ):
            return path.is_file()
        return bool(self._evaluate(path)["matched"])

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        details = self._evaluate(path)
        if not details["matched"]:
            return None

        summary = self.spec.summary or f"Matched declarative rule '{self.name}' on {path.name}"
        finding = HeuristicFinding(
            kind=self.spec.finding_kind,
            severity=self.spec.severity,
            summary=summary,
            evidence={
                "rule_name": self.name,
                "magic_offset": self.spec.magic_offset,
                "matched_markers": details["matched_markers"],
                "file_format": metadata.file_format,
            },
        )

        recommended_action: dict[str, Any] | None = None
        if self.spec.recommended_tool or self.spec.cli_hint:
            recommended_action = {
                "priority": self.priority,
                "tool": self.spec.recommended_tool or "plugin_inspect",
                "cli_hint": self.spec.cli_hint
                or f"rikune plugins inspect {self.name} {path.name}",
                "reason": summary,
            }

        return PluginTriageOutput(
            extra_key=f"rule_{self.name}",
            extra_value=details,
            findings=[finding],
            recommended_action=recommended_action,
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return self._evaluate(path)


# ---------------------------------------------------------------------------
# Microkernel Plugin Registry
# ---------------------------------------------------------------------------


class PluginRegistry:
    """Fault-isolated microkernel registry for built-in and external Rikune plugins."""

    def __init__(
        self,
        plugin_dir: Path | None = None,
        allow_external: bool = True,
    ) -> None:
        self.plugin_dir: Path = (
            Path(plugin_dir).expanduser().resolve()
            if plugin_dir is not None
            else _default_plugin_dir()
        )
        self._allow_external: bool = bool(allow_external)
        self._external_discovered: bool = False
        self._active_source: str = "builtin"
        self._disabled_names: set[str] | None = None

        self._inspectors: dict[str, tuple[InspectorPlugin, PluginDescriptor]] = {}
        self._backends: dict[str, tuple[BackendPlugin, PluginDescriptor]] = {}
        self._stubs: dict[str, tuple[StubPlugin, PluginDescriptor]] = {}
        self._tools: dict[str, tuple[ToolPlugin, PluginDescriptor]] = {}
        self._deobf_passes: dict[str, tuple[DeobfPassPlugin, PluginDescriptor]] = {}
        self._exporters: dict[str, tuple[ExporterPlugin, PluginDescriptor]] = {}
        self._hooks: dict[str, tuple[PostAnnotationHook, PluginDescriptor]] = {}
        self._errors: list[PluginLoadError] = []

    @property
    def plugins_disabled(self) -> bool:
        """Whether external plugin discovery is disabled via flag or environment."""
        return (not self._allow_external) or _env_plugins_disabled()

    @property
    def _config_path(self) -> Path:
        return self.plugin_dir / _CONFIG_FILENAME

    # -- Plugin Governance (persisted in plugin_dir/_config.json) -----------

    def _get_disabled_names(self) -> set[str]:
        if self._disabled_names is not None:
            return self._disabled_names

        disabled: set[str] = set()
        config_path = self._config_path
        if config_path.is_file():
            try:
                raw: Any = json.loads(config_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    raw_disabled = raw.get("disabled", [])
                    if isinstance(raw_disabled, list):
                        disabled = {
                            str(item).strip() for item in raw_disabled if str(item).strip()
                        }
            except Exception as exc:
                self._errors.append(
                    PluginLoadError(
                        source=str(config_path),
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )

        self._disabled_names = disabled
        return self._disabled_names

    def _save_disabled_names(self, disabled: set[str]) -> None:
        self.plugin_dir.mkdir(parents=True, exist_ok=True)
        payload = {"disabled": sorted(disabled)}
        self._config_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def _set_plugin_enabled_state(self, name: str, *, enabled: bool) -> bool:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Plugin name must be a non-empty string")

        disabled = self._get_disabled_names()
        if enabled:
            disabled.discard(clean_name)
        else:
            disabled.add(clean_name)
        self._save_disabled_names(disabled)

        matched = False
        stores: tuple[dict[str, tuple[Any, PluginDescriptor]], ...] = (
            self._inspectors,
            self._backends,
            self._stubs,
            self._tools,
            self._deobf_passes,
            self._exporters,
            self._hooks,
        )
        for store in stores:
            entry = store.get(clean_name)
            if entry is not None:
                entry[1].enabled = enabled
                matched = True
        return matched

    def disable_plugin(self, name: str) -> bool:
        """Disable a plugin by name and persist the state in ``_config.json``."""
        return self._set_plugin_enabled_state(name, enabled=False)

    def enable_plugin(self, name: str) -> bool:
        """Enable a plugin by name and persist the state in ``_config.json``."""
        return self._set_plugin_enabled_state(name, enabled=True)

    # -- Explicit registration (PyInstaller-safe, zero reflection) ----------

    def _build_descriptor(
        self,
        plugin: Any,
        kind: PluginKind,
        source: str | None,
    ) -> PluginDescriptor:
        raw_name = getattr(plugin, "name", "")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ValueError(f"{kind} plugin must define a non-empty string 'name'")
        clean_name = raw_name.strip()
        version = str(getattr(plugin, "version", "1.0.0"))
        description = str(getattr(plugin, "description", ""))
        priority = (
            int(getattr(plugin, "priority", 50))
            if kind in ("inspector", "deobf_pass")
            else 50
        )
        effective_source = source if source is not None else self._active_source
        enabled = clean_name not in self._get_disabled_names()
        return PluginDescriptor(
            name=clean_name,
            kind=kind,
            version=version,
            description=description,
            source=effective_source,
            enabled=enabled,
            priority=priority,
        )

    def register_inspector(
        self,
        plugin: InspectorPlugin,
        *,
        source: str | None = None,
    ) -> PluginDescriptor:
        descriptor = self._build_descriptor(plugin, "inspector", source)
        self._inspectors[descriptor.name] = (plugin, descriptor)
        return descriptor

    def register_backend(
        self,
        plugin: BackendPlugin,
        *,
        source: str | None = None,
    ) -> PluginDescriptor:
        descriptor = self._build_descriptor(plugin, "backend", source)
        self._backends[descriptor.name] = (plugin, descriptor)
        return descriptor

    def register_stub(
        self,
        plugin: StubPlugin,
        *,
        source: str | None = None,
    ) -> PluginDescriptor:
        descriptor = self._build_descriptor(plugin, "stub", source)
        self._stubs[descriptor.name] = (plugin, descriptor)
        return descriptor

    def register_tool(
        self,
        plugin: ToolPlugin,
        *,
        source: str | None = None,
    ) -> PluginDescriptor:
        descriptor = self._build_descriptor(plugin, "tool", source)
        self._tools[descriptor.name] = (plugin, descriptor)
        return descriptor

    def register_deobf_pass(
        self,
        plugin: DeobfPassPlugin,
        *,
        source: str | None = None,
    ) -> PluginDescriptor:
        target = getattr(plugin, "target", None)
        if target not in _VALID_DEOBF_TARGETS:
            raise ValueError(
                f"deobf_pass plugin target must be one of {sorted(_VALID_DEOBF_TARGETS)}, got {target!r}"
            )
        descriptor = self._build_descriptor(plugin, "deobf_pass", source)
        self._deobf_passes[descriptor.name] = (plugin, descriptor)
        return descriptor

    def register_exporter(
        self,
        plugin: ExporterPlugin,
        *,
        source: str | None = None,
    ) -> PluginDescriptor:
        format_name = getattr(plugin, "format_name", "")
        if not isinstance(format_name, str) or not format_name.strip():
            raise ValueError("exporter plugin must define a non-empty string 'format_name'")
        descriptor = self._build_descriptor(plugin, "exporter", source)
        self._exporters[descriptor.name] = (plugin, descriptor)
        return descriptor

    def register_hook(
        self,
        plugin: PostAnnotationHook,
        *,
        source: str | None = None,
    ) -> PluginDescriptor:
        descriptor = self._build_descriptor(plugin, "hook", source)
        self._hooks[descriptor.name] = (plugin, descriptor)
        return descriptor

    # -- External discovery (entry points + plugin_dir scripts & rules) -----

    def discover_external(self) -> None:
        """Idempotently load entry points, ``plugin_dir/*.py`` scripts, and declarative rule files."""
        if self.plugins_disabled or self._external_discovered:
            return
        self._external_discovered = True
        self._discover_entry_points()
        self._discover_local_scripts()
        self._discover_declarative_rules()

    def _discover_entry_points(self) -> None:
        try:
            entries = list(importlib.metadata.entry_points(group=PLUGIN_ENTRYPOINT_GROUP))
        except Exception as exc:
            self._errors.append(
                PluginLoadError(
                    source=f"entrypoint:{PLUGIN_ENTRYPOINT_GROUP}",
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
            return

        prev_source = self._active_source
        self._active_source = "entrypoint"
        try:
            for ep in entries:
                origin = f"entrypoint:{ep.name}"
                try:
                    loaded = ep.load()
                    self._load_target(loaded, source="entrypoint", origin=origin)
                except Exception as exc:
                    self._errors.append(
                        PluginLoadError(source=origin, error=f"{type(exc).__name__}: {exc}")
                    )
        finally:
            self._active_source = prev_source

    def _discover_local_scripts(self) -> None:
        if not self.plugin_dir.is_dir():
            return

        prev_source = self._active_source
        self._active_source = "local_file"
        try:
            for script_path in sorted(self.plugin_dir.glob("*.py")):
                if script_path.name.startswith("_") or not script_path.is_file():
                    continue
                origin = str(script_path)
                try:
                    module = self._import_script(script_path)
                    self._load_module(module, source="local_file", origin=origin)
                except Exception as exc:
                    self._errors.append(
                        PluginLoadError(source=origin, error=f"{type(exc).__name__}: {exc}")
                    )
        finally:
            self._active_source = prev_source

    def _discover_declarative_rules(self) -> None:
        if not self.plugin_dir.is_dir():
            return

        rule_files = sorted(
            p
            for p in self.plugin_dir.iterdir()
            if p.is_file()
            and not p.name.startswith("_")
            and p.suffix.lower() in (".yaml", ".yml", ".json")
        )
        if not rule_files:
            return

        prev_source = self._active_source
        self._active_source = "declarative_rule"
        try:
            for rule_path in rule_files:
                origin = str(rule_path)
                try:
                    text = rule_path.read_text(encoding="utf-8")
                    if rule_path.suffix.lower() == ".json":
                        parsed: Any = json.loads(text)
                        if not isinstance(parsed, dict):
                            raise ValueError("Declarative rule JSON must be a JSON object")
                        raw_spec = parsed
                    else:
                        raw_spec = parse_simple_yaml(text)
                    spec = DeclarativeRuleSpec.model_validate(raw_spec)
                    self.register_inspector(
                        DeclarativeRuleInspector(spec),
                        source="declarative_rule",
                    )
                except Exception as exc:
                    self._errors.append(
                        PluginLoadError(source=origin, error=f"{type(exc).__name__}: {exc}")
                    )
        finally:
            self._active_source = prev_source

    def _import_script(self, script_path: Path) -> types.ModuleType:
        resolved = str(script_path.resolve())
        digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:12]
        safe_stem = _IDENT_SPLIT_RE.sub("_", script_path.stem).strip("_") or "plugin"
        module_name = f"_rikune_plugin_{safe_stem}_{digest}"
        spec = importlib.util.spec_from_file_location(module_name, script_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Could not create module spec for {script_path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception:
            sys.modules.pop(module_name, None)
            raise
        return module

    def _load_target(self, target: Any, *, source: str, origin: str) -> None:
        if isinstance(target, types.ModuleType):
            self._load_module(target, source=source, origin=origin)
            return
        if self._try_register_plugin_instance(target, source=source):
            return
        if isinstance(target, type):
            instance = target()
            if self._try_register_plugin_instance(instance, source=source):
                return
            raise TypeError(
                f"Plugin class {target.__name__!r} from {origin} does not implement a Rikune plugin protocol"
            )
        if callable(target):
            target(self)
            return
        if isinstance(target, (list, tuple)):
            self._register_many(target, source=source, origin=origin)
            return
        raise TypeError(
            f"Unsupported plugin entry point object from {origin}: {type(target).__name__}"
        )

    def _load_module(self, module: types.ModuleType, *, source: str, origin: str) -> None:
        handled = False

        register_fn = getattr(module, "register", None)
        if callable(register_fn):
            register_fn(self)
            handled = True

        single = getattr(module, "PLUGIN", None)
        if single is not None:
            self._register_object(single, source=source, origin=origin)
            handled = True

        multiple = getattr(module, "PLUGINS", None)
        if multiple is not None:
            if not isinstance(multiple, Iterable) or isinstance(multiple, (str, bytes)):
                raise TypeError(f"PLUGINS in {origin} must be an iterable of plugin objects")
            self._register_many(multiple, source=source, origin=origin)
            handled = True

        if not handled:
            raise ValueError(
                f"Plugin module {origin} defines none of register(), PLUGIN, or PLUGINS"
            )

    def _register_many(self, items: Iterable[Any], *, source: str, origin: str) -> None:
        for item in items:
            self._register_object(item, source=source, origin=origin)

    def _register_object(self, obj: Any, *, source: str, origin: str) -> None:
        candidate = obj() if isinstance(obj, type) else obj
        if not self._try_register_plugin_instance(candidate, source=source):
            raise TypeError(
                f"Object {candidate!r} from {origin} does not implement any Rikune plugin protocol"
            )

    def _try_register_plugin_instance(self, obj: Any, *, source: str) -> bool:
        matched = False
        if isinstance(obj, InspectorPlugin) or (
            callable(getattr(obj, "can_handle", None))
            and callable(getattr(obj, "triage", None))
            and callable(getattr(obj, "inspect", None))
        ):
            self.register_inspector(obj, source=source)
            matched = True
        if isinstance(obj, BackendPlugin) or callable(getattr(obj, "create_backend", None)):
            self.register_backend(obj, source=source)
            matched = True
        if isinstance(obj, StubPlugin) or callable(getattr(obj, "register_stubs", None)):
            self.register_stub(obj, source=source)
            matched = True
        if isinstance(obj, ToolPlugin) or callable(getattr(obj, "execute", None)):
            self.register_tool(obj, source=source)
            matched = True
        if isinstance(obj, DeobfPassPlugin) or (
            callable(getattr(obj, "apply", None))
            and isinstance(getattr(obj, "target", None), str)
        ):
            self.register_deobf_pass(obj, source=source)
            matched = True
        if isinstance(obj, ExporterPlugin) or (
            callable(getattr(obj, "export", None))
            and isinstance(getattr(obj, "format_name", None), str)
        ):
            self.register_exporter(obj, source=source)
            matched = True
        if isinstance(obj, PostAnnotationHook) or callable(getattr(obj, "on_annotation", None)):
            self.register_hook(obj, source=source)
            matched = True
        return matched

    # -- Introspection & Lookup ---------------------------------------------

    def list_plugins(self, kind: str | None = None) -> list[PluginDescriptor]:
        """List registered plugin descriptors, optionally filtered by ``kind``."""
        if kind is not None and kind not in _VALID_KINDS:
            return []

        descriptors: list[PluginDescriptor] = []
        if kind in (None, "inspector"):
            descriptors.extend(desc for _, desc in self._inspectors.values())
        if kind in (None, "backend"):
            descriptors.extend(desc for _, desc in self._backends.values())
        if kind in (None, "stub"):
            descriptors.extend(desc for _, desc in self._stubs.values())
        if kind in (None, "tool"):
            descriptors.extend(desc for _, desc in self._tools.values())
        if kind in (None, "deobf_pass"):
            descriptors.extend(desc for _, desc in self._deobf_passes.values())
        if kind in (None, "exporter"):
            descriptors.extend(desc for _, desc in self._exporters.values())
        if kind in (None, "hook"):
            descriptors.extend(desc for _, desc in self._hooks.values())

        descriptors.sort(key=lambda d: (_KIND_ORDER[d.kind], d.priority, d.name))
        return descriptors

    def status(self) -> PluginRegistryStatus:
        """Return a Pydantic status snapshot of all registered plugins and errors."""
        plugins = self.list_plugins()
        return PluginRegistryStatus(
            plugins_disabled=self.plugins_disabled,
            plugin_dir=str(self.plugin_dir),
            loaded_count=len(plugins),
            plugins=plugins,
            errors=list(self._errors),
        )

    def doctor(self) -> PluginDoctorReport:
        """Verify protocol conformance and health across all registered plugins."""
        entries: list[tuple[Any, PluginDescriptor]] = [
            *self._inspectors.values(),
            *self._backends.values(),
            *self._stubs.values(),
            *self._tools.values(),
            *self._deobf_passes.values(),
            *self._exporters.values(),
            *self._hooks.values(),
        ]
        entries.sort(key=lambda item: (_KIND_ORDER[item[1].kind], item[1].priority, item[1].name))

        checks: list[PluginDoctorCheck] = []
        for plugin, desc in entries:
            issues = self._check_plugin_health(plugin, desc)
            checks.append(
                PluginDoctorCheck(
                    name=desc.name,
                    kind=desc.kind,
                    source=desc.source,
                    enabled=desc.enabled,
                    ok=len(issues) == 0,
                    issues=issues,
                )
            )

        total_plugins = len(checks)
        enabled_count = sum(1 for c in checks if c.enabled)
        disabled_count = total_plugins - enabled_count
        errors = list(self._errors)
        error_count = len(errors)
        healthy = error_count == 0 and all(c.ok for c in checks)

        return PluginDoctorReport(
            healthy=healthy,
            plugins_disabled=self.plugins_disabled,
            plugin_dir=str(self.plugin_dir),
            total_plugins=total_plugins,
            enabled_count=enabled_count,
            disabled_count=disabled_count,
            error_count=error_count,
            checks=checks,
            errors=errors,
        )

    @staticmethod
    def _check_plugin_health(plugin: Any, desc: PluginDescriptor) -> list[str]:
        issues: list[str] = []
        if not isinstance(getattr(plugin, "name", None), str) or not getattr(plugin, "name", "").strip():
            issues.append("missing or invalid 'name' attribute")
        if not isinstance(getattr(plugin, "version", None), str):
            issues.append("missing or non-string 'version' attribute")
        if not isinstance(getattr(plugin, "description", None), str):
            issues.append("missing or non-string 'description' attribute")

        kind = desc.kind
        if kind == "inspector":
            if not isinstance(getattr(plugin, "priority", None), int):
                issues.append("inspector missing integer 'priority' attribute")
            for method_name in ("can_handle", "triage", "inspect"):
                if not callable(getattr(plugin, method_name, None)):
                    issues.append(f"inspector missing callable '{method_name}'")
        elif kind == "backend":
            if not callable(getattr(plugin, "create_backend", None)):
                issues.append("backend missing callable 'create_backend'")
        elif kind == "stub":
            if not callable(getattr(plugin, "register_stubs", None)):
                issues.append("stub missing callable 'register_stubs'")
        elif kind == "tool":
            if not callable(getattr(plugin, "execute", None)):
                issues.append("tool missing callable 'execute'")
        elif kind == "deobf_pass":
            if getattr(plugin, "target", None) not in _VALID_DEOBF_TARGETS:
                issues.append("deobf_pass 'target' must be one of 'js', 'cfg', 'mba'")
            if not isinstance(getattr(plugin, "priority", None), int):
                issues.append("deobf_pass missing integer 'priority' attribute")
            if not callable(getattr(plugin, "apply", None)):
                issues.append("deobf_pass missing callable 'apply'")
        elif kind == "exporter":
            fmt = getattr(plugin, "format_name", None)
            if not isinstance(fmt, str) or not fmt.strip():
                issues.append("exporter missing non-empty string 'format_name'")
            ext = getattr(plugin, "extension", None)
            if not isinstance(ext, str) or not ext.strip():
                issues.append("exporter missing non-empty string 'extension'")
            if not callable(getattr(plugin, "export", None)):
                issues.append("exporter missing callable 'export'")
        elif kind == "hook" and not callable(getattr(plugin, "on_annotation", None)):
            issues.append("hook missing callable 'on_annotation'")

        return issues

    def get_inspector(self, name: str) -> InspectorPlugin | None:
        entry = self._inspectors.get(name)
        return entry[0] if entry is not None else None

    def get_backend(self, name: str) -> BackendPlugin | None:
        entry = self._backends.get(name)
        return entry[0] if entry is not None else None

    def get_stub(self, name: str) -> StubPlugin | None:
        entry = self._stubs.get(name)
        return entry[0] if entry is not None else None

    def get_tool(self, name: str) -> ToolPlugin | None:
        entry = self._tools.get(name)
        return entry[0] if entry is not None else None

    def get_deobf_pass(self, name: str) -> DeobfPassPlugin | None:
        entry = self._deobf_passes.get(name)
        return entry[0] if entry is not None else None

    def get_hook(self, name: str) -> PostAnnotationHook | None:
        entry = self._hooks.get(name)
        return entry[0] if entry is not None else None

    def get_exporter(self, format_name: str) -> ExporterPlugin | None:
        """Return the enabled ``ExporterPlugin`` matching ``format_name`` (case-insensitive)."""
        wanted = format_name.strip().lower()
        if not wanted:
            return None
        for plugin, descriptor in sorted(
            self._exporters.values(), key=lambda item: item[1].name
        ):
            if not descriptor.enabled:
                continue
            if plugin.format_name.strip().lower() == wanted:
                return plugin
        return None

    def list_exporter_formats(self) -> list[str]:
        """Return sorted format names for all enabled ``ExporterPlugin`` instances."""
        formats: set[str] = set()
        for plugin, descriptor in self._exporters.values():
            if not descriptor.enabled:
                continue
            fmt = plugin.format_name.strip()
            if fmt:
                formats.add(fmt)
        return sorted(formats)

    # -- Execution Helpers --------------------------------------------------

    def run_triage_inspectors(
        self,
        path: Path,
        metadata: BinaryMetadata,
        *,
        only_external: bool = False,
    ) -> list[PluginTriageOutput]:
        """Run matching inspector plugins in priority order with per-plugin fault isolation."""
        ordered = sorted(
            self._inspectors.values(),
            key=lambda item: (item[1].priority, item[1].name),
        )
        outputs: list[PluginTriageOutput] = []
        for plugin, descriptor in ordered:
            if not descriptor.enabled:
                continue
            if only_external and descriptor.source == "builtin":
                continue
            try:
                if not plugin.can_handle(path, metadata):
                    continue
                result = plugin.triage(path, metadata)
                if result is None:
                    continue
                if isinstance(result, PluginTriageOutput):
                    outputs.append(result)
                else:
                    outputs.append(PluginTriageOutput.model_validate(result))
            except Exception as exc:
                self._errors.append(
                    PluginLoadError(
                        source=f"inspector:{descriptor.name}",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return outputs

    def run_inspector(
        self,
        name: str,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        """Invoke a named inspector plugin's deep ``inspect()`` method."""
        entry = self._inspectors.get(name)
        if entry is None:
            raise KeyError(
                f"Unknown inspector plugin '{name}'. Registered: {sorted(self._inspectors)}"
            )
        plugin, descriptor = entry
        if not descriptor.enabled:
            raise RuntimeError(f"Plugin '{name}' is disabled.")
        return plugin.inspect(path, metadata=metadata, **options)

    def run_tool(
        self,
        name: str,
        engine: Any,
        sample: str | None = None,
        **params: Any,
    ) -> dict[str, Any]:
        """Invoke a named tool plugin's ``execute()`` method."""
        entry = self._tools.get(name)
        if entry is None:
            raise KeyError(f"Unknown tool plugin '{name}'. Registered: {sorted(self._tools)}")
        plugin, descriptor = entry
        if not descriptor.enabled:
            raise RuntimeError(f"Plugin '{name}' is disabled.")
        return plugin.execute(engine, sample=sample, **params)

    def apply_backends(self, backend_registry: Any, config: Any) -> list[str]:
        """Instantiate and register all enabled ``BackendPlugin`` instances into ``backend_registry``."""
        registered: list[str] = []
        for plugin, descriptor in sorted(self._backends.values(), key=lambda item: item[1].name):
            if not descriptor.enabled:
                continue
            try:
                backend = plugin.create_backend(config)
                if backend is not None:
                    backend_registry.register(backend)
                    registered.append(descriptor.name)
            except Exception as exc:
                self._errors.append(
                    PluginLoadError(
                        source=f"backend:{descriptor.name}",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return registered

    def apply_stubs(self, stub_registry: dict[str, Any]) -> list[str]:
        """Register custom stubs from all enabled ``StubPlugin`` instances into ``stub_registry``."""
        applied: list[str] = []
        for plugin, descriptor in sorted(self._stubs.values(), key=lambda item: item[1].name):
            if not descriptor.enabled:
                continue
            try:
                plugin.register_stubs(stub_registry)
                applied.append(descriptor.name)
            except Exception as exc:
                self._errors.append(
                    PluginLoadError(
                        source=f"stub:{descriptor.name}",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return applied

    def run_deobf_passes(
        self,
        target: DeobfTarget,
        content: Any,
        context: dict[str, Any] | None = None,
    ) -> tuple[Any, list[str]]:
        """Run enabled ``DeobfPassPlugin`` passes for ``target`` in priority order."""
        ctx: dict[str, Any] = context if context is not None else {}
        ordered = sorted(
            self._deobf_passes.values(),
            key=lambda item: (item[1].priority, item[1].name),
        )
        current = content
        applied: list[str] = []
        for plugin, descriptor in ordered:
            if not descriptor.enabled:
                continue
            if plugin.target != target:
                continue
            try:
                new_content, changed = plugin.apply(current, ctx)
                if changed:
                    current = new_content
                    applied.append(descriptor.name)
            except Exception as exc:
                self._errors.append(
                    PluginLoadError(
                        source=f"deobf_pass:{descriptor.name}",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return current, applied

    def fire_post_annotation(
        self,
        sample_sha256: str,
        annotation: Any,
    ) -> list[str]:
        """Invoke all enabled ``PostAnnotationHook`` plugins with fault isolation."""
        ran: list[str] = []
        for plugin, descriptor in sorted(self._hooks.values(), key=lambda item: item[1].name):
            if not descriptor.enabled:
                continue
            try:
                plugin.on_annotation(sample_sha256, annotation)
                ran.append(descriptor.name)
            except Exception as exc:
                self._errors.append(
                    PluginLoadError(
                        source=f"hook:{descriptor.name}",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return ran


# ---------------------------------------------------------------------------
# Scaffolding Helper
# ---------------------------------------------------------------------------


def scaffold_plugin_template(
    name: str,
    kind: ScaffoldKind = "inspector",
) -> str:
    """Return a ready-to-drop Python plugin or declarative YAML rule skeleton."""
    clean_name = name.strip()
    if not clean_name:
        raise ValueError("Plugin name must be a non-empty string")
    if kind not in _VALID_SCAFFOLD_KINDS:
        raise ValueError(
            f"Unsupported plugin kind '{kind}'. Expected one of: {sorted(_VALID_SCAFFOLD_KINDS)}"
        )

    if kind == "rule_yaml":
        return f"""# Rikune declarative rule plugin: {clean_name}
name: {json.dumps(clean_name)}
version: "1.0.0"
description: {json.dumps(f"Declarative format/signature rule for {clean_name}")}
priority: 50
magic_hex: "52494b55"
magic_offset: 0
extensions:
  - .bin
contains_ascii:
  - "RIKUNE"
finding_kind: "custom_rule_match"
severity: "info"
summary: {json.dumps(f"Matched declarative rule '{clean_name}'")}
recommended_tool: "plugin_inspect"
cli_hint: {json.dumps(f"rikune plugins inspect {clean_name} <sample>")}
"""

    if kind == "inspector":
        cls_name = _to_class_name(clean_name, "Inspector")
        desc = f"Custom inspector plugin for {clean_name}"
        return f'''"""Rikune inspector plugin: {clean_name}."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rikune.core.models import BinaryMetadata, HeuristicFinding
from rikune.core.plugins import PluginTriageOutput


class {cls_name}:
    name = {clean_name!r}
    version = "1.0.0"
    description = {desc!r}
    priority = 50

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return path.is_file()

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        return PluginTriageOutput(
            extra_key={clean_name!r},
            extra_value={{"size": path.stat().st_size, "format": metadata.file_format}},
            findings=[
                HeuristicFinding(
                    kind={clean_name!r},
                    severity="info",
                    summary=f"Inspected {{path.name}} with {clean_name}",
                )
            ],
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return {{"plugin": self.name, "path": str(path), "options": options}}


PLUGIN = {cls_name}()
'''

    if kind == "backend":
        cls_name = _to_class_name(clean_name, "BackendPlugin")
        desc = f"Custom decompiler backend plugin for {clean_name}"
        return f'''"""Rikune backend plugin: {clean_name}."""

from __future__ import annotations

from typing import Any


class {cls_name}:
    name = {clean_name!r}
    version = "1.0.0"
    description = {desc!r}

    def create_backend(self, config: Any) -> Any:
        """Return a DecompilerBackend-compatible object using ``config``."""
        raise NotImplementedError("Implement create_backend() to return your backend instance")


PLUGIN = {cls_name}()
'''

    if kind == "stub":
        cls_name = _to_class_name(clean_name, "StubPlugin")
        desc = f"Custom Unicorn API stub plugin for {clean_name}"
        stub_key = f"{clean_name}_stub"
        return f'''"""Rikune Unicorn stub plugin: {clean_name}."""

from __future__ import annotations

from typing import Any


class {cls_name}:
    name = {clean_name!r}
    version = "1.0.0"
    description = {desc!r}

    def register_stubs(self, stub_registry: dict[str, Any]) -> None:
        def custom_stub(emu: Any, *args: Any) -> int:
            return 0

        stub_registry[{stub_key!r}] = custom_stub


PLUGIN = {cls_name}()
'''

    if kind == "deobf_pass":
        cls_name = _to_class_name(clean_name, "DeobfPass")
        desc = f"Custom deobfuscation pass plugin for {clean_name}"
        return f'''"""Rikune deobfuscation pass plugin: {clean_name}."""

from __future__ import annotations

from typing import Any, Literal


class {cls_name}:
    name = {clean_name!r}
    version = "1.0.0"
    description = {desc!r}
    target: Literal["js", "cfg", "mba"] = "js"
    priority = 50

    def apply(self, content: Any, context: dict[str, Any]) -> tuple[Any, bool]:
        return content, False


PLUGIN = {cls_name}()
'''

    if kind == "exporter":
        cls_name = _to_class_name(clean_name, "Exporter")
        desc = f"Custom report exporter plugin for {clean_name}"
        fmt = _IDENT_SPLIT_RE.sub("_", clean_name).strip("_").lower() or "custom"
        ext = f".{fmt}.json"
        return f'''"""Rikune exporter plugin: {clean_name}."""

from __future__ import annotations

import json
from typing import Any


class {cls_name}:
    name = {clean_name!r}
    version = "1.0.0"
    description = {desc!r}
    format_name = {fmt!r}
    extension = {ext!r}

    def export(
        self,
        triage: Any,
        annotations: list[Any],
        lineage: Any = None,
        **options: Any,
    ) -> str:
        return json.dumps(
            {{
                "format": self.format_name,
                "triage": triage,
                "annotations": annotations,
                "lineage": lineage,
            }},
            indent=2,
            default=str,
        )


PLUGIN = {cls_name}()
'''

    if kind == "hook":
        cls_name = _to_class_name(clean_name, "Hook")
        desc = f"Custom post-annotation lifecycle hook for {clean_name}"
        return f'''"""Rikune post-annotation hook plugin: {clean_name}."""

from __future__ import annotations

from typing import Any


class {cls_name}:
    name = {clean_name!r}
    version = "1.0.0"
    description = {desc!r}

    def on_annotation(self, sample_sha256: str, annotation: Any) -> None:
        return None


PLUGIN = {cls_name}()
'''

    cls_name = _to_class_name(clean_name, "ToolPlugin")
    desc = f"Custom tool plugin for {clean_name}"
    return f'''"""Rikune tool plugin: {clean_name}."""

from __future__ import annotations

from typing import Any


class {cls_name}:
    name = {clean_name!r}
    version = "1.0.0"
    description = {desc!r}

    def execute(
        self,
        engine: Any,
        sample: str | None = None,
        **params: Any,
    ) -> dict[str, Any]:
        return {{
            "plugin": self.name,
            "sample": sample,
            "params": params,
        }}


PLUGIN = {cls_name}()
'''


__all__ = [
    "PLUGIN_ENTRYPOINT_GROUP",
    "BackendPlugin",
    "DeclarativeRuleInspector",
    "DeclarativeRuleSpec",
    "DeobfPassPlugin",
    "DeobfTarget",
    "ExporterPlugin",
    "InspectorPlugin",
    "PluginDescriptor",
    "PluginDoctorCheck",
    "PluginDoctorReport",
    "PluginKind",
    "PluginLoadError",
    "PluginRegistry",
    "PluginRegistryStatus",
    "PluginTriageOutput",
    "PostAnnotationHook",
    "ScaffoldKind",
    "StubPlugin",
    "ToolPlugin",
    "parse_simple_yaml",
    "scaffold_plugin_template",
]
