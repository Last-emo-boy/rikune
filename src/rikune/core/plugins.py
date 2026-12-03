"""Microkernel & lightweight declarative plugin system for Rikune.

Supports four runtime-checkable extension protocols:
- ``InspectorPlugin``: format-specific triage & deep inspection
- ``BackendPlugin``: custom decompiler/analysis backend factories
- ``StubPlugin``: custom Unicorn API stubs & cipher handlers
- ``ToolPlugin``: custom high-level engine/CLI/MCP tools

Security guardrail: external plugin discovery ONLY loads installed Python entry
points under ``group="rikune.plugins"`` and user drop-in scripts located inside
the configured ``plugin_dir`` (default ``~/.rikune/plugins``). It NEVER scans
the current working directory or untrusted sample directories.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import os
import re
import sys
import types
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, Field

from rikune.core.models import BinaryMetadata, HeuristicFinding

PLUGIN_ENTRYPOINT_GROUP = "rikune.plugins"
PluginKind = Literal["inspector", "backend", "stub", "tool"]

_DISABLE_TRUTHY = frozenset({"1", "true", "yes"})
_KIND_ORDER: dict[str, int] = {
    "inspector": 0,
    "backend": 1,
    "stub": 2,
    "tool": 3,
}
_VALID_KINDS = frozenset(_KIND_ORDER)
_IDENT_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")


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

        self._inspectors: dict[str, tuple[InspectorPlugin, PluginDescriptor]] = {}
        self._backends: dict[str, tuple[BackendPlugin, PluginDescriptor]] = {}
        self._stubs: dict[str, tuple[StubPlugin, PluginDescriptor]] = {}
        self._tools: dict[str, tuple[ToolPlugin, PluginDescriptor]] = {}
        self._errors: list[PluginLoadError] = []

    @property
    def plugins_disabled(self) -> bool:
        """Whether external plugin discovery is disabled via flag or environment."""
        return (not self._allow_external) or _env_plugins_disabled()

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
        version = str(getattr(plugin, "version", "1.0.0"))
        description = str(getattr(plugin, "description", ""))
        priority = int(getattr(plugin, "priority", 50)) if kind == "inspector" else 50
        effective_source = source if source is not None else self._active_source
        return PluginDescriptor(
            name=raw_name.strip(),
            kind=kind,
            version=version,
            description=description,
            source=effective_source,
            enabled=True,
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

    # -- External discovery (entry points + trusted plugin_dir/*.py) --------

    def discover_external(self) -> None:
        """Idempotently load installed entry points and ``plugin_dir/*.py`` scripts."""
        if self.plugins_disabled or self._external_discovered:
            return
        self._external_discovered = True
        self._discover_entry_points()
        self._discover_local_scripts()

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
        raise TypeError(f"Unsupported plugin entry point object from {origin}: {type(target).__name__}")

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
            raise ValueError(f"Plugin module {origin} defines none of register(), PLUGIN, or PLUGINS")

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
        plugin = self.get_inspector(name)
        if plugin is None:
            raise KeyError(
                f"Unknown inspector plugin '{name}'. Registered: {sorted(self._inspectors)}"
            )
        return plugin.inspect(path, metadata=metadata, **options)

    def run_tool(
        self,
        name: str,
        engine: Any,
        sample: str | None = None,
        **params: Any,
    ) -> dict[str, Any]:
        """Invoke a named tool plugin's ``execute()`` method."""
        plugin = self.get_tool(name)
        if plugin is None:
            raise KeyError(f"Unknown tool plugin '{name}'. Registered: {sorted(self._tools)}")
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


# ---------------------------------------------------------------------------
# Scaffolding Helper
# ---------------------------------------------------------------------------


def scaffold_plugin_template(
    name: str,
    kind: PluginKind = "inspector",
) -> str:
    """Return a ready-to-drop Python plugin skeleton for ``~/.rikune/plugins/``."""
    clean_name = name.strip()
    if not clean_name:
        raise ValueError("Plugin name must be a non-empty string")
    if kind not in _VALID_KINDS:
        raise ValueError(f"Unsupported plugin kind '{kind}'. Expected one of: {sorted(_VALID_KINDS)}")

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
    "InspectorPlugin",
    "PluginDescriptor",
    "PluginKind",
    "PluginLoadError",
    "PluginRegistry",
    "PluginRegistryStatus",
    "PluginTriageOutput",
    "StubPlugin",
    "ToolPlugin",
    "scaffold_plugin_template",
]
