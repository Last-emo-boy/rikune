"""Unified built-in InspectorPlugin and ExporterPlugin adapters for Rikune.

Provides a single source of truth for all built-in domain triage/inspection
adapters and built-in report exporters (SARIF 2.1.0, STIX 2.1) so both the
PluginRegistry microkernel and standalone static triage share identical logic.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    HeuristicFinding,
    SampleLineageNode,
    StaticTriageReport,
)
from rikune.core.plugins import InspectorPlugin, PluginRegistry, PluginTriageOutput
from rikune.static.ai_artifact import detect_ai_artifact, inspect_ai_artifact
from rikune.static.app_bundle import detect_app_bundle, inspect_app_bundle
from rikune.static.exporters import export_sarif, export_stix
from rikune.static.firmware import inspect_firmware_bytes
from rikune.static.js_deobf import deobfuscate_js_file
from rikune.static.kernel_ir import detect_kernel_ir, inspect_kernel_ir
from rikune.static.macho_meta import inspect_macho_metadata
from rikune.static.managed import inspect_managed_binary
from rikune.static.protocol import ProtocolMode, inspect_protocol_file
from rikune.static.win_malware import inspect_win_malware

BUILTIN_PLUGIN_VERSION = "2.8.0"


# ---------------------------------------------------------------------------
# Built-in Inspector Plugins
# ---------------------------------------------------------------------------


class ManagedInspectorPlugin:
    """Built-in inspector for .NET CLR, Android APK, and Android DEX binaries."""

    name: str = "managed"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = ".NET CLR, Android APK & DEX managed binary metadata inspector"
    priority: int = 10

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return path.is_file()

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        managed_info = inspect_managed_binary(path)
        if not managed_info:
            return None

        if "dotnet" in managed_info:
            dn = managed_info["dotnet"]
            return PluginTriageOutput(
                extra_key="dotnet",
                extra_value=dn,
                findings=[
                    HeuristicFinding(
                        kind="managed_dotnet",
                        severity="medium" if dn.get("is_obfuscated_hint") else "info",
                        summary=(
                            f"Detected .NET CLR assembly ({dn.get('runtime_version', 'unknown')}) with "
                            f"{len(dn.get('type_names', []))} type(s) and {len(dn.get('user_strings', []))} #US string(s)."
                        ),
                        evidence={
                            "runtime_version": dn.get("runtime_version"),
                            "assembly_name": dn.get("assembly_name"),
                            "streams": dn.get("streams", []),
                            "is_obfuscated_hint": dn.get("is_obfuscated_hint", False),
                        },
                    )
                ],
            )

        if "apk" in managed_info:
            apk = managed_info["apk"]
            return PluginTriageOutput(
                extra_key="apk",
                extra_value=apk,
                findings=[
                    HeuristicFinding(
                        kind="managed_apk",
                        severity="info",
                        summary=(
                            f"Detected Android APK with {len(apk.get('dex_files', []))} DEX file(s) "
                            f"and {len(apk.get('native_libs', []))} native library(s)."
                        ),
                        evidence={
                            "dex_files": apk.get("dex_files", []),
                            "native_libs": apk.get("native_libs", [])[:12],
                        },
                    )
                ],
            )

        if "dex" in managed_info:
            dex = managed_info["dex"]
            return PluginTriageOutput(
                extra_key="dex",
                extra_value=dex,
                findings=[
                    HeuristicFinding(
                        kind="managed_dex",
                        severity="info",
                        summary=(
                            f"Detected Android DEX ({dex.get('version')}) with "
                            f"{dex.get('class_count', 0)} class(es)."
                        ),
                        evidence={"classes": dex.get("classes", [])[:12]},
                    )
                ],
            )

        return None

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return inspect_managed_binary(path)


class WinMalwareInspectorPlugin:
    """Built-in inspector for Windows PE API hashing, evasion stubs, overlays & resources."""

    name: str = "win_malware"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "Windows PE API hashing, evasion stubs, overlay & .rsrc inspector"
    priority: int = 15

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return metadata.file_format == "pe" and path.is_file()

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        win_rep = inspect_win_malware(path, metadata=metadata)
        if not (
            win_rep.api_hashes
            or win_rep.evasion_hits
            or win_rep.overlay
            or win_rep.suspicious_resources
        ):
            return None

        extra_value: dict[str, Any] = {
            "api_hash_count": len(win_rep.api_hashes),
            "api_hashes": [h.model_dump() for h in win_rep.api_hashes[:24]],
            "evasion_hits": [e.model_dump() for e in win_rep.evasion_hits[:16]],
            "overlay": win_rep.overlay.model_dump() if win_rep.overlay else None,
            "suspicious_resources": [r.model_dump() for r in win_rep.suspicious_resources[:12]],
        }
        findings: list[HeuristicFinding] = []
        if win_rep.api_hashes:
            apis = list(dict.fromkeys(h.api_name for h in win_rep.api_hashes))[:8]
            algos = list(dict.fromkeys(h.algorithm for h in win_rep.api_hashes))
            findings.append(
                HeuristicFinding(
                    kind="win_api_hashing",
                    severity="high",
                    summary=(
                        f"Detected {len(win_rep.api_hashes)} Win32 API hash constant(s) "
                        f"({', '.join(algos)}): {', '.join(apis)}."
                    ),
                    evidence={"algorithms": algos, "apis": apis},
                )
            )
        if win_rep.evasion_hits:
            ev_kinds = list(dict.fromkeys(e.kind for e in win_rep.evasion_hits))
            has_high = any(
                e.kind in ("heavens_gate", "direct_nt_syscall", "indirect_nt_syscall")
                for e in win_rep.evasion_hits
            )
            findings.append(
                HeuristicFinding(
                    kind="win_evasion",
                    severity="high" if has_high else "medium",
                    summary=(
                        f"Detected {len(win_rep.evasion_hits)} Windows evasion/loader technique(s): "
                        f"{', '.join(ev_kinds)}."
                    ),
                    evidence={"hits": [e.model_dump() for e in win_rep.evasion_hits[:8]]},
                )
            )
        if win_rep.overlay and (
            win_rep.overlay.entropy >= 6.8 or win_rep.overlay.magic_hint != "ascii_or_data"
        ):
            findings.append(
                HeuristicFinding(
                    kind="pe_overlay",
                    severity="medium" if win_rep.overlay.entropy >= 7.0 else "info",
                    summary=(
                        f"PE has {win_rep.overlay.size}-byte overlay at {hex(win_rep.overlay.offset)} "
                        f"(entropy={win_rep.overlay.entropy:.2f}, type={win_rep.overlay.magic_hint}); "
                        "use win_inspect to extract."
                    ),
                    evidence=win_rep.overlay.model_dump(),
                )
            )

        return PluginTriageOutput(
            extra_key="win_malware",
            extra_value=extra_value,
            findings=findings,
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        raw_hashes = options.get("resolve_hashes")
        resolve_hashes: list[int] | None = (
            [int(h) for h in raw_hashes] if isinstance(raw_hashes, (list, tuple)) else None
        )
        extract_overlay_to = options.get("extract_overlay_to")
        overlay_path = Path(extract_overlay_to) if extract_overlay_to is not None else None
        return inspect_win_malware(
            path,
            metadata=metadata,
            resolve_hashes=resolve_hashes,
            extract_overlay_to=overlay_path,
        ).model_dump()


class MachOMetaInspectorPlugin:
    """Built-in inspector for macOS/iOS Mach-O Objective-C 2.0, Swift 5+ & code signatures."""

    name: str = "macho_meta"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "macOS/iOS Mach-O Objective-C 2.0, Swift 5+ & Code-Signature Entitlements"
    priority: int = 15

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return metadata.file_format == "macho" and path.is_file()

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        macho_rep = inspect_macho_metadata(path, max_classes=64, max_cfstrings=64)
        if not (
            macho_rep.is_macho
            and (
                macho_rep.objc_classes
                or macho_rep.swift_types
                or macho_rep.objc_cfstrings
                or (macho_rep.code_signature and macho_rep.code_signature.signed)
            )
        ):
            return None

        sig = macho_rep.code_signature
        extra_value: dict[str, Any] = {
            "selected_arch": macho_rep.selected_arch,
            "available_arches": macho_rep.available_arches,
            "min_os": macho_rep.min_os,
            "objc_class_count": len(macho_rep.objc_classes),
            "objc_classes": [c.name for c in macho_rep.objc_classes[:24]],
            "swift_type_count": len(macho_rep.swift_types),
            "swift_types": [t.name for t in macho_rep.swift_types[:24]],
            "cfstring_count": len(macho_rep.objc_cfstrings),
            "signed": sig.signed if sig else False,
            "identifier": sig.identifier if sig else None,
            "team_id": sig.team_id if sig else None,
            "hardened_runtime": sig.hardened_runtime if sig else False,
            "notable_entitlements": sig.notable_entitlements if sig else [],
        }
        findings: list[HeuristicFinding] = []
        if macho_rep.objc_classes or macho_rep.swift_types:
            findings.append(
                HeuristicFinding(
                    kind="macho_objc_swift_meta",
                    severity="info",
                    summary=(
                        f"Recovered Mach-O runtime metadata: {len(macho_rep.objc_classes)} ObjC class(es), "
                        f"{len(macho_rep.swift_types)} Swift type(s), {len(macho_rep.objc_cfstrings)} CFString(s); "
                        "use macho_inspect for methods & IMP addresses."
                    ),
                    evidence={
                        "objc_classes": [c.name for c in macho_rep.objc_classes[:12]],
                        "swift_types": [t.name for t in macho_rep.swift_types[:12]],
                    },
                )
            )
        if sig and sig.notable_entitlements:
            findings.append(
                HeuristicFinding(
                    kind="macho_notable_entitlements",
                    severity="medium",
                    summary=(
                        f"Mach-O code signature declares {len(sig.notable_entitlements)} notable entitlement(s): "
                        f"{', '.join(sig.notable_entitlements[:6])}."
                    ),
                    evidence={
                        "identifier": sig.identifier,
                        "team_id": sig.team_id,
                        "entitlements": sig.notable_entitlements[:12],
                    },
                )
            )

        return PluginTriageOutput(
            extra_key="macho_meta",
            extra_value=extra_value,
            findings=findings,
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return inspect_macho_metadata(
            path,
            arch=options.get("arch"),
            max_classes=int(options.get("max_classes", 200)),
            max_cfstrings=int(options.get("max_cfstrings", 200)),
        ).model_dump()


class AppBundleInspectorPlugin:
    """Built-in inspector for PyInstaller, Electron ASAR, Hermes .hbc, Flutter Dart AOT & .pyc."""

    name: str = "app_bundle"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "PyInstaller, Electron ASAR, Hermes .hbc, Flutter Dart AOT & .pyc inspector"
    priority: int = 20

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return path.is_file() and detect_app_bundle(path) is not None

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        bundle_kind = detect_app_bundle(path)
        if not bundle_kind:
            return None
        return PluginTriageOutput(
            extra_key="app_bundle",
            extra_value={"bundle_type": bundle_kind},
            findings=[
                HeuristicFinding(
                    kind="app_bundle_detected",
                    severity="info",
                    summary=(
                        f"Detected {bundle_kind} application bundle/bytecode; "
                        "use bundle_inspect to list or extract entries."
                    ),
                    evidence={"bundle_type": bundle_kind},
                )
            ],
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        extract_dir = options.get("extract_dir")
        return inspect_app_bundle(
            path,
            query=options.get("query"),
            extract_dir=Path(extract_dir) if extract_dir is not None else None,
            max_entries=int(options.get("max_entries", 200)),
            max_extract=int(options.get("max_extract", 20)),
        ).model_dump()


class AiArtifactInspectorPlugin:
    """Built-in read-only inspector for PyTorch/Pickle, Safetensors, GGUF & ONNX artifacts."""

    name: str = "ai_artifact"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "Read-only PyTorch/Pickle security auditor, Safetensors, GGUF & ONNX inspector"
    priority: int = 25

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return path.is_file() and detect_ai_artifact(path) is not None

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        ai_kind = detect_ai_artifact(path)
        if not ai_kind:
            return None
        return PluginTriageOutput(
            extra_key="ai_artifact",
            extra_value={"artifact_type": ai_kind},
            findings=[
                HeuristicFinding(
                    kind="ai_artifact_detected",
                    severity="medium" if ai_kind in ("pickle", "pytorch_zip") else "info",
                    summary=(
                        f"Detected {ai_kind} AI/ML artifact; "
                        "run ai_inspect for read-only security & metadata auditing."
                    ),
                    evidence={"artifact_type": ai_kind},
                )
            ],
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return inspect_ai_artifact(
            path,
            max_tensors=int(options.get("max_tensors", 30)),
        ).model_dump()


class KernelIrInspectorPlugin:
    """Built-in inspector for Linux eBPF/BTF, LLVM Bitcode, CUDA Fatbin & PTX."""

    name: str = "kernel_ir"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "Linux eBPF/BTF disassembler, LLVM Bitcode & CUDA Fatbin/PTX inspector"
    priority: int = 30

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return path.is_file() and detect_kernel_ir(path) is not None

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        kir_kind = detect_kernel_ir(path)
        if not kir_kind:
            return None
        return PluginTriageOutput(
            extra_key="kernel_ir",
            extra_value={"artifact_type": kir_kind},
            findings=[
                HeuristicFinding(
                    kind="kernel_ir_detected",
                    severity="info",
                    summary=(
                        f"Detected {kir_kind} kernel/GPU/IR bytecode; "
                        "run kernel_ir_inspect for disassembly & metadata."
                    ),
                    evidence={"artifact_type": kir_kind},
                )
            ],
        )

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return inspect_kernel_ir(
            path,
            max_insns=int(options.get("max_insns", 128)),
            max_btf_types=int(options.get("max_btf_types", 100)),
        ).model_dump()


class FirmwareInspectorPlugin:
    """Built-in inspector for embedded firmware uImage, SquashFS, FDT & CPIO images."""

    name: str = "firmware"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "Embedded firmware U-Boot uImage, SquashFS, FDT & CPIO structure inspector"
    priority: int = 35

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return metadata.file_format == "raw" and path.is_file()

    def triage_bytes(self, raw: bytes) -> PluginTriageOutput | None:
        if len(raw) < 64:
            return None
        fw_info = inspect_firmware_bytes(raw)
        if fw_info is None:
            return None
        parts: list[str] = []
        if fw_info["uimages"]:
            parts.append(f"{len(fw_info['uimages'])} uImage")
        if fw_info["squashfs"]:
            parts.append(f"{len(fw_info['squashfs'])} SquashFS")
        if fw_info["fdts"]:
            parts.append(f"{len(fw_info['fdts'])} FDT")
        if fw_info["cpio_files"]:
            parts.append(f"{len(fw_info['cpio_files'])} CPIO file(s)")
        return PluginTriageOutput(
            extra_key="firmware",
            extra_value=fw_info,
            findings=[
                HeuristicFinding(
                    kind="firmware_image",
                    severity="info",
                    summary=(
                        f"Detected embedded firmware structures ({', '.join(parts)}); "
                        "use carve_payloads to extract partitions."
                    ),
                    evidence={
                        "uimage_count": len(fw_info["uimages"]),
                        "squashfs_count": len(fw_info["squashfs"]),
                        "fdt_count": len(fw_info["fdts"]),
                        "cpio_file_count": len(fw_info["cpio_files"]),
                    },
                )
            ],
        )

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        if metadata.file_format != "raw" or not path.is_file():
            return None
        try:
            raw = path.read_bytes()
        except OSError:
            return None
        return self.triage_bytes(raw)

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        max_entries = int(options.get("max_entries", 32))
        raw = path.read_bytes()
        fw_info = inspect_firmware_bytes(raw, max_entries=max_entries)
        if fw_info is None:
            return {
                "detected": False,
                "uimages": [],
                "squashfs": [],
                "fdts": [],
                "cpio_files": [],
            }
        return {"detected": True, **fw_info}


class ProtocolInspectorPlugin:
    """Built-in inspector for schema-less Protobuf, TLV frames & PCAP/PCAPNG captures."""

    name: str = "protocol"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "Schema-less Protobuf, TLV framing & PCAP/PCAPNG wire protocol inspector"
    priority: int = 40

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return metadata.file_format == "raw" and path.is_file()

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        return None

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        raw_mode = str(options.get("mode", "auto"))
        mode: ProtocolMode = (
            cast(ProtocolMode, raw_mode)
            if raw_mode in ("auto", "protobuf", "tlv", "pcap")
            else "auto"
        )
        max_items = int(options.get("max_items", 100))
        return inspect_protocol_file(path, mode=mode, max_items=max_items).model_dump()


class JsDeobfInspectorPlugin:
    """Built-in zero-Node JavaScript deobfuscator & business signal extractor."""

    name: str = "js_deobf"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "Zero-Node safe JavaScript deobfuscator & business signal extractor"
    priority: int = 45

    def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
        return path.suffix.lower() in (".js", ".mjs", ".cjs") and path.is_file()

    def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
        return None

    def inspect(
        self,
        path: Path,
        metadata: BinaryMetadata | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        return deobfuscate_js_file(
            path,
            beautify=bool(options.get("beautify", True)),
            max_output_chars=int(options.get("max_output_chars", 200_000)),
        ).model_dump()


# ---------------------------------------------------------------------------
# Built-in Exporter Plugins (duck-typed to ExporterPlugin protocol)
# ---------------------------------------------------------------------------


class SarifExporterPlugin:
    """Built-in exporter producing GitHub Code Scanning compatible SARIF 2.1.0 JSON."""

    name: str = "sarif"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "SARIF 2.1.0 (GitHub Code Scanning compatible) static triage exporter"
    format_name: str = "sarif"
    extension: str = ".sarif.json"

    def export(
        self,
        triage: StaticTriageReport,
        annotations: list[AnnotationRecord] | None = None,
        lineage: SampleLineageNode | None = None,
        **options: Any,
    ) -> str:
        extra_findings = options.get("extra_findings")
        tool_version = str(options.get("tool_version", self.version))
        return export_sarif(
            triage,
            annotations=annotations,
            extra_findings=extra_findings if isinstance(extra_findings, list) else None,
            tool_version=tool_version,
        )


class StixExporterPlugin:
    """Built-in exporter producing deterministic STIX 2.1 Threat Intelligence JSON bundles."""

    name: str = "stix"
    version: str = BUILTIN_PLUGIN_VERSION
    description: str = "STIX 2.1 Threat Intelligence bundle exporter"
    format_name: str = "stix"
    extension: str = ".stix.json"

    def export(
        self,
        triage: StaticTriageReport,
        annotations: list[AnnotationRecord] | None = None,
        lineage: SampleLineageNode | None = None,
        **options: Any,
    ) -> str:
        raw_yara = options.get("yara_source")
        yara_source = str(raw_yara) if isinstance(raw_yara, str) else None
        return export_stix(
            triage,
            annotations=annotations,
            yara_source=yara_source,
            lineage=lineage,
        )


# ---------------------------------------------------------------------------
# Built-in Registry & Standalone Domain Triage Helper
# ---------------------------------------------------------------------------


def _build_builtin_inspectors() -> tuple[InspectorPlugin, ...]:
    return (
        ManagedInspectorPlugin(),
        WinMalwareInspectorPlugin(),
        MachOMetaInspectorPlugin(),
        AppBundleInspectorPlugin(),
        AiArtifactInspectorPlugin(),
        KernelIrInspectorPlugin(),
        FirmwareInspectorPlugin(),
        ProtocolInspectorPlugin(),
        JsDeobfInspectorPlugin(),
    )


def _build_builtin_exporters() -> tuple[SarifExporterPlugin | StixExporterPlugin, ...]:
    return (
        SarifExporterPlugin(),
        StixExporterPlugin(),
    )


_DEFAULT_BUILTIN_INSPECTORS: tuple[InspectorPlugin, ...] = _build_builtin_inspectors()


def register_builtin_plugins(registry: PluginRegistry) -> None:
    """Register all 9 built-in domain inspectors and built-in exporters into ``registry``."""
    for inspector in _build_builtin_inspectors():
        registry.register_inspector(inspector, source="builtin")

    register_exporter = getattr(registry, "register_exporter", None)
    if callable(register_exporter):
        for exporter in _build_builtin_exporters():
            register_exporter(exporter, source="builtin")


def run_builtin_domain_triage(
    path: Path,
    metadata: BinaryMetadata,
    raw: bytes | None = None,
) -> tuple[dict[str, Any], list[HeuristicFinding]]:
    """Run all built-in domain triage inspectors without requiring an explicit ``PluginRegistry``.

    Returns ``(extras, findings)`` matching the exact single-source-of-truth behavior of
    the built-in ``InspectorPlugin`` implementations.
    """
    extras: dict[str, Any] = {}
    findings: list[HeuristicFinding] = []

    ordered = sorted(_DEFAULT_BUILTIN_INSPECTORS, key=lambda p: (p.priority, p.name))
    for inspector in ordered:
        if isinstance(inspector, FirmwareInspectorPlugin) and raw is not None:
            if metadata.file_format != "raw":
                continue
            out = inspector.triage_bytes(raw)
        else:
            if not inspector.can_handle(path, metadata):
                continue
            out = inspector.triage(path, metadata)

        if out is not None:
            extras[out.extra_key] = out.extra_value
            findings.extend(out.findings)

    return extras, findings


__all__ = [
    "BUILTIN_PLUGIN_VERSION",
    "AiArtifactInspectorPlugin",
    "AppBundleInspectorPlugin",
    "FirmwareInspectorPlugin",
    "JsDeobfInspectorPlugin",
    "KernelIrInspectorPlugin",
    "MachOMetaInspectorPlugin",
    "ManagedInspectorPlugin",
    "ProtocolInspectorPlugin",
    "SarifExporterPlugin",
    "StixExporterPlugin",
    "WinMalwareInspectorPlugin",
    "register_builtin_plugins",
    "run_builtin_domain_triage",
]
