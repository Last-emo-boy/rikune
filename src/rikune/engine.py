"""Unified RikuneEngine facade composing all decoupled v2 subsystems."""

from __future__ import annotations

import contextlib
import re
import uuid
from pathlib import Path
from typing import Any, Literal

from rikune.backends.base import BackendRegistry
from rikune.backends.bridge import ExternalBridgeBackend
from rikune.backends.fast_native import FastNativeBackend
from rikune.backends.ghidra import GhidraBackend
from rikune.backends.rizin import RizinBackend, parse_address
from rikune.config import RikuneConfig
from rikune.core.guard import ResponseGuard
from rikune.core.jobs import JobRunner
from rikune.core.models import (
    AnnotationRecord,
    BinaryDiffResult,
    BinaryMetadata,
    CallGraphSlice,
    CfgResult,
    DecompileResult,
    DisasmInstruction,
    EmulationResult,
    FunctionInfo,
    JobRecord,
    SampleLineageNode,
    SampleRecord,
    StaticTriageReport,
    StringHit,
    SymbolicSolveResult,
    XrefEntry,
    YaraMatchHit,
)
from rikune.core.plugins import (
    PluginRegistry,
    PluginTriageOutput,
    scaffold_plugin_template,
)
from rikune.core.store import SQLiteStore
from rikune.core.workspace import SampleWorkspace
from rikune.graph.deobf_cfg import DeobfCfgResult, deobfuscate_cfg
from rikune.graph.export import ExportFormat
from rikune.graph.export import export_annotations as build_annotation_export
from rikune.graph.lifter import lift_cfg_to_pseudocode
from rikune.graph.overlay import apply_overlay_to_decompile, apply_overlay_to_functions
from rikune.graph.patch_diff import (
    SemanticFunctionDiff,
    WholeBinaryPatchAudit,
    audit_binary_patches,
    diff_function_cfgs,
)
from rikune.graph.project_link import ProjectLinkReport, link_project_samples
from rikune.graph.slicer import rank_functions, slice_call_graph
from rikune.graph.taint_audit import StaticTaintAuditReport, audit_static_taint
from rikune.graph.type_recovery import TypeRecoveryReport, recover_struct_types
from rikune.static.ai_artifact import AiArtifactReport, detect_ai_artifact, inspect_ai_artifact
from rikune.static.app_bundle import AppBundleReport, detect_app_bundle, inspect_app_bundle
from rikune.static.axml import parse_apk_manifest, parse_axml_bytes
from rikune.static.crypto_ops import CryptoTransformResult, crypto_transform
from rikune.static.dex_disasm import (
    disassemble_dex_method,
    extract_apk_entry,
    list_apk_native_libs,
    list_dex_methods,
)
from rikune.static.disasm import disassemble_sample
from rikune.static.dotnet_il import disassemble_dotnet_method, list_dotnet_methods
from rikune.static.formats import extract_pe64_pdata, parse_binary_metadata
from rikune.static.heuristics import build_static_triage
from rikune.static.js_deobf import JsDeobfResult, deobfuscate_js_file
from rikune.static.kernel_ir import KernelIrReport, detect_kernel_ir, inspect_kernel_ir
from rikune.static.lang_symbols import (
    LanguageMetadata,
    enrich_functions_with_lang_symbols,
    extract_language_metadata,
)
from rikune.static.macho_meta import MachOMetadataReport, inspect_macho_metadata
from rikune.static.memory import MemoryFormat, MemoryReadResult, read_sample_memory
from rikune.static.patcher import PatchOp, PatchResult, apply_binary_patches
from rikune.static.pattern import (
    BytePatternHit,
    CarveResult,
    DataXrefHit,
    carve_embedded_payloads,
    find_data_xrefs,
    search_bytes_pattern,
)
from rikune.static.protocol import ProtocolInspectResult, inspect_protocol_file
from rikune.static.report_yara import (
    AuditReportResult,
    GeneratedYaraRule,
    build_audit_report,
    generate_yara_rule,
)
from rikune.static.strings import extract_strings
from rikune.static.unpacker import (
    UnpackResult,
    extract_emulation_payload,
    is_upx_available,
    unpack_sample,
)
from rikune.static.wasm_disasm import disassemble_wasm_function, emulate_wasm_function
from rikune.static.win_malware import WinMalwareReport, inspect_win_malware
from rikune.static.yara_scanner import scan_yara
from rikune.verify.api_hash import ApiHashReport, resolve_sample_api_hashes
from rikune.verify.batch_decrypt import BatchDecryptResult, batch_decrypt_callsites
from rikune.verify.jni import JniEmulationResult, emulate_jni_function, scan_jni_exports
from rikune.verify.microfuzz import MicroFuzzResult, microfuzz_function
from rikune.verify.symbolic import (
    cross_verify_solution,
    is_symbolic_available,
    solve_constraints,
    solve_path,
)
from rikune.verify.trace import EmulationTraceResult, trace_function
from rikune.verify.trace_slice import TraceSliceReport, TraceStep, analyze_and_slice_trace
from rikune.verify.unicorn_emu import emulate_function

_STDLIB_PREFIXES: tuple[str, ...] = (
    "runtime.",
    "runtime/",
    "internal/",
    "reflect.",
    "sync.",
    "sync/",
    "syscall.",
    "os.",
    "fmt.",
    "io.",
    "io/",
    "math.",
    "math/",
    "strings.",
    "strconv.",
    "time.",
    "unicode.",
    "unicode/",
    "bufio.",
    "bytes.",
    "compress/",
    "context.",
    "crypto/",
    "encoding/",
    "hash/",
    "net.",
    "net/",
    "path/",
    "regexp.",
    "sort.",
    "slices.",
    "maps.",
    "cmp.",
    "errors.",
    "flag.",
    "log.",
    "log/",
    "vendor/",
    "type:",
    "go:",
    "std::",
    "__gnu_cxx::",
    "__cxxabiv1::",
    "__mingw",
    "__cxa_",
    "__dyn_tls",
    "_crt",
)

_LARGE_DISASM_DIGEST_THRESHOLD = 6000
_DIGEST_IMM_RE = re.compile(r"\b0x[0-9a-fA-F]{7,16}\b")
_DIGEST_CALL_RE = re.compile(r"\b(?:call|callq|bl|jal)\s+([^\s;,]+)")
_DIGEST_LINE_ADDR_PREFIX_RE = re.compile(r"^[^0-9a-zA-Z]*0x[0-9a-fA-F]+:?\s+")


def _is_stdlib_function(fn: FunctionInfo) -> bool:
    label = (fn.display_name or fn.name).strip()
    low = label.lower()
    return low.startswith(_STDLIB_PREFIXES)


def _prepend_disasm_digest(res: DecompileResult) -> DecompileResult:
    """Prepend a compact structural digest to large disassembly outputs so LLMs see key clues first."""
    if res.output_kind != "disassembly_fallback" or len(res.pseudocode) < _LARGE_DISASM_DIGEST_THRESHOLD:
        return res
    lines = res.pseudocode.splitlines()
    calls: list[str] = []
    seen_calls: set[str] = set()
    imms: list[str] = []
    seen_imms: set[str] = set()
    refs: list[str] = []
    seen_refs: set[str] = set()

    for line in lines:
        code_part, sep, comment_part = line.partition(";")
        body = _DIGEST_LINE_ADDR_PREFIX_RE.sub("", code_part.strip())
        cm = _DIGEST_CALL_RE.search(body)
        if cm:
            tok = cm.group(1)
            if tok not in seen_calls and len(calls) < 16:
                seen_calls.add(tok)
                calls.append(tok)
        for im in _DIGEST_IMM_RE.findall(body):
            il = im.lower()
            if il not in seen_imms and len(imms) < 32:
                seen_imms.add(il)
                imms.append(il)
        if sep:
            cmt = comment_part.strip()
            if (
                cmt
                and not cmt.startswith(("CALL XREF", "CODE XREF", "DATA XREF", "arg ", "var "))
                and ("0x" in cmt or "'" in cmt or '"' in cmt)
                and cmt not in seen_refs
                and len(refs) < 16
            ):
                seen_refs.add(cmt)
                refs.append(cmt[:80])

    if not (calls or imms or refs):
        return res
    # Prioritize 64-bit immediates (e.g. inline CBC IVs / crypto magics) ahead of 32-bit constants.
    imms.sort(key=lambda h: (0 if len(h) >= 13 else 1))
    imms = imms[:16]
    header = [
        f"; === Function Digest ({res.display_name or res.name} @ 0x{res.address:x}, {len(lines)} lines) ===",
    ]
    if calls:
        header.append(f"; Calls: {', '.join(calls)}")
    if imms:
        header.append(f"; Key Immediates: {', '.join(imms)}")
    if refs:
        header.append(f"; Data/String Refs: {' | '.join(refs[:8])}")
    header.append("; === End Digest ===")
    return res.model_copy(update={"pseudocode": "\n".join(header) + "\n" + res.pseudocode})


class RikuneEngine:
    """High-level entry point shared by the Python API, CLI, and MCP server."""

    def __init__(self, config: RikuneConfig | None = None) -> None:
        self.config = config or RikuneConfig()
        self.config.ensure_dirs()
        self.store = SQLiteStore(self.config.db_path)
        self.workspace = SampleWorkspace(self.config, self.store)
        self.guard = ResponseGuard(self.config, self.store)
        self.jobs = JobRunner(self.store, self.guard, max_workers=self.config.max_workers)

        self.backends = BackendRegistry()
        self._rizin_backend = RizinBackend(self.config, store=self.store)
        self.backends.register(self._rizin_backend)
        self.backends.register(GhidraBackend(self.config, store=self.store))
        self._bridge_backend = ExternalBridgeBackend(
            self.config.bridge_url,
            api_key=self.config.bridge_api_key,
            store=self.store,
        )
        self.backends.register(self._bridge_backend)
        self.backends.register(FastNativeBackend())

        self.plugins = PluginRegistry(plugin_dir=self.config.home / "plugins")
        self._register_builtin_plugins()
        self.plugins.discover_external()
        self.plugins.apply_backends(self.backends, self.config)

        self._metadata_cache: dict[str, BinaryMetadata] = {}
        self._lang_cache: dict[str, LanguageMetadata] = {}

    def _register_builtin_plugins(self) -> None:
        """Statically register core domain inspectors (PyInstaller-safe, zero reflection overhead)."""
        from collections.abc import Callable

        class _BuiltinInspector:
            def __init__(
                self,
                name: str,
                description: str,
                priority: int,
                checker: Callable[[Path, BinaryMetadata], bool],
                runner: Callable[[Path, BinaryMetadata | None, dict[str, Any]], dict[str, Any]],
            ) -> None:
                self.name = name
                self.version = "2.7.0"
                self.description = description
                self.priority = priority
                self._checker = checker
                self._runner = runner

            def can_handle(self, path: Path, metadata: BinaryMetadata) -> bool:
                return self._checker(path, metadata)

            def triage(self, path: Path, metadata: BinaryMetadata) -> PluginTriageOutput | None:
                return None

            def inspect(
                self, path: Path, metadata: BinaryMetadata | None = None, **options: Any
            ) -> dict[str, Any]:
                return self._runner(path, metadata, options)

        builtins = [
            _BuiltinInspector(
                "win_malware",
                "Windows PE API hashing, evasion stubs, overlay & .rsrc inspector",
                10,
                lambda _p, m: m.file_format == "pe",
                lambda p, m, o: inspect_win_malware(p, metadata=m).model_dump(),
            ),
            _BuiltinInspector(
                "macho_meta",
                "macOS/iOS Mach-O Objective-C 2.0, Swift 5+ & Code-Signature Entitlements",
                15,
                lambda _p, m: m.file_format == "macho",
                lambda p, _m, o: inspect_macho_metadata(
                    p,
                    arch=o.get("arch"),
                    max_classes=int(o.get("max_classes", 200)),
                    max_cfstrings=int(o.get("max_cfstrings", 200)),
                ).model_dump(),
            ),
            _BuiltinInspector(
                "app_bundle",
                "PyInstaller, Electron ASAR, Hermes .hbc, Flutter Dart AOT & .pyc inspector",
                20,
                lambda p, _m: detect_app_bundle(p) is not None,
                lambda p, _m, o: inspect_app_bundle(p, query=o.get("query")).model_dump(),
            ),
            _BuiltinInspector(
                "ai_artifact",
                "Read-only PyTorch/Pickle security auditor, Safetensors, GGUF & ONNX inspector",
                25,
                lambda p, _m: detect_ai_artifact(p) is not None,
                lambda p, _m, o: inspect_ai_artifact(
                    p, max_tensors=int(o.get("max_tensors", 30))
                ).model_dump(),
            ),
            _BuiltinInspector(
                "kernel_ir",
                "Linux eBPF/BTF disassembler, LLVM Bitcode & CUDA Fatbin/PTX inspector",
                30,
                lambda p, _m: detect_kernel_ir(p) is not None,
                lambda p, _m, o: inspect_kernel_ir(
                    p,
                    max_insns=int(o.get("max_insns", 128)),
                    max_btf_types=int(o.get("max_btf_types", 100)),
                ).model_dump(),
            ),
            _BuiltinInspector(
                "protocol",
                "Schema-less Protobuf, TLV framing & PCAP/PCAPNG wire protocol inspector",
                40,
                lambda _p, m: m.file_format == "raw",
                lambda p, _m, o: inspect_protocol_file(
                    p, mode=o.get("mode", "auto"), max_items=int(o.get("max_items", 100))
                ).model_dump(),
            ),
            _BuiltinInspector(
                "js_deobf",
                "Zero-Node safe JavaScript deobfuscator & business signal extractor",
                45,
                lambda p, _m: p.suffix.lower() in (".js", ".mjs", ".cjs"),
                lambda p, _m, o: deobfuscate_js_file(
                    p, beautify=bool(o.get("beautify", True))
                ).model_dump(),
            ),
        ]
        for b in builtins:
            self.plugins.register_inspector(b, source="builtin")

    def close(self) -> None:
        self.jobs.shutdown(wait=False)
        self.store.close()

    # ------------------------------------------------------------------
    # Capabilities & Health
    # ------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        return {
            "home": str(self.config.home),
            "backends": self.backends.status(),
            "rizin_decompiler": self._rizin_backend.decompiler_status(),
            "verification": {
                "unicorn": True,
                "unicorn_stubs": True,
                "linux_syscalls": True,
                "peb_emulation": True,
                "api_hash_resolver": True,
                **is_symbolic_available(),
            },
            "security": {
                "prompt_injection_guard": True,
            },
            "unpackers": {
                "upx": is_upx_available(),
            },
            "plugins": self.plugins.status().model_dump(),
            "rules_dir": str(self.config.rules_dir) if self.config.rules_dir else None,
            "sample_count": len(self.store.list_samples(limit=1000)),
        }

    # ------------------------------------------------------------------
    # Samples & Lineage
    # ------------------------------------------------------------------

    def open_sample(self, path: str | Path) -> SampleRecord:
        sample = self.workspace.open_file(path)
        meta = self.get_metadata(sample.sha256)
        updated = sample.model_copy(
            update={
                "file_format": meta.file_format,
                "arch": meta.arch,
                "bits": meta.bits,
                "endianness": meta.endianness,
            }
        )
        return self.store.upsert_sample(updated)

    def derive_sample(
        self,
        parent_sample: str,
        *,
        data: bytes,
        filename: str,
        derivation_note: str,
    ) -> SampleRecord:
        parent = self.workspace.resolve(parent_sample)
        child = self.workspace.derive_bytes(
            data,
            filename=filename,
            parent_sha256=parent.sha256,
            derivation_note=derivation_note,
        )
        meta = self.get_metadata(child.sha256)
        updated = child.model_copy(
            update={
                "file_format": meta.file_format,
                "arch": meta.arch,
                "bits": meta.bits,
                "endianness": meta.endianness,
            }
        )
        return self.store.upsert_sample(updated)

    def list_samples(self, limit: int = 50) -> list[SampleRecord]:
        return self.store.list_samples(limit=limit)

    def delete_sample(self, sample_id: str) -> bool:
        sample = self.store.get_sample(sample_id)
        if sample:
            self._metadata_cache.pop(sample.sha256, None)
            self._lang_cache.pop(sample.sha256, None)
        return self.workspace.delete(sample_id)

    def sample_lineage(self, sample_id: str) -> SampleLineageNode:
        return self.workspace.lineage(sample_id)

    # ------------------------------------------------------------------
    # Static Analysis
    # ------------------------------------------------------------------

    def get_metadata(self, sample_id_or_path: str) -> BinaryMetadata:
        sample = self.workspace.resolve(sample_id_or_path)
        cached = self._metadata_cache.get(sample.sha256)
        if cached is not None:
            return cached
        meta = parse_binary_metadata(self.workspace.sample_path(sample))
        self._metadata_cache[sample.sha256] = meta
        return meta

    def static_triage(self, sample_id_or_path: str) -> StaticTriageReport:
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)
        sample = self.store.upsert_sample(
            sample.model_copy(
                update={
                    "file_format": meta.file_format,
                    "arch": meta.arch,
                    "bits": meta.bits,
                    "endianness": meta.endianness,
                }
            )
        )
        return build_static_triage(sample, path, meta, plugin_registry=self.plugins)

    def search_strings(
        self,
        sample_id_or_path: str,
        *,
        min_length: int = 4,
        query: str | None = None,
        regex: bool = False,
        section: str | None = None,
        exclude_executable: bool = False,
        max_string_length: int = 512,
        offset: int = 0,
        limit: int = 100,
    ) -> list[StringHit]:
        sample = self.workspace.resolve(sample_id_or_path)
        meta = self.get_metadata(sample.sha256)
        return extract_strings(
            self.workspace.sample_path(sample),
            metadata=meta,
            min_length=min_length,
            query=query,
            regex=regex,
            section=section,
            exclude_executable=exclude_executable,
            max_string_length=max_string_length,
            offset=offset,
            limit=limit,
        )

    def read_memory(
        self,
        sample_id_or_path: str,
        *,
        address: int | None = None,
        file_offset: int | None = None,
        length: int = 256,
        fmt: MemoryFormat = "hexdump",
    ) -> MemoryReadResult:
        sample = self.workspace.resolve(sample_id_or_path)
        meta = self.get_metadata(sample.sha256)
        return read_sample_memory(
            self.workspace.sample_path(sample),
            meta,
            address=address,
            file_offset=file_offset,
            length=length,
            fmt=fmt,
        )

    def search_bytes(
        self,
        sample_id_or_path: str,
        pattern: str,
        *,
        section: str | None = None,
        limit: int = 100,
    ) -> list[BytePatternHit]:
        sample = self.workspace.resolve(sample_id_or_path)
        meta = self.get_metadata(sample.sha256)
        return search_bytes_pattern(
            self.workspace.sample_path(sample),
            pattern,
            metadata=meta,
            section=section,
            limit=limit,
        )

    def data_xrefs(
        self,
        sample_id_or_path: str,
        target_va: int,
        *,
        range_size: int = 1,
        limit: int = 100,
    ) -> list[DataXrefHit]:
        sample = self.workspace.resolve(sample_id_or_path)
        meta = self.get_metadata(sample.sha256)
        return find_data_xrefs(
            self.workspace.sample_path(sample),
            target_va,
            metadata=meta,
            range_size=range_size,
            limit=limit,
        )

    def carve_payloads(
        self,
        sample_id_or_path: str,
        *,
        derive: bool = False,
        max_payloads: int = 10,
    ) -> CarveResult:
        sample = self.workspace.resolve(sample_id_or_path)
        return carve_embedded_payloads(
            self.workspace.sample_path(sample),
            sample=sample,
            workspace=self.workspace,
            derive=derive,
            limit=max_payloads,
        )

    def patch_binary(
        self,
        sample_id_or_path: str,
        patches: list[PatchOp],
        *,
        filename: str | None = None,
        note: str | None = None,
        arch_override: str | None = None,
    ) -> PatchResult:
        sample = self.workspace.resolve(sample_id_or_path)
        meta = self.get_metadata(sample.sha256)
        return apply_binary_patches(
            self.workspace,
            sample,
            meta,
            patches,
            filename=filename,
            note=note,
            arch_override=arch_override,
        )

    def scan_yara(
        self,
        sample_id_or_path: str,
        *,
        rule_source: str | None = None,
        rules_path: str | Path | None = None,
    ) -> list[YaraMatchHit]:
        sample = self.workspace.resolve(sample_id_or_path)
        resolved_rules = Path(rules_path).expanduser().resolve() if rules_path else self.config.rules_dir
        return scan_yara(
            self.workspace.sample_path(sample),
            rule_source=rule_source,
            rules_path=resolved_rules,
        )

    def disassemble(
        self,
        sample_id_or_path: str,
        *,
        address: int | None = None,
        file_offset: int | None = None,
        byte_length: int | None = None,
        max_instructions: int = 64,
        arch_override: str | None = None,
    ) -> list[DisasmInstruction]:
        sample = self.workspace.resolve(sample_id_or_path)
        meta = self.get_metadata(sample.sha256)
        anns = self.store.list_annotations(sample.sha256)
        return disassemble_sample(
            self.workspace.sample_path(sample),
            meta,
            address=address,
            file_offset=file_offset,
            byte_length=byte_length,
            max_instructions=max_instructions,
            arch_override=arch_override,
            annotations=anns,
        )

    # ------------------------------------------------------------------
    # Decompilation, Xrefs, CFG, Diff & Call-Graph Slicing
    # ------------------------------------------------------------------

    def _resolve_symbol_target(self, sample_sha256: str, target: str) -> str:
        """Resolve live rename annotations, WASM exports, and PE exports to canonical hex addresses."""
        if parse_address(target) is not None:
            return target
        needle = target.strip()
        needle_lower = needle.lower()

        # 1. Live analyst rename annotations win.
        anns = self.store.list_annotations(sample_sha256, kind="rename")
        for ann in reversed(anns):
            if ann.value == needle or ann.value.lower() == needle_lower:
                return hex(ann.address)

        # 2. WASM function exports / PE/ELF exports / .pdata names.
        meta = self.get_metadata(sample_sha256)
        for wf in meta.extra.get("wasm_functions", []):
            wname = str(wf.get("name", ""))
            if wname and (wname == needle or wname.lower() == needle_lower):
                return hex(int(wf["address"]))
        for exp in meta.exports:
            if exp.name == needle or exp.name.lower() == needle_lower:
                return hex(exp.address)
        for pf in meta.extra.get("pdata_functions", []):
            pname = str(pf.get("name", ""))
            if pname and pname.lower() == needle_lower:
                return hex(int(pf["address"]))

        return target

    def list_functions(
        self,
        sample_id_or_path: str,
        *,
        backend: str = "auto",
        query: str | None = None,
        regex: bool = False,
        exclude_stdlib: bool = False,
        include_imports: bool = False,
        include_pdata: bool = True,
        rank: bool = True,
        sort_by: Literal["score", "address", "size"] = "score",
        min_addr: int | None = None,
        max_addr: int | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> list[FunctionInfo]:
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        be = self.backends.get(backend)
        fns = list(be.list_functions(path, sample.sha256))
        meta = self.get_metadata(sample.sha256)

        # Overlay WASM export names/signatures onto matching code-body addresses.
        wasm_by_addr = {
            int(wf["address"]): wf for wf in meta.extra.get("wasm_functions", []) if wf.get("address")
        }
        if wasm_by_addr:
            updated_fns: list[FunctionInfo] = []
            seen_addrs: set[int] = set()
            for fn in fns:
                seen_addrs.add(fn.address)
                wf = wasm_by_addr.get(fn.address)
                if wf:
                    wname = str(wf.get("name", ""))
                    wsig = wf.get("signature")
                    updates: dict[str, Any] = {}
                    if wname and not wname.startswith("func_"):
                        updates["display_name"] = wname
                    if wsig and not fn.signature:
                        updates["signature"] = str(wsig)
                    updated_fns.append(fn.model_copy(update=updates) if updates else fn)
                else:
                    updated_fns.append(fn)
            for addr, wf in wasm_by_addr.items():
                if addr not in seen_addrs:
                    updated_fns.append(
                        FunctionInfo(
                            address=addr,
                            name=str(wf.get("name", f"wasm_{addr:x}")),
                            size=int(wf.get("size", 0)),
                            signature=wf.get("signature"),
                            tags=["wasm"],
                        )
                    )
            fns = updated_fns

        if include_pdata and meta.file_format == "pe":
            known_addrs = {f.address for f in fns}
            pdata_entries = meta.extra.get("pdata_functions") or extract_pe64_pdata(path, meta)
            for entry in pdata_entries:
                p_addr = int(entry.get("address", 0))
                if p_addr and p_addr not in known_addrs:
                    known_addrs.add(p_addr)
                    fns.append(
                        FunctionInfo(
                            address=p_addr,
                            name=str(entry.get("name", f"pdata_{p_addr:x}")),
                            size=int(entry.get("size", 0)),
                            tags=["pdata"],
                        )
                    )

        anns = self.store.list_annotations(sample.sha256)
        fns = apply_overlay_to_functions(fns, anns)
        lang_meta = self._lang_cache.get(sample.sha256)
        if lang_meta is None:
            lang_meta = extract_language_metadata(
                path,
                metadata=meta,
                symbol_names=[(f.address, f.name) for f in fns],
            )
            self._lang_cache[sample.sha256] = lang_meta
        fns = enrich_functions_with_lang_symbols(fns, lang_meta)
        if not include_imports:
            fns = [f for f in fns if not f.is_import]
        if exclude_stdlib:
            fns = [f for f in fns if not _is_stdlib_function(f)]
        if query:
            if regex:
                pat = re.compile(query, re.IGNORECASE)
                fns = [
                    f
                    for f in fns
                    if pat.search(f.name)
                    or (f.display_name and pat.search(f.display_name))
                    or pat.search(hex(f.address))
                ]
            else:
                q = query.lower()
                fns = [
                    f
                    for f in fns
                    if q in f.name.lower()
                    or (f.display_name and q in f.display_name.lower())
                    or q in hex(f.address)
                ]
        if min_addr is not None:
            fns = [f for f in fns if f.address >= min_addr]
        if max_addr is not None:
            fns = [f for f in fns if f.address <= max_addr]
        if rank:
            fns = rank_functions(fns, anns)
        if sort_by == "address":
            fns.sort(key=lambda f: f.address)
        elif sort_by == "size":
            fns.sort(key=lambda f: (-f.size, f.address))
        start = max(0, offset)
        return fns[start : start + max(1, limit)]

    def decompile(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        backend: str = "auto",
        include_disasm: bool = False,
        lift: bool = False,
        deobf: bool = False,
        max_chars: int | None = None,
    ) -> DecompileResult:
        sample = self.workspace.resolve(sample_id_or_path)
        be = self.backends.get(backend)
        path = self.workspace.sample_path(sample)
        resolved_target = self._resolve_symbol_target(sample.sha256, target)
        res = be.decompile(path, sample.sha256, resolved_target, include_disasm=include_disasm)
        anns = self.store.list_annotations(sample.sha256)
        known = be.list_functions(path, sample.sha256)
        overlaid = apply_overlay_to_decompile(res, anns, known_functions=known)
        if (lift or deobf) and overlaid.output_kind == "disassembly_fallback":
            cfg_res = be.cfg(path, sample.sha256, hex(overlaid.address))
            if not cfg_res.blocks and be.name != "fast":
                fast_be = self.backends.get("fast")
                cfg_res = fast_be.cfg(path, sample.sha256, hex(overlaid.address))
            if cfg_res.blocks:
                if deobf:
                    deobf_res = deobfuscate_cfg(
                        cfg_res,
                        annotations=anns,
                        known_functions=known,
                        raw_disasm=overlaid.pseudocode,
                    )
                    header = (
                        f"// [DEOBF] blocks={deobf_res.original_block_count}->{deobf_res.deobfuscated_block_count} "
                        f"cff={deobf_res.flattening_detected} opaque={len(deobf_res.opaque_predicates)} "
                        f"dead={len(deobf_res.removed_dead_blocks)} mba={deobf_res.mba_simplifications}\n"
                    )
                    lifted = header + deobf_res.lifted_pseudocode
                else:
                    lifted = lift_cfg_to_pseudocode(
                        cfg_res,
                        annotations=anns,
                        known_functions=known,
                        raw_disasm=overlaid.pseudocode,
                    )
                overlaid = overlaid.model_copy(
                    update={
                        "pseudocode": lifted,
                        "disassembly": overlaid.disassembly or (overlaid.pseudocode if include_disasm else None),
                    }
                )
            else:
                overlaid = _prepend_disasm_digest(overlaid)
        else:
            overlaid = _prepend_disasm_digest(overlaid)
        if max_chars is not None and max_chars > 0 and len(overlaid.pseudocode) > max_chars:
            truncated = (
                overlaid.pseudocode[:max_chars]
                + f"\n; ... [truncated {len(overlaid.pseudocode) - max_chars} chars; use disasm <addr> for specific ranges]"
            )
            overlaid = overlaid.model_copy(update={"pseudocode": truncated})
        return overlaid

    def crypto_transform(
        self,
        *,
        algorithm: str,
        operation: Literal["encrypt", "decrypt"],
        data: bytes,
        key: bytes,
        iv: bytes | None = None,
        rounds: int | None = None,
        counter: int = 0,
        word_endian: Literal["big", "little"] | None = None,
    ) -> CryptoTransformResult:
        return crypto_transform(
            algorithm=algorithm,
            operation=operation,
            data=data,
            key=key,
            iv=iv,
            rounds=rounds,
            counter=counter,
            word_endian=word_endian,
        )

    def xrefs(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        backend: str = "auto",
    ) -> dict[str, list[XrefEntry]]:
        sample = self.workspace.resolve(sample_id_or_path)
        be = self.backends.get(backend)
        resolved_target = self._resolve_symbol_target(sample.sha256, target)
        return be.xrefs(self.workspace.sample_path(sample), sample.sha256, resolved_target)

    def cfg(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        backend: str = "auto",
    ) -> CfgResult:
        sample = self.workspace.resolve(sample_id_or_path)
        be = self.backends.get(backend)
        resolved_target = self._resolve_symbol_target(sample.sha256, target)
        return be.cfg(self.workspace.sample_path(sample), sample.sha256, resolved_target)

    def diff_binaries(
        self,
        sample_a: str,
        sample_b: str,
        *,
        backend: str = "auto",
    ) -> BinaryDiffResult:
        sa = self.workspace.resolve(sample_a)
        sb = self.workspace.resolve(sample_b)
        be = self.backends.get(backend)
        return be.diff(
            self.workspace.sample_path(sa),
            sa.sha256,
            self.workspace.sample_path(sb),
            sb.sha256,
        )

    def slice_graph(
        self,
        sample_id_or_path: str,
        *,
        backend: str = "auto",
        seed_targets: list[str] | None = None,
        string_anchors: list[str] | None = None,
        api_anchors: list[str] | None = None,
        crypto_anchors: bool = False,
        max_functions: int = 12,
        max_depth: int = 3,
        include_decompile: bool = True,
        char_budget: int = 16000,
    ) -> CallGraphSlice:
        sample = self.workspace.resolve(sample_id_or_path)
        be = self.backends.get(backend)
        anns = self.store.list_annotations(sample.sha256)
        return slice_call_graph(
            be,
            self.workspace.sample_path(sample),
            sample.sha256,
            annotations=anns,
            seed_targets=seed_targets,
            string_anchors=string_anchors,
            api_anchors=api_anchors,
            crypto_anchors=crypto_anchors,
            max_functions=max_functions,
            max_depth=max_depth,
            include_decompile=include_decompile,
            char_budget=char_budget,
        )

    def push_annotations_to_bridge(self, sample_id_or_path: str) -> dict[str, Any]:
        sample = self.workspace.resolve(sample_id_or_path)
        anns = self.store.list_annotations(sample.sha256)
        return self._bridge_backend.push_annotations(anns)

    def resolve_api_hashes(
        self,
        sample_id_or_path: str,
        *,
        hashes: list[int] | None = None,
        scan_function: str | None = None,
        scan_function_size: int = 1024,
        hash_function: str | None = None,
        algorithms: list[str] | None = None,
        extra_names: list[str] | None = None,
        seed: int | None = None,
        bits: int | None = None,
        persist_annotations: bool = True,
    ) -> ApiHashReport:
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)

        def _resolve_opt_fn(target: str | None) -> tuple[int | None, int | None]:
            if target is None:
                return None, None
            addr = parse_address(target)
            if addr is not None:
                return addr, None
            be = self.backends.get("auto")
            fns = be.list_functions(path, sample.sha256)
            needle = target.strip().lower()
            match = next(
                (
                    f
                    for f in fns
                    if f.name.lower() == needle
                    or f.name.lower().endswith(f"_{needle}")
                    or needle in f.name.lower()
                ),
                None,
            )
            if match is None:
                raise KeyError(f"Cannot resolve target '{target}' to an address.")
            return match.address, match.size or None

        scan_addr, detected_size = _resolve_opt_fn(scan_function)
        hash_addr, _ = _resolve_opt_fn(hash_function)
        return resolve_sample_api_hashes(
            path,
            sample.sha256,
            meta,
            hashes=hashes,
            scan_function_address=scan_addr,
            scan_function_size=detected_size or scan_function_size,
            hash_function_address=hash_addr,
            algorithms=algorithms,
            extra_names=extra_names,
            seed=seed,
            bits=bits,
            store=self.store if persist_annotations else None,
            persist_annotations=persist_annotations,
        )

    def export_annotations(
        self,
        sample_id_or_path: str,
        fmt: ExportFormat = "markdown",
        *,
        include_triage: bool = True,
        include_lineage: bool = True,
    ) -> str:
        sample = self.workspace.resolve(sample_id_or_path)
        anns = self.store.list_annotations(sample.sha256)
        lineage = self.sample_lineage(sample.sha256) if include_lineage else None
        triage = (
            self.static_triage(sample.sha256)
            if (include_triage and fmt in ("markdown", "json"))
            else None
        )
        return build_annotation_export(fmt, sample, anns, lineage=lineage, triage=triage)

    def unpack(self, sample_id_or_path: str, *, upx_bin: str | None = None) -> UnpackResult:
        sample = self.workspace.resolve(sample_id_or_path)
        meta = self.get_metadata(sample.sha256)
        return unpack_sample(self.workspace, sample, metadata=meta, upx_bin=upx_bin)

    # ------------------------------------------------------------------
    # Business / Mobile / Managed / Frontend JS / Protocol Primitives
    # ------------------------------------------------------------------

    def managed_inspect(
        self,
        sample_id_or_path: str,
        *,
        action: Literal["manifest", "classes", "disasm_method", "extract_native"] = "classes",
        target: str | None = None,
        query: str | None = None,
        limit: int = 100,
        derive: bool = False,
    ) -> dict[str, Any]:
        """Unified zero-dep inspection for Android APK/DEX and .NET CLR binaries."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        raw = path.read_bytes()
        is_zip = raw.startswith(b"PK\x03\x04")
        is_dex = raw.startswith(b"dex\n")
        is_pe = raw.startswith(b"MZ")

        if action == "manifest":
            if is_zip:
                return {"kind": "apk_manifest", "manifest": parse_apk_manifest(path).model_dump()}
            return {"kind": "axml_manifest", "manifest": parse_axml_bytes(raw).model_dump()}

        if action == "extract_native":
            if not is_zip:
                raise ValueError("action='extract_native' requires an Android APK/ZIP archive.")
            libs = list_apk_native_libs(path)
            derived: list[dict[str, Any]] = []
            if target:
                entry_bytes = extract_apk_entry(path, target)
                child = self.derive_sample(
                    sample.sha256,
                    data=entry_bytes,
                    filename=Path(target).name,
                    derivation_note=f"Extracted native library {target} from APK",
                )
                derived.append({"entry": target, "sha256": child.sha256, "size": child.size})
            elif derive:
                for lib in libs[:8]:
                    entry_name = str(lib["name"])
                    entry_bytes = extract_apk_entry(path, entry_name)
                    child = self.derive_sample(
                        sample.sha256,
                        data=entry_bytes,
                        filename=Path(entry_name).name,
                        derivation_note=f"Extracted native library {entry_name} from APK",
                    )
                    derived.append({"entry": entry_name, "sha256": child.sha256, "size": child.size})
            return {"kind": "apk_native_libs", "native_libs": libs, "derived": derived}

        if action == "classes":
            if is_dex:
                methods = list_dex_methods(raw, query=query, limit=limit)
                return {"kind": "dex", "count": len(methods), "methods": [m.model_dump() for m in methods]}
            if is_zip:
                dex_bytes = extract_apk_entry(path, target or "classes.dex")
                methods = list_dex_methods(dex_bytes, query=query, limit=limit)
                return {
                    "kind": "apk_dex",
                    "dex_entry": target or "classes.dex",
                    "count": len(methods),
                    "methods": [m.model_dump() for m in methods],
                }
            if is_pe:
                dn_methods = list_dotnet_methods(path, query=query, limit=limit)
                return {
                    "kind": "dotnet",
                    "count": len(dn_methods),
                    "methods": [m.model_dump() for m in dn_methods],
                }
            raise ValueError("Unsupported managed format (expected APK, DEX, or .NET PE).")

        if action == "disasm_method":
            if not target:
                raise ValueError("action='disasm_method' requires target (class/method name or token).")
            if is_dex:
                return {
                    "kind": "dex_disasm",
                    "disasm": disassemble_dex_method(raw, target, max_instructions=max(32, limit)).model_dump(),
                }
            if is_zip:
                dex_bytes = extract_apk_entry(path, "classes.dex")
                return {
                    "kind": "apk_dex_disasm",
                    "disasm": disassemble_dex_method(
                        dex_bytes, target, max_instructions=max(32, limit)
                    ).model_dump(),
                }
            if is_pe:
                return {
                    "kind": "dotnet_disasm",
                    "disasm": disassemble_dotnet_method(
                        path, target, max_instructions=max(32, limit)
                    ).model_dump(),
                }
            raise ValueError("Unsupported managed format for method disassembly.")

        raise ValueError(f"Unsupported managed_inspect action: {action!r}")

    def js_deobfuscate(
        self,
        sample_id_or_path: str,
        *,
        beautify: bool = True,
        derive: bool = False,
        filename: str | None = None,
        max_output_chars: int = 200_000,
    ) -> JsDeobfResult:
        """Safely deobfuscate JavaScript / mini-program scripts offline (zero eval, zero Node)."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        res = deobfuscate_js_file(path, beautify=beautify, max_output_chars=max_output_chars)
        if derive and res.deobfuscated_code:
            out_name = filename or f"{Path(sample.filename).stem}.deobf.js"
            child = self.derive_sample(
                sample.sha256,
                data=res.deobfuscated_code.encode("utf-8"),
                filename=out_name,
                derivation_note=f"JS deobfuscated ({', '.join(res.transforms_applied)})",
            )
            res = res.model_copy(update={"derived_sample_sha256": child.sha256})
        return res

    def protocol_inspect(
        self,
        sample_id_or_path: str,
        *,
        mode: Literal["auto", "protobuf", "tlv", "pcap"] = "auto",
        max_items: int = 100,
    ) -> ProtocolInspectResult:
        """Inspect binary wire protocols (schema-less Protobuf, TLV framing, PCAP/PCAPNG)."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        return inspect_protocol_file(path, mode=mode, max_items=max_items)

    def diff_function_semantic(
        self,
        sample_a: str,
        sample_b: str,
        target_a: str,
        *,
        target_b: str | None = None,
        backend: str = "auto",
    ) -> SemanticFunctionDiff:
        """Compute semantic CFG patch diff (added checks, changed calls, security hints) for a function pair."""
        rec_a = self.workspace.resolve(sample_a)
        rec_b = self.workspace.resolve(sample_b)
        cfg_a = self.cfg(rec_a.sha256, target_a, backend=backend)
        cfg_b = self.cfg(rec_b.sha256, target_b or target_a, backend=backend)
        anns_a = self.store.list_annotations(rec_a.sha256)
        anns_b = self.store.list_annotations(rec_b.sha256)
        return diff_function_cfgs(cfg_a, cfg_b, annotations_a=anns_a, annotations_b=anns_b)

    def wasm_inspect(
        self,
        sample_id_or_path: str,
        target: str | int,
        *,
        action: Literal["disasm", "emulate"] = "disasm",
        args: list[int] | None = None,
        write_memory: dict[int, bytes] | None = None,
        read_memory: dict[str, tuple[int, int]] | None = None,
        max_instructions: int = 512,
        max_steps: int = 100_000,
    ) -> dict[str, Any]:
        """Disassemble or offline-emulate a WebAssembly 1.0 function without Node/Wasmtime."""
        sample = self.workspace.resolve(sample_id_or_path)
        raw = self.workspace.sample_path(sample).read_bytes()
        if action == "disasm":
            res = disassemble_wasm_function(raw, target, max_instructions=max_instructions)
            return {"kind": "wasm_disasm", **res.model_dump()}
        if action == "emulate":
            emu = emulate_wasm_function(
                raw,
                target,
                args=args,
                write_memory=write_memory,
                read_memory=read_memory,
                max_steps=max_steps,
            )
            return {"kind": "wasm_emulate", **emu.model_dump()}
        raise ValueError(f"Unsupported wasm_inspect action: {action!r}")

    def emulate_jni(
        self,
        sample_id_or_path: str,
        target: str | None = None,
        *,
        java_args: list[Any] | None = None,
        mode: Literal["jni_method", "jni_onload", "scan_exports"] = "jni_method",
        max_instructions: int = 50000,
    ) -> dict[str, Any]:
        """Scan Android JNI exports or offline-emulate a JNI native method / JNI_OnLoad with synthetic JNIEnv*."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)
        if mode == "scan_exports":
            return {"kind": "jni_exports", **scan_jni_exports(path, metadata=meta)}

        target_str = target or ("JNI_OnLoad" if mode == "jni_onload" else None)
        if not target_str:
            raise ValueError("target function name or hex address is required for JNI emulation.")
        addr = parse_address(target_str)
        if addr is None:
            resolved_sym = self._resolve_symbol_target(sample.sha256, target_str)
            addr = parse_address(resolved_sym)
        if addr is None:
            exports_info = scan_jni_exports(path, metadata=meta)
            if target_str == "JNI_OnLoad" and exports_info.get("jni_onload"):
                addr = int(exports_info["jni_onload"])
            else:
                for exp in exports_info.get("exports", []):
                    if target_str.lower() in str(exp.get("symbol", "")).lower():
                        addr = int(exp["address"])
                        break
        if addr is None:
            be = self.backends.get("auto")
            for fn in be.list_functions(path, sample.sha256):
                if target_str.lower() in fn.name.lower():
                    addr = fn.address
                    break
        if addr is None:
            raise KeyError(f"Cannot resolve JNI target '{target_str}' in sample {sample.sha256[:12]}")

        res: JniEmulationResult = emulate_jni_function(
            path,
            arch=meta.arch or "arm64",
            start_address=addr,
            java_args=java_args,
            mode=mode,
            max_instructions=max_instructions,
        )
        return {"kind": f"jni_{mode}", **res.model_dump()}

    def microfuzz(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        max_iterations: int = 400,
        max_instructions: int = 4000,
        input_arg_index: int = 0,
        pass_length_arg: bool = True,
        min_len: int = 1,
        max_len: int = 64,
        seed_inputs: list[bytes] | None = None,
        dictionary: list[bytes] | None = None,
        target_address: int | None = None,
        target_return_value: int | None = None,
        printable_only: bool = False,
        rng_seed: int = 1337,
    ) -> MicroFuzzResult:
        """Run coverage-guided Unicorn micro-fuzzing on a single target function."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)
        resolved = self._resolve_symbol_target(sample.sha256, target)
        addr = parse_address(resolved)
        if addr is None:
            be = self.backends.get("auto")
            for fn in be.list_functions(path, sample.sha256):
                if fn.name.lower() == target.lower() or target.lower() in fn.name.lower():
                    addr = fn.address
                    break
        if addr is None:
            raise KeyError(f"Cannot resolve microfuzz target '{target}' in sample {sample.sha256[:12]}")
        return microfuzz_function(
            path,
            metadata=meta,
            arch=meta.arch or "x86_64",
            start_address=addr,
            max_iterations=max_iterations,
            max_instructions=max_instructions,
            input_arg_index=input_arg_index,
            pass_length_arg=pass_length_arg,
            min_len=min_len,
            max_len=max_len,
            seed_inputs=seed_inputs,
            dictionary=dictionary,
            target_address=target_address,
            target_return_value=target_return_value,
            printable_only=printable_only,
            rng_seed=rng_seed,
        )

    def win_inspect(
        self,
        sample_id_or_path: str,
        *,
        resolve_hashes: list[int] | None = None,
        derive_overlay: bool = False,
    ) -> dict[str, Any]:
        """Inspect Windows PE API hashing (ROR13/DJB2/CRC32/FNV1a/SDBM), PEB/TEB/Heaven's Gate/NT syscall evasion, and PE overlay/.rsrc payloads."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)
        overlay_tmp: Path | None = None
        if derive_overlay:
            self.config.home.mkdir(parents=True, exist_ok=True)
            overlay_tmp = self.config.home / f"_overlay_{sample.sha256[:12]}.bin"
        report: WinMalwareReport = inspect_win_malware(
            path,
            metadata=meta,
            resolve_hashes=resolve_hashes,
            extract_overlay_to=overlay_tmp,
        )
        out: dict[str, Any] = report.model_dump()
        if derive_overlay and overlay_tmp is not None and overlay_tmp.exists():
            try:
                ov_bytes = overlay_tmp.read_bytes()
                if ov_bytes:
                    child = self.derive_sample(
                        sample.sha256,
                        data=ov_bytes,
                        filename=f"{Path(sample.filename).stem}.overlay.bin",
                        derivation_note=f"PE overlay extracted ({report.overlay.magic_hint if report.overlay else 'data'})",
                    )
                    out["derived_overlay_sha256"] = child.sha256
            finally:
                overlay_tmp.unlink(missing_ok=True)
        return out

    def macho_inspect(
        self,
        sample_id_or_path: str,
        *,
        arch: str | None = None,
        max_classes: int = 200,
        max_cfstrings: int = 200,
    ) -> MachOMetadataReport:
        """Inspect macOS/iOS 64-bit Mach-O & Universal Fat binaries: Objective-C 2.0 classes/methods/IMPs/CFStrings, Swift 5+ types/demangling, and LC_CODE_SIGNATURE entitlements."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        return inspect_macho_metadata(
            path,
            arch=arch,
            max_classes=max_classes,
            max_cfstrings=max_cfstrings,
        )

    def bundle_inspect(
        self,
        sample_id_or_path: str,
        *,
        query: str | None = None,
        derive: bool = False,
        max_entries: int = 200,
        max_extract: int = 20,
    ) -> dict[str, Any]:
        """Inspect or extract cross-platform app bundles & bytecode (PyInstaller MEI/.pyc, Electron ASAR, React Native Hermes .hbc, Flutter Dart AOT)."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        extract_dir: Path | None = None
        if derive:
            extract_dir = self.config.home / f"_bundle_{sample.sha256[:12]}"
            extract_dir.mkdir(parents=True, exist_ok=True)
        report: AppBundleReport = inspect_app_bundle(
            path,
            query=query,
            extract_dir=extract_dir,
            max_entries=max_entries,
            max_extract=max_extract,
        )
        out: dict[str, Any] = report.model_dump()
        derived_children: list[dict[str, Any]] = []
        if derive and extract_dir is not None:
            try:
                for ef in report.extracted_files:
                    ep = Path(ef.output_path)
                    if ep.exists() and ep.is_file():
                        child = self.derive_sample(
                            sample.sha256,
                            data=ep.read_bytes(),
                            filename=Path(ef.entry_name).name or ep.name,
                            derivation_note=f"Extracted from {report.bundle_type}: {ef.entry_name}",
                        )
                        derived_children.append(
                            {"entry": ef.entry_name, "sha256": child.sha256, "size": ef.size}
                        )
            finally:
                import shutil

                shutil.rmtree(extract_dir, ignore_errors=True)
            out["derived_samples"] = derived_children
        return out

    def deobf_cfg(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        backend: str = "auto",
    ) -> DeobfCfgResult:
        """Deobfuscate a native function's CFG (OLLVM control-flow unflattening, opaque predicate & dead-block pruning, MBA simplification)."""
        sample = self.workspace.resolve(sample_id_or_path)
        be = self.backends.get(backend)
        path = self.workspace.sample_path(sample)
        resolved = self._resolve_symbol_target(sample.sha256, target)
        cfg_res = be.cfg(path, sample.sha256, resolved)
        if not cfg_res.blocks and be.name != "fast":
            cfg_res = self.backends.get("fast").cfg(path, sample.sha256, resolved)
        anns = self.store.list_annotations(sample.sha256)
        known = be.list_functions(path, sample.sha256)
        return deobfuscate_cfg(cfg_res, annotations=anns, known_functions=known)

    def recover_types(
        self,
        sample_id_or_path: str,
        targets: list[str] | None = None,
        *,
        backend: str = "auto",
        base_name: str = "auto_struct",
        limit: int = 12,
    ) -> TypeRecoveryReport:
        """Recover cross-function C struct layouts, field types, C headers & IDA snippets."""
        sample = self.workspace.resolve(sample_id_or_path)
        be = self.backends.get(backend)
        path = self.workspace.sample_path(sample)
        target_list = list(targets or [])
        if not target_list:
            fns = self.list_functions(
                sample.sha256,
                backend=backend,
                exclude_stdlib=True,
                limit=max(1, limit),
            )
            target_list = [hex(fn.address) for fn in fns if not fn.is_import and not fn.is_thunk]
        cfgs: list[CfgResult] = []
        fast_be = self.backends.get("fast")
        for t in target_list[: max(1, limit)]:
            resolved = self._resolve_symbol_target(sample.sha256, t)
            c = be.cfg(path, sample.sha256, resolved)
            if not c.blocks and be.name != "fast":
                c = fast_be.cfg(path, sample.sha256, resolved)
            if c.blocks:
                cfgs.append(c)
        return recover_struct_types(cfgs, base_name=base_name)

    def audit_patch(
        self,
        sample_a: str,
        sample_b: str,
        *,
        backend: str = "auto",
        top_k: int = 15,
        max_cfg_pairs: int = 30,
    ) -> WholeBinaryPatchAudit:
        """Run whole-binary semantic patch triage ranking modified functions by security-review relevance."""
        rec_a = self.workspace.resolve(sample_a)
        rec_b = self.workspace.resolve(sample_b)
        diff_res = self.diff_binaries(rec_a.sha256, rec_b.sha256, backend=backend)
        modified = [e for e in diff_res.entries if e.status == "modified"]
        modified.sort(key=lambda e: e.similarity)
        cfg_pairs: list[tuple[Any, CfgResult, CfgResult]] = []
        be = self.backends.get(backend)
        fast_be = self.backends.get("fast")
        path_a = self.workspace.sample_path(rec_a)
        path_b = self.workspace.sample_path(rec_b)
        for entry in modified[: max(1, max_cfg_pairs)]:
            t_a = hex(entry.addr_a) if entry.addr_a is not None else (entry.name_a or "")
            t_b = hex(entry.addr_b) if entry.addr_b is not None else (entry.name_b or "")
            if not t_a or not t_b:
                continue
            cfg_a = be.cfg(path_a, rec_a.sha256, t_a)
            if not cfg_a.blocks and be.name != "fast":
                cfg_a = fast_be.cfg(path_a, rec_a.sha256, t_a)
            cfg_b = be.cfg(path_b, rec_b.sha256, t_b)
            if not cfg_b.blocks and be.name != "fast":
                cfg_b = fast_be.cfg(path_b, rec_b.sha256, t_b)
            if cfg_a.blocks and cfg_b.blocks:
                cfg_pairs.append((entry, cfg_a, cfg_b))
        return audit_binary_patches(diff_res, cfg_pairs, top_k=top_k)

    def link_project(
        self,
        samples: list[str],
    ) -> ProjectLinkReport:
        """Link cross-component references across multiple samples (APK DEX<->JNI .so, JS/ASAR<->WASM, native import<->export)."""
        resolved_items: list[tuple[str, Path, BinaryMetadata | None]] = []
        for s in samples:
            rec = self.workspace.resolve(s)
            path = self.workspace.sample_path(rec)
            meta: BinaryMetadata | None = None
            try:
                meta = self.get_metadata(rec.sha256)
            except Exception:  # noqa: BLE001
                meta = None
            resolved_items.append((rec.sha256, path, meta))
        return link_project_samples(resolved_items)

    def taint_audit(
        self,
        sample_id_or_path: str,
        targets: list[str] | None = None,
        *,
        backend: str = "auto",
        limit: int = 15,
    ) -> StaticTaintAuditReport:
        """Run defensive static source-to-sink data-flow & missing-validation audit with remediation advice."""
        sample = self.workspace.resolve(sample_id_or_path)
        be = self.backends.get(backend)
        path = self.workspace.sample_path(sample)
        target_list = list(targets or [])
        if not target_list:
            fns = self.list_functions(
                sample.sha256,
                backend=backend,
                exclude_stdlib=True,
                limit=max(1, limit),
            )
            target_list = [hex(fn.address) for fn in fns if not fn.is_import and not fn.is_thunk]
        cfgs: list[CfgResult] = []
        fast_be = self.backends.get("fast")
        for t in target_list[: max(1, limit)]:
            resolved = self._resolve_symbol_target(sample.sha256, t)
            c = be.cfg(path, sample.sha256, resolved)
            if not c.blocks and be.name != "fast":
                c = fast_be.cfg(path, sample.sha256, resolved)
            if c.blocks:
                cfgs.append(c)
        sym_map: dict[int, str] = {}
        for fn in be.list_functions(path, sample.sha256):
            if fn.address and fn.name:
                sym_map[fn.address] = fn.name
        return audit_static_taint(cfgs, symbol_map=sym_map or None)

    def slice_trace(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        target_reg: str = "rax",
        args: list[int] | None = None,
        max_instructions: int = 4000,
        max_sliced: int = 200,
    ) -> TraceSliceReport:
        """Emulate a target function in Unicorn, detect VM indirect-branch dispatchers, and backward-slice the trace to core semantic operations."""
        from unicorn import UC_HOOK_CODE, UcError

        from rikune.static.disasm import _capstone_engine
        from rikune.verify.trace import _init_runtime_env
        from rikune.verify.unicorn_emu import (
            _create_uc,
            _load_binary_segments,
            _parse_binary_with_owner,
            _setup_call_frame,
        )

        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)
        arch = meta.arch or "x86_64"
        resolved = self._resolve_symbol_target(sample.sha256, target)
        start_addr = parse_address(resolved)
        if start_addr is None:
            be = self.backends.get("auto")
            for fn in be.list_functions(path, sample.sha256):
                if fn.name.lower() == target.lower() or target.lower() in fn.name.lower():
                    start_addr = fn.address
                    break
        if start_addr is None:
            raise KeyError(f"Cannot resolve trace_slice target '{target}' in sample {sample.sha256[:12]}")

        cs = _capstone_engine(arch, bits=meta.bits or 64, endianness=meta.endianness or "little")
        mu, is_64 = _create_uc(arch, endianness=meta.endianness or "little")
        _lief_owner, parsed_bin = _parse_binary_with_owner(path, meta)
        mapped = _load_binary_segments(mu, path, meta, parsed=parsed_bin, is_64=is_64)
        cc = "win64" if (meta.file_format == "pe" and is_64) else ("cdecl" if not is_64 else "sysv")
        img_base = meta.image_base or (0x0000_0001_4000_0000 if is_64 else 0x0040_0000)
        stack_base, heap_base, sentinel, _stub = _init_runtime_env(
            mu,
            mapped,
            arch=arch,
            calling_convention=cc,
            is_64=is_64,
            image_base=img_base,
            enable_stubs=True,
            setup_peb=(meta.file_format == "pe"),
        )
        _setup_call_frame(
            mu,
            arch=arch,
            calling_convention=cc,
            stack_base=stack_base,
            sentinel=sentinel,
            args=args or [],
            registers=None,
            heap_cursor=heap_base,
        )
        steps: list[TraceStep] = []

        def _on_code(uc: Any, address: int, size: int, _user: Any) -> None:
            if address == sentinel or len(steps) >= max_instructions:
                uc.emu_stop()
                return
            try:
                raw_insn = bytes(uc.mem_read(address, min(max(size, 1), 16)))
                decoded = next(cs.disasm(raw_insn, address, count=1), None)
                if decoded is not None:
                    steps.append(
                        TraceStep(
                            address=address,
                            mnemonic=str(decoded.mnemonic),
                            op_str=str(decoded.op_str),
                        )
                    )
            except Exception:  # noqa: BLE001
                pass

        mu.hook_add(UC_HOOK_CODE, _on_code)
        with contextlib.suppress(UcError):
            mu.emu_start(start_addr, sentinel, count=max_instructions)

        eff_reg = target_reg
        if arch in ("arm64", "aarch64") and target_reg == "rax":
            eff_reg = "x0"
        elif arch in ("x86", "i386") and target_reg == "rax":
            eff_reg = "eax"
        return analyze_and_slice_trace(
            steps,
            target_reg=eff_reg,
            arch=arch,
            max_sliced=max_sliced,
        )

    def audit_report(
        self,
        sample_id_or_path: str,
        *,
        fmt: Literal["markdown", "html"] = "markdown",
        include_yara: bool = True,
        rule_name: str | None = None,
    ) -> AuditReportResult:
        """Build an evidence-backed Markdown/HTML audit report and optional yara-x-validated defensive YARA rule."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        triage = self.static_triage(sample.sha256)
        anns = self.store.list_annotations(sample.sha256)
        lineage = self.sample_lineage(sample.sha256)
        yara_rule: GeneratedYaraRule | None = None
        if include_yara:
            yara_rule = generate_yara_rule(
                triage,
                path,
                annotations=anns,
                rule_name=rule_name,
            )
        return build_audit_report(
            triage,
            annotations=anns,
            lineage=lineage,
            yara_rule=yara_rule,
            fmt=fmt,
        )

    def ai_inspect(
        self,
        sample_id_or_path: str,
        *,
        max_tensors: int = 30,
    ) -> AiArtifactReport:
        """Read-only security & metadata inspection of AI/ML artifacts (PyTorch/Pickle, Safetensors, GGUF, ONNX)."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        return inspect_ai_artifact(path, max_tensors=max_tensors)

    def kernel_ir_inspect(
        self,
        sample_id_or_path: str,
        *,
        max_insns: int = 128,
        max_btf_types: int = 100,
    ) -> KernelIrReport:
        """Zero-dep inspection of Linux eBPF/BTF, LLVM Bitcode (.bc), and CUDA Fatbin/PTX."""
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        return inspect_kernel_ir(path, max_insns=max_insns, max_btf_types=max_btf_types)

    def plugin_manage(
        self,
        action: Literal["list", "inspect", "run", "scaffold"],
        *,
        plugin: str | None = None,
        sample: str | None = None,
        kind: Literal["inspector", "backend", "stub", "tool"] = "inspector",
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Manage or invoke Microkernel plugins (built-in inspectors, entry_points, and ~/.rikune/plugins/*.py)."""
        if action == "list":
            return self.plugins.status().model_dump()
        if action == "scaffold":
            pname = plugin or "custom_inspector"
            return {
                "plugin": pname,
                "kind": kind,
                "plugin_dir": str(self.config.home / "plugins"),
                "template": scaffold_plugin_template(pname, kind=kind),
            }
        if action == "inspect":
            if not plugin or not sample:
                raise ValueError("Both 'plugin' and 'sample' are required for action='inspect'.")
            rec = self.workspace.resolve(sample)
            path = self.workspace.sample_path(rec)
            meta = self.get_metadata(rec.sha256)
            return self.plugins.run_inspector(plugin, path, meta, **(params or {}))
        if action == "run":
            if not plugin:
                raise ValueError("'plugin' is required for action='run'.")
            return self.plugins.run_tool(plugin, self, sample=sample, **(params or {}))
        raise ValueError(f"Unsupported plugin_manage action: {action!r}")

    # ------------------------------------------------------------------
    # Live Symbol Overlay (Annotations)
    # ------------------------------------------------------------------

    def annotate(
        self,
        sample_id_or_path: str,
        *,
        address: int,
        kind: str,
        value: str,
        verified: bool = False,
        source: str = "analyst",
    ) -> AnnotationRecord:
        sample = self.workspace.resolve(sample_id_or_path)
        record = AnnotationRecord(
            id=f"ann_{uuid.uuid4().hex[:10]}",
            sample_sha256=sample.sha256,
            address=address,
            kind=kind,  # type: ignore[arg-type]
            value=value,
            verified=verified,
            source=source,
        )
        return self.store.add_annotation(record)

    def list_annotations(
        self,
        sample_id_or_path: str,
        *,
        address: int | None = None,
        kind: str | None = None,
    ) -> list[AnnotationRecord]:
        sample = self.workspace.resolve(sample_id_or_path)
        return self.store.list_annotations(sample.sha256, address=address, kind=kind)

    # ------------------------------------------------------------------
    # Verification: Unicorn Micro-Emulation & angr/Z3 Symbolic Solving
    # ------------------------------------------------------------------

    def _extract_imp_annotations(self, sample_sha256: str) -> dict[int, str]:
        """Collect manual IAT bindings from `imp_<api>` / `imp.<api>` rename annotations."""
        mapping: dict[int, str] = {}
        for ann in self.store.list_annotations(sample_sha256, kind="rename"):
            val = ann.value.strip()
            if val.startswith(("imp_", "imp.")):
                api = val[4:].strip()
                if api:
                    mapping[ann.address] = api
        return mapping

    def emulate(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        end_address: int | None = None,
        args: list[Any] | None = None,
        registers: dict[str, int] | None = None,
        read_memory: dict[str, tuple[int | str, int]] | None = None,
        write_memory: dict[int, bytes] | None = None,
        manual_iat_map: dict[int, str] | None = None,
        auto_bind_imp_annotations: bool = True,
        pre_calls: list[dict[str, Any]] | None = None,
        hook_returns: dict[int, int] | None = None,
        hook_skips: dict[int, int] | None = None,
        max_instructions: int = 10000,
        calling_convention: str | None = None,
        enable_stubs: bool = True,
        stop_on_smc: bool = False,
        smc_cross_section: bool = False,
        record_decoded_as_annotation: bool = False,
        derive_filename: str | None = None,
        derive_memory_label: str | None = None,
        derive_write_index: int | None = None,
        derive_dirty_image_filename: str | None = None,
        set_oep: int | None = None,
    ) -> EmulationResult:
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)

        def _resolve_target_addr(spec: str | int) -> int:
            resolved_str = self._resolve_symbol_target(sample.sha256, str(spec))
            addr = parse_address(resolved_str)
            if addr is not None:
                return addr
            be = self.backends.get("auto")
            fns = be.list_functions(path, sample.sha256)
            needle = str(spec).strip().lower()
            match = next(
                (
                    f
                    for f in fns
                    if f.name.lower() == needle
                    or f.name.lower().endswith(f"_{needle}")
                    or f.name.lower().endswith(f".{needle}")
                    or needle in f.name.lower()
                ),
                None,
            )
            if match is None:
                raise KeyError(f"Cannot resolve target '{spec}' to an address.")
            return match.address

        start_addr = _resolve_target_addr(target)

        resolved_pre_calls: list[dict[str, Any]] | None = None
        if pre_calls:
            resolved_pre_calls = []
            for item in pre_calls:
                entry = dict(item)
                raw_target = entry.pop("target", None)
                if "address" in entry and entry["address"] is not None:
                    entry["address"] = _resolve_target_addr(entry["address"])
                elif raw_target is not None:
                    entry["address"] = _resolve_target_addr(raw_target)
                else:
                    raise ValueError("Each pre_call must specify 'address' or 'target'.")
                if entry.get("end_address") is not None:
                    entry["end_address"] = _resolve_target_addr(entry["end_address"])
                resolved_pre_calls.append(entry)

        merged_iat: dict[int, str] = {}
        if auto_bind_imp_annotations:
            merged_iat.update(self._extract_imp_annotations(sample.sha256))
        if manual_iat_map:
            merged_iat.update(manual_iat_map)

        result = emulate_function(
            path,
            meta,
            start_address=start_addr,
            end_address=end_address,
            args=args,
            registers=registers,
            read_memory=read_memory,
            write_memory=write_memory,
            manual_iat_map=merged_iat or None,
            pre_calls=resolved_pre_calls,
            hook_returns=hook_returns,
            hook_skips=hook_skips,
            max_instructions=max_instructions,
            calling_convention=calling_convention,
            enable_stubs=enable_stubs,
            stop_on_smc=stop_on_smc,
            smc_cross_section=smc_cross_section,
            dump_dirty_sections=bool(derive_dirty_image_filename),
            set_oep=set_oep,
        )

        if record_decoded_as_annotation and result.ok:
            decoded_parts = [
                f"{label}={info['ascii']!r}"
                for label, info in result.memory_reads.items()
                if isinstance(info, dict) and info.get("ascii")
            ]
            for wr in result.memory_writes:
                if wr.ascii_preview:
                    decoded_parts.append(f"0x{wr.address:x}={wr.ascii_preview!r}")
            summary = (
                f"ret=0x{result.return_value:x}" if result.return_value is not None else "ret=none"
            )
            if decoded_parts:
                summary += " | " + ", ".join(decoded_parts[:4])
            self.annotate(
                sample.sha256,
                address=start_addr,
                kind="decoded_value",
                value=summary,
                verified=True,
                source="unicorn",
            )

        if derive_dirty_image_filename and "__dirty_image__" in result.memory_reads:
            dirty_info = result.memory_reads["__dirty_image__"]
            raw_hex = dirty_info.get("hex", "")
            if raw_hex:
                img_bytes = bytes.fromhex(raw_hex)
                child = self.derive_sample(
                    sample.sha256,
                    data=img_bytes,
                    filename=derive_dirty_image_filename,
                    derivation_note=(
                        f"dirty image dump ({dirty_info.get('dirty_bytes_written', 0)} bytes in "
                        f"{dirty_info.get('sections_modified', [])})"
                    ),
                )
                # Strip huge image hex from JSON response once persisted as derived sample!
                dirty_info.pop("hex", None)
                recovered_iat = dirty_info.get("recovered_iat", {})
                iat_annotations_written = 0
                if isinstance(recovered_iat, dict):
                    for slot_hex, raw_sym in recovered_iat.items():
                        slot_va = parse_address(str(slot_hex))
                        if slot_va is None:
                            continue
                        sym_short = str(raw_sym).split("!")[-1].strip()
                        if sym_short:
                            self.annotate(
                                child.sha256,
                                address=slot_va,
                                kind="rename",
                                value=f"imp_{sym_short}",
                                verified=True,
                                source="unicorn_unpack",
                            )
                            iat_annotations_written += 1
                result.memory_reads["__derived_sample__"] = {
                    "sha256": child.sha256,
                    "filename": child.filename,
                    "size": child.size,
                    "file_format": child.file_format,
                    "dirty_bytes_written": dirty_info.get("dirty_bytes_written", 0),
                    "sections_modified": dirty_info.get("sections_modified", []),
                    "iat_annotations_written": iat_annotations_written,
                }
        elif derive_filename and result.ok:
            effective_label = derive_memory_label
            if effective_label is None and stop_on_smc and "__smc_oep__" in result.memory_reads:
                effective_label = "__smc_oep__"
            payload, note = extract_emulation_payload(
                result,
                memory_label=effective_label,
                write_index=derive_write_index,
            )
            child = self.derive_sample(
                sample.sha256,
                data=payload,
                filename=derive_filename,
                derivation_note=note,
            )
            result.memory_reads["__derived_sample__"] = {
                "sha256": child.sha256,
                "filename": child.filename,
                "size": child.size,
                "file_format": child.file_format,
                "derivation_note": note,
            }

        return result

    def trace_emulation(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        end_address: int | None = None,
        args: list[Any] | None = None,
        registers: dict[str, int] | None = None,
        write_memory: dict[int, bytes] | None = None,
        manual_iat_map: dict[int, str] | None = None,
        auto_bind_imp_annotations: bool = True,
        pre_calls: list[dict[str, Any]] | None = None,
        hook_returns: dict[int, int] | None = None,
        hook_skips: dict[int, int] | None = None,
        breakpoints: list[int] | None = None,
        watch_regs: list[str] | None = None,
        watch_mem: dict[str, tuple[int, int]] | None = None,
        trace_indirect_branches: bool = True,
        trace_direct_calls: bool = False,
        max_instructions: int = 50000,
        max_events: int = 200,
        calling_convention: str | None = None,
        enable_stubs: bool = True,
    ) -> EmulationTraceResult:
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)

        def _resolve_target_addr(spec: str | int) -> int:
            resolved_str = self._resolve_symbol_target(sample.sha256, str(spec))
            addr = parse_address(resolved_str)
            if addr is not None:
                return addr
            be = self.backends.get("auto")
            fns = be.list_functions(path, sample.sha256)
            needle = str(spec).strip().lower()
            match = next(
                (
                    f
                    for f in fns
                    if f.name.lower() == needle
                    or f.name.lower().endswith(f"_{needle}")
                    or f.name.lower().endswith(f".{needle}")
                    or needle in f.name.lower()
                ),
                None,
            )
            if match is None:
                raise KeyError(f"Cannot resolve target '{spec}' to an address.")
            return match.address

        start_addr = _resolve_target_addr(target)
        resolved_pre_calls: list[dict[str, Any]] | None = None
        if pre_calls:
            resolved_pre_calls = []
            for item in pre_calls:
                entry = dict(item)
                raw_target = entry.pop("target", None)
                if "address" in entry and entry["address"] is not None:
                    entry["address"] = _resolve_target_addr(entry["address"])
                elif raw_target is not None:
                    entry["address"] = _resolve_target_addr(raw_target)
                else:
                    raise ValueError("Each pre_call must specify 'address' or 'target'.")
                if entry.get("end_address") is not None:
                    entry["end_address"] = _resolve_target_addr(entry["end_address"])
                resolved_pre_calls.append(entry)

        merged_iat: dict[int, str] = {}
        if auto_bind_imp_annotations:
            merged_iat.update(self._extract_imp_annotations(sample.sha256))
        if manual_iat_map:
            merged_iat.update(manual_iat_map)

        return trace_function(
            path,
            meta,
            start_address=start_addr,
            end_address=end_address,
            args=args,
            registers=registers,
            write_memory=write_memory,
            manual_iat_map=merged_iat or None,
            pre_calls=resolved_pre_calls,
            hook_returns=hook_returns,
            hook_skips=hook_skips,
            breakpoints=breakpoints,
            watch_regs=watch_regs,
            watch_mem=watch_mem,
            trace_indirect_branches=trace_indirect_branches,
            trace_direct_calls=trace_direct_calls,
            max_instructions=max_instructions,
            max_events=max_events,
            calling_convention=calling_convention,
            enable_stubs=enable_stubs,
        )

    def batch_decrypt(
        self,
        sample_id_or_path: str,
        target: str,
        *,
        backend: str = "auto",
        persist_annotations: bool = True,
        max_call_sites: int = 128,
        max_instructions: int = 10000,
    ) -> BatchDecryptResult:
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)
        be = self.backends.get(backend)
        resolved_target = self._resolve_symbol_target(sample.sha256, target)
        return batch_decrypt_callsites(
            path,
            sample.sha256,
            meta,
            be,
            resolved_target,
            store=self.store if persist_annotations else None,
            persist_annotations=persist_annotations,
            max_call_sites=max_call_sites,
            max_instructions=max_instructions,
        )

    def cross_verify(
        self,
        sample_id_or_path: str,
        *,
        target: str,
        candidate: bytes | str,
        expected_return: int | None = 1,
        arg_index: int = 0,
    ) -> tuple[bool, EmulationResult]:
        sample = self.workspace.resolve(sample_id_or_path)
        path = self.workspace.sample_path(sample)
        meta = self.get_metadata(sample.sha256)
        addr = parse_address(target)
        if addr is None:
            be = self.backends.get("auto")
            fns = be.list_functions(path, sample.sha256)
            needle = target.strip().lower()
            match = next(
                (f for f in fns if f.name.lower() == needle or needle in f.name.lower()),
                None,
            )
            if match is None:
                raise KeyError(f"Cannot resolve target '{target}' to an address.")
            addr = match.address
        return cross_verify_solution(
            path,
            meta,
            target_address=addr,
            candidate=candidate,
            expected_return=expected_return,
            arg_index=arg_index,
        )

    def solve_symbolic(
        self,
        sample_id_or_path: str,
        *,
        start_address: int,
        find_addresses: list[int],
        avoid_addresses: list[int] | None = None,
        symbolic_arg_len: int = 32,
        printable_only: bool = True,
        max_steps: int = 2000,
        verify_with_unicorn: bool = True,
        expected_return: int | None = None,
    ) -> SymbolicSolveResult:
        sample = self.workspace.resolve(sample_id_or_path)
        meta = self.get_metadata(sample.sha256)
        return solve_path(
            self.workspace.sample_path(sample),
            start_address=start_address,
            find_addresses=find_addresses,
            avoid_addresses=avoid_addresses,
            symbolic_arg_len=symbolic_arg_len,
            printable_only=printable_only,
            max_steps=max_steps,
            verify_with_unicorn=verify_with_unicorn,
            metadata=meta,
            expected_return=expected_return,
        )

    def solve_z3(
        self,
        *,
        variables: list[str],
        smt2_assertions: list[str],
        bitwidth: int = 8,
    ) -> SymbolicSolveResult:
        return solve_constraints(
            variables=variables,
            bitwidth=bitwidth,
            smt2_assertions=smt2_assertions,
        )

    # ------------------------------------------------------------------
    # Async Jobs & Artifacts
    # ------------------------------------------------------------------

    def submit_backend_index_job(self, sample_id_or_path: str, *, backend: str = "ghidra") -> JobRecord:
        sample = self.workspace.resolve(sample_id_or_path)
        be = self.backends.get(backend)
        path = self.workspace.sample_path(sample)

        def _work() -> dict[str, Any]:
            fns = be.list_functions(path, sample.sha256)
            return {
                "backend": be.name,
                "sample_sha256": sample.sha256,
                "function_count": len(fns),
                "functions": [f.model_dump() for f in fns],
            }

        return self.jobs.submit(
            sample_sha256=sample.sha256,
            kind=f"index_{be.name}",
            fn=_work,
            summary_builder=lambda r: {
                "backend": r["backend"],
                "function_count": r["function_count"],
            },
        )

    def get_job(self, job_id: str) -> JobRecord:
        job = self.store.get_job(job_id)
        if job is None:
            raise KeyError(f"Job not found: {job_id}")
        return job

    def read_artifact(self, artifact_id: str, *, offset: int = 0, limit: int = 12000) -> dict[str, Any]:
        return self.guard.read_artifact(artifact_id, offset=offset, limit=limit)
