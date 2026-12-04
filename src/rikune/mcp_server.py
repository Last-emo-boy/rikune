"""Thin MCP server exposing Rikune v2's orthogonal verified-RE toolset."""

from __future__ import annotations

import json
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from rikune import __version__
from rikune.backends.rizin import parse_address
from rikune.config import RikuneConfig
from rikune.engine import RikuneEngine
from rikune.graph.export import ExportFormat
from rikune.static.memory import MemoryFormat
from rikune.static.patcher import PatchOp

READ_ONLY = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=False)
MUTATING = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)

SERVER_INSTRUCTIONS = (
    "Rikune v2 is a verified reverse-engineering engine. "
    "All tools are real executable primitives (use tool_search anytime to find the best tool by intent). "
    "Typical flow: sample_open -> static_triage / strings_search / memory_read / yara_scan -> "
    "call_graph_slice (seed, string, API, or crypto anchors) -> function_decompile / function_cfg -> "
    "emulate_function / emulate_batch_decrypt / resolve_api_hashes / solve_z3 / solve_symbolic -> "
    "annotate_symbol -> export_annotations. "
    "VERIFICATION RULE: Never trust a hand-written Python reimplementation alone — always run "
    "emulate_function on the binary's real validator/oracle with your candidate input to confirm "
    "return_value == 1 or exact ciphertext match before reporting a solution. "
    "Use backend='fast' for >5MB Go/PE binaries. "
    "If any tool output is truncated, call artifact_read with the returned artifact_id."
)

_TOOL_CATALOG: tuple[dict[str, Any], ...] = (
    {"name": "engine_status", "category": "workspace", "tags": ["health", "backends", "rizin", "ghidra", "upx", "z3"], "summary": "Inspect available backends, Rizin decompiler capability, unpackers, and verification engines."},
    {"name": "sample_open", "category": "workspace", "tags": ["import", "intake", "pe", "elf", "macho"], "summary": "Import a binary into the SHA-256 read-only sample vault."},
    {"name": "sample_list", "category": "workspace", "tags": ["samples", "vault"], "summary": "List stored samples in the workspace."},
    {"name": "sample_lineage", "category": "workspace", "tags": ["lineage", "tree", "unpacked", "parent", "child"], "summary": "Inspect parent-child derivation lineage for a sample."},
    {"name": "sample_derive", "category": "workspace", "tags": ["derive", "payload", "stage2", "carve"], "summary": "Register decrypted/unpacked bytes as a derived child sample."},
    {"name": "unpack_sample", "category": "workspace", "tags": ["unpack", "upx", "packer"], "summary": "Unpack supported packers (UPX) in isolation into a derived child sample."},
    {"name": "static_triage", "category": "static", "tags": ["triage", "entropy", "imports", "crypto", "go", "rust", "pdata"], "summary": "Run fast static triage: format, hardening, entropy, suspicious imports, crypto constants, Go/Rust metadata."},
    {"name": "strings_search", "category": "static", "tags": ["strings", "ascii", "utf16", "rdata", "section"], "summary": "Extract and filter ASCII/UTF-16LE strings by query, regex, section, or non-executable sections."},
    {"name": "memory_read", "category": "static", "tags": ["memory", "hexdump", "bytes", "u32", "u64", "table", "bss", "rodata"], "summary": "Read static binary data by virtual address or offset as hexdump, hex, u32, u64, ascii, or utf16."},
    {"name": "bytes_search", "category": "static", "tags": ["bytes", "pattern", "hex", "wildcard", "signature"], "summary": "Search binary bytes using IDA/YARA-style hex patterns with ?? wildcards."},
    {"name": "data_xrefs", "category": "static", "tags": ["xref", "data", "table", "constant", "reference"], "summary": "Find code instructions referencing a static data address or table range."},
    {"name": "carve_payloads", "category": "static", "tags": ["carve", "binwalk", "embedded", "firmware", "squashfs", "uimage", "pe", "elf", "zip", "gzip", "zstd"], "summary": "Scan for and optionally carve embedded payloads and firmware images (PE/ELF/Mach-O/ZIP/Gzip/XZ/Zstd/SquashFS/uImage/FDT/CPIO/b85+gzip) into derived child samples."},
    {"name": "binary_patch", "category": "static", "tags": ["patch", "nop", "invert_branch", "bypass", "crackme"], "summary": "Apply non-destructive patches (bytes, arch-aware nop, invert_branch) into a derived child sample."},
    {"name": "yara_scan", "category": "static", "tags": ["yara", "signatures", "rules", "malware"], "summary": "Scan a sample with YARA-X using built-in or inline rules."},
    {"name": "disassemble_bytes", "category": "static", "tags": ["disasm", "capstone", "assembly", "rip"], "summary": "Disassemble at VA/offset with automatic RIP-relative/ADRP target resolution and symbol/string comments."},
    {"name": "managed_inspect", "category": "static", "tags": ["android", "apk", "dex", "axml", "manifest", "dalvik", "dotnet", "il", "cil", "mobile"], "summary": "Zero-dep Android APK/AXML/DEX & .NET CIL inspection: decode manifests, list/disassemble Dalvik & CIL methods, and derive APK native .so libraries."},
    {"name": "js_deobfuscate", "category": "static", "tags": ["javascript", "js", "deobfuscate", "obfuscator", "web", "miniprogram", "frontend"], "summary": "Safe offline pure-Python JavaScript deobfuscator (zero Node/eval): string-array resolution, unescaping, constant folding, beautification, and API/key signal extraction."},
    {"name": "protocol_inspect", "category": "static", "tags": ["protocol", "protobuf", "tlv", "pcap", "pcapng", "network", "wire"], "summary": "Zero-dep binary protocol & capture inspector: schema-less Protobuf decoding, TLV/length-prefixed framing detection, and PCAP/PCAPNG packet extraction."},
    {"name": "wasm_inspect", "category": "static", "tags": ["wasm", "webassembly", "wat", "disasm", "emulate", "interpreter", "frontend"], "summary": "Zero-dep WebAssembly 1.0 WAT disassembly and offline stack-machine emulation (linear memory seeding/reading, loop/call execution)."},
    {"name": "functions_list", "category": "graph", "tags": ["functions", "rank", "pdata", "demangle", "gopclntab"], "summary": "List ranked functions merging backend + PE64 .pdata functions, Go/Rust demangling, and live renames."},
    {"name": "call_graph_slice", "category": "graph", "tags": ["slice", "callgraph", "anchor", "suspicious", "crypto", "iat"], "summary": "Extract a token-budgeted Entry->Sink call-graph slice from seed, string, API/IAT, or crypto anchors."},
    {"name": "function_decompile", "category": "graph", "tags": ["decompile", "pseudocode", "rizin", "ghidra", "bridge"], "summary": "Decompile a function with live symbol/type/decoded-value overlay and explicit output_kind."},
    {"name": "function_xrefs", "category": "graph", "tags": ["xrefs", "callers", "callees"], "summary": "Return callers and callees for a function."},
    {"name": "function_cfg", "category": "graph", "tags": ["cfg", "blocks", "branches", "controlflow"], "summary": "Return basic-block control flow graph with jump and fail edges."},
    {"name": "binary_diff", "category": "graph", "tags": ["diff", "patch", "compare", "vulnerability"], "summary": "Diff functions across two binaries to pinpoint added, removed, and modified code."},
    {"name": "annotate_symbol", "category": "graph", "tags": ["rename", "comment", "type", "struct", "tag", "overlay"], "summary": "Persist rename, comment, decoded_value, tag, or C prototype/struct type for live overlay."},
    {"name": "export_annotations", "category": "graph", "tags": ["export", "ida", "ghidra", "rizin", "markdown", "bridge"], "summary": "Export verified findings to IDA/Ghidra/Rizin/Markdown or push directly to a live IDE bridge."},
    {"name": "emulate_function", "category": "verify", "tags": ["unicorn", "emulate", "peb", "stubs", "smc", "oep", "pre_calls"], "summary": "Micro-emulate a function in Unicorn with WinAPI/libc stubs, PEB, pre_calls chaining, and SMC/OEP trap."},
    {"name": "emulate_trace", "category": "verify", "tags": ["trace", "breakpoint", "vm", "dispatch", "indirect", "unicorn"], "summary": "Trace Unicorn breakpoints (registers & memory) and dynamic indirect call/jump VM dispatch targets."},
    {"name": "emulate_batch_decrypt", "category": "verify", "tags": ["decrypt", "batch", "strings", "callsite", "unicorn"], "summary": "Recover call-site arguments and batch-emulate all invocations of a decryptor function."},
    {"name": "resolve_api_hashes", "category": "verify", "tags": ["hash", "ror13", "djb2", "fnv1a", "api", "obfuscation"], "summary": "Resolve hidden 32-bit API hashes statically or dynamically via Unicorn custom-hash emulation."},
    {"name": "solve_symbolic", "category": "verify", "tags": ["angr", "symbolic", "path", "crackme"], "summary": "Solve execution paths with angr and cross-verify candidate inputs in Unicorn."},
    {"name": "solve_z3", "category": "verify", "tags": ["z3", "smt", "constraints", "keygen", "bitvector"], "summary": "Solve bitvector SMT-LIB2 constraints directly via Z3."},
    {"name": "crypto_transform", "category": "verify", "tags": ["crypto", "decrypt", "encrypt", "aes", "sm4", "chacha20", "rc4", "xtea", "tea", "rc5", "xor"], "summary": "Run verified pure-Python standard cipher encrypt/decrypt (AES, SM4, ChaCha20, RC4, XTEA, TEA, RC5, XOR)."},
    {"name": "emulate_jni", "category": "verify", "tags": ["android", "jni", "so", "arm64", "jnienv", "registernatives", "mobile", "unicorn"], "summary": "Scan Android JNI exports or offline-emulate JNI native methods and JNI_OnLoad (RegisterNatives) with synthetic JNIEnv*/JavaVM* stubs."},
    {"name": "microfuzz_function", "category": "verify", "tags": ["fuzz", "microfuzz", "coverage", "crash", "poc", "unicorn", "vulnerability"], "summary": "Coverage-guided Unicorn function micro-fuzzer that automatically finds target branch hits, return-value matches, and crash PoCs."},
    {"name": "win_inspect", "category": "static", "tags": ["windows", "pe", "api-hash", "ror13", "djb2", "peb", "heavens-gate", "syscall", "overlay", "rsrc"], "summary": "Inspect Windows PE API hashing (ROR13/DJB2/CRC32/FNV1a/SDBM), PEB/TEB/Heaven's Gate/NT syscall evasion, and PE overlay/.rsrc payloads."},
    {"name": "macho_inspect", "category": "static", "tags": ["macos", "ios", "macho", "objc", "swift", "entitlements", "codesign", "cfstring"], "summary": "Pure-Python macOS/iOS Mach-O Objective-C 2.0 classes/methods/IMPs/CFStrings, Swift 5+ types/demangling, and LC_CODE_SIGNATURE entitlements inspector."},
    {"name": "bundle_inspect", "category": "static", "tags": ["pyinstaller", "asar", "electron", "hermes", "flutter", "dart", "pyc", "bundle", "unpack"], "summary": "Inspect or extract cross-platform app bundles & bytecode (PyInstaller MEI/.pyc, Electron ASAR, React Native Hermes .hbc, Flutter Dart AOT)."},
    {"name": "deobf_cfg", "category": "graph", "tags": ["ollvm", "cff", "deobfuscate", "unflatten", "opaque-predicate", "mba", "cfg"], "summary": "Deobfuscate native x86_64/ARM64 function CFGs: OLLVM control-flow unflattening, opaque-predicate/dead-block pruning, and MBA simplification."},
    {"name": "recover_types", "category": "graph", "tags": ["struct", "types", "c-header", "ida", "offsets", "fields"], "summary": "Recover cross-function C struct layouts, field types, compilable C headers, and IDA Python snippets."},
    {"name": "link_project", "category": "graph", "tags": ["multi-binary", "project", "apk", "jni", "asar", "wasm", "imports", "exports"], "summary": "Cross-link multi-binary projects: Android APK DEX<->JNI .so, JS/Electron ASAR<->WASM, and native imports<->exports."},
    {"name": "taint_audit", "category": "graph", "tags": ["taint", "audit", "source-to-sink", "bounds", "security", "remediation"], "summary": "Run defensive static source-to-sink data-flow & missing-validation audit with remediation recommendations."},
    {"name": "slice_trace", "category": "verify", "tags": ["vm", "devirtualize", "trace", "slice", "dispatcher", "unicorn", "dead-code"], "summary": "Emulate in Unicorn, detect VM indirect-branch dispatchers, and backward-slice execution traces to core semantics."},
    {"name": "audit_report", "category": "static", "tags": ["report", "html", "markdown", "yara", "evidence", "lineage", "export"], "summary": "Build an evidence-backed Markdown/HTML audit report and yara-x-validated defensive YARA rule."},
    {"name": "ai_inspect", "category": "static", "tags": ["ai", "ml", "pickle", "pytorch", "safetensors", "gguf", "onnx", "supply-chain"], "summary": "Read-only security & metadata auditor for AI/ML artifacts (PyTorch/Pickle bytecode, Safetensors, GGUF template injection, ONNX)."},
    {"name": "kernel_ir_inspect", "category": "static", "tags": ["ebpf", "btf", "llvm", "bitcode", "cuda", "fatbin", "ptx", "gpu", "kernel"], "summary": "Inspect Linux eBPF/BTF bytecode, LLVM Bitcode (.bc), and CUDA Fatbin/PTX kernels."},
    {"name": "plugin_manage", "category": "jobs", "tags": ["plugin", "microkernel", "extension", "inspector", "scaffold", "custom"], "summary": "List, inspect, execute, or scaffold Microkernel plugins (built-in inspectors, entry_points, and ~/.rikune/plugins/*.py)."},
    {"name": "job_manage", "category": "jobs", "tags": ["async", "job", "ghidra", "index"], "summary": "Start or poll background jobs such as headless Ghidra indexing."},
    {"name": "artifact_read", "category": "jobs", "tags": ["artifact", "pagination", "truncated"], "summary": "Read persisted or truncated tool outputs in paginated slices."},
    {"name": "tool_search", "category": "jobs", "tags": ["search", "discover", "help", "intent"], "summary": "Find Rikune tools by natural-language intent, tag, or category."},
)


def _parse_int_addr(value: str | int) -> int:
    parsed = parse_address(value)
    if parsed is None:
        raise ValueError(f"Invalid integer or hex address: {value!r}")
    return parsed


def create_mcp_server(engine: RikuneEngine | None = None) -> MCPServer:
    """Create a configured FastMCP/MCPServer instance bound to a RikuneEngine."""
    eng = engine or RikuneEngine(RikuneConfig())
    server = MCPServer(
        name="rikune",
        title="Rikune Verified Reverse-Engineering Engine",
        version=__version__,
        instructions=SERVER_INSTRUCTIONS,
    )

    # ------------------------------------------------------------------
    # 1. System & Sample Workspace (4 tools)
    # ------------------------------------------------------------------

    @server.tool(name="engine_status", annotations=READ_ONLY)
    def engine_status() -> dict[str, Any]:
        """Inspect available decompiler backends (rizin, ghidra), verification engines (unicorn, angr, z3), and sample count."""
        return eng.status()

    @server.tool(name="sample_open", annotations=MUTATING)
    def sample_open(path: str) -> dict[str, Any]:
        """Import a local PE/ELF/Mach-O/raw binary into the SHA-256 read-only workspace and return its sample metadata."""
        return eng.open_sample(path).model_dump()

    @server.tool(name="sample_list", annotations=READ_ONLY)
    def sample_list(limit: int = 30) -> dict[str, Any]:
        """List samples stored in the Rikune workspace."""
        items = [s.model_dump() for s in eng.list_samples(limit=limit)]
        return {"count": len(items), "samples": items}

    @server.tool(name="sample_lineage", annotations=READ_ONLY)
    def sample_lineage(sample: str) -> dict[str, Any]:
        """Inspect the parent-child derivation tree (e.g., packed -> unpacked -> decrypted payload) for a sample."""
        return eng.sample_lineage(sample).model_dump()

    @server.tool(name="sample_derive", annotations=MUTATING)
    def sample_derive(
        parent_sample: str,
        hex_bytes: str,
        filename: str,
        derivation_note: str,
    ) -> dict[str, Any]:
        """Register decrypted/unpacked bytes as a child sample linked to parent_sample for continued analysis."""
        data = bytes.fromhex(hex_bytes.replace(" ", ""))
        return eng.derive_sample(
            parent_sample,
            data=data,
            filename=filename,
            derivation_note=derivation_note,
        ).model_dump()

    # ------------------------------------------------------------------
    # 2. Static Analysis Primitives (4 tools)
    # ------------------------------------------------------------------

    @server.tool(name="static_triage", annotations=READ_ONLY)
    def static_triage(sample: str) -> dict[str, Any]:
        """Run fast static triage: format, arch, hardening, sections & entropy, suspicious imports, heuristic findings, and top strings."""
        report = eng.static_triage(sample)
        return eng.guard.bound_payload(
            report.model_dump(),
            sample_sha256=report.sample.sha256,
            kind="static_triage",
            title=f"Static triage for {report.sample.filename}",
        )

    @server.tool(name="strings_search", annotations=READ_ONLY)
    def strings_search(
        sample: str,
        query: str | None = None,
        regex: bool = False,
        section: str | None = None,
        exclude_executable: bool = False,
        min_length: int = 4,
        max_string_length: int = 512,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Extract and search ASCII & UTF-16LE strings with virtual addresses, file offsets, section filtering, length capping, and optional executable-section exclusion."""
        resolved = eng.workspace.resolve(sample)
        hits = [
            h.model_dump()
            for h in eng.search_strings(
                resolved.sha256,
                query=query,
                regex=regex,
                section=section,
                exclude_executable=exclude_executable,
                min_length=min_length,
                max_string_length=max_string_length,
                offset=offset,
                limit=limit,
            )
        ]
        return eng.guard.bound_payload(
            {"sample_sha256": resolved.sha256, "count": len(hits), "strings": hits},
            sample_sha256=resolved.sha256,
            kind="strings",
            title=f"Strings ({query or 'all'})",
        )

    @server.tool(name="memory_read", annotations=READ_ONLY)
    def memory_read(
        sample: str,
        address: str | None = None,
        file_offset: int | None = None,
        length: int = 256,
        fmt: MemoryFormat = "hexdump",
    ) -> dict[str, Any]:
        """Read raw binary data by virtual address (including zero-filled .bss tails) or file offset as hexdump, hex, u32, u64, ascii, or utf16."""
        resolved = eng.workspace.resolve(sample)
        addr_int = _parse_int_addr(address) if address is not None else None
        res = eng.read_memory(
            resolved.sha256,
            address=addr_int,
            file_offset=file_offset,
            length=length,
            fmt=fmt,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="memory_read",
            title=f"Memory read @ {address or file_offset}",
        )

    @server.tool(name="bytes_search", annotations=READ_ONLY)
    def bytes_search_tool(
        sample: str,
        pattern: str,
        section: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search binary bytes using IDA/YARA-style hex patterns with optional ?? wildcards (e.g. '48 8b 05 ?? ?? ?? ??')."""
        resolved = eng.workspace.resolve(sample)
        hits = [h.model_dump() for h in eng.search_bytes(resolved.sha256, pattern, section=section, limit=limit)]
        return eng.guard.bound_payload(
            {"sample_sha256": resolved.sha256, "pattern": pattern, "count": len(hits), "hits": hits},
            sample_sha256=resolved.sha256,
            kind="bytes_search",
            title=f"Byte search {pattern[:32]}",
        )

    @server.tool(name="data_xrefs", annotations=READ_ONLY)
    def data_xrefs_tool(
        sample: str,
        target_va: str,
        range_size: int = 1,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Find code instructions referencing a static data virtual address or table range [target_va, target_va+range_size)."""
        resolved = eng.workspace.resolve(sample)
        hits = [
            h.model_dump()
            for h in eng.data_xrefs(
                resolved.sha256,
                _parse_int_addr(target_va),
                range_size=range_size,
                limit=limit,
            )
        ]
        return eng.guard.bound_payload(
            {"sample_sha256": resolved.sha256, "target_va": target_va, "count": len(hits), "xrefs": hits},
            sample_sha256=resolved.sha256,
            kind="data_xrefs",
            title=f"Data xrefs to {target_va}",
        )

    @server.tool(name="carve_payloads", annotations=MUTATING)
    def carve_payloads_tool(
        sample: str,
        derive: bool = False,
        max_payloads: int = 10,
    ) -> dict[str, Any]:
        """Scan for embedded PE/ELF/Mach-O/ZIP/Gzip/XZ/Zstd payloads at offset > 0 and optionally register them as derived child samples."""
        resolved = eng.workspace.resolve(sample)
        res = eng.carve_payloads(resolved.sha256, derive=derive, max_payloads=max_payloads)
        return res.model_dump()

    @server.tool(name="binary_patch", annotations=MUTATING)
    def binary_patch_tool(
        sample: str,
        patches: list[dict[str, Any]],
        filename: str | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        """Apply non-destructive patches (each item: {address/file_offset, kind: 'bytes'|'nop'|'invert_branch', hex_bytes?, length?}) and return the derived child sample."""
        ops: list[PatchOp] = []
        for p in patches:
            addr = _parse_int_addr(p["address"]) if p.get("address") is not None else None
            off = int(p["file_offset"]) if p.get("file_offset") is not None else None
            ops.append(
                PatchOp(
                    address=addr,
                    file_offset=off,
                    kind=p.get("kind", "bytes"),
                    hex_bytes=p.get("hex_bytes"),
                    length=int(p["length"]) if p.get("length") is not None else None,
                )
            )
        return eng.patch_binary(sample, ops, filename=filename, note=note).model_dump()

    @server.tool(name="yara_scan", annotations=READ_ONLY)
    def yara_scan(
        sample: str,
        rule_source: str | None = None,
        rules_path: str | None = None,
    ) -> dict[str, Any]:
        """Scan a sample with YARA-X using built-in rules, a rule path, or an inline YARA rule."""
        resolved = eng.workspace.resolve(sample)
        hits = [
            h.model_dump()
            for h in eng.scan_yara(
                resolved.sha256,
                rule_source=rule_source,
                rules_path=rules_path,
            )
        ]
        return {"sample_sha256": resolved.sha256, "match_count": len(hits), "matches": hits}

    @server.tool(name="disassemble_bytes", annotations=READ_ONLY)
    def disassemble_bytes(
        sample: str,
        address: str | None = None,
        file_offset: int | None = None,
        byte_length: int | None = None,
        max_instructions: int = 64,
    ) -> dict[str, Any]:
        """Fast Capstone disassembly at a virtual address, file offset, or binary entrypoint (auto-sizes byte window from max_instructions when omitted)."""
        resolved = eng.workspace.resolve(sample)
        addr_int = _parse_int_addr(address) if address is not None else None
        insns = [
            i.model_dump()
            for i in eng.disassemble(
                resolved.sha256,
                address=addr_int,
                file_offset=file_offset,
                byte_length=byte_length,
                max_instructions=max_instructions,
            )
        ]
        return {"sample_sha256": resolved.sha256, "count": len(insns), "instructions": insns}

    # ------------------------------------------------------------------
    # 3. Decompilation, Call-Graph Slicing & Live Overlay (6 tools)
    # ------------------------------------------------------------------

    @server.tool(name="functions_list", annotations=READ_ONLY)
    def functions_list(
        sample: str,
        backend: str = "auto",
        query: str | None = None,
        regex: bool = False,
        exclude_stdlib: bool = False,
        include_imports: bool = False,
        sort_by: Literal["score", "address", "size"] = "score",
        min_addr: str | int | None = None,
        max_addr: str | int | None = None,
        offset: int = 0,
        limit: int = 60,
    ) -> dict[str, Any]:
        """List ranked functions (with live renamed display names and tags applied)."""
        resolved = eng.workspace.resolve(sample)
        lo = parse_address(min_addr) if min_addr is not None else None
        hi = parse_address(max_addr) if max_addr is not None else None
        fns = [
            f.model_dump()
            for f in eng.list_functions(
                resolved.sha256,
                backend=backend,
                query=query,
                regex=regex,
                exclude_stdlib=exclude_stdlib,
                include_imports=include_imports,
                sort_by=sort_by,
                min_addr=lo,
                max_addr=hi,
                offset=offset,
                limit=limit,
            )
        ]
        return eng.guard.bound_payload(
            {"sample_sha256": resolved.sha256, "count": len(fns), "functions": fns},
            sample_sha256=resolved.sha256,
            kind="functions",
            title="Function list",
        )

    @server.tool(name="call_graph_slice", annotations=READ_ONLY)
    def call_graph_slice(
        sample: str,
        seed_targets: list[str] | None = None,
        string_anchors: list[str] | None = None,
        api_anchors: list[str] | None = None,
        crypto_anchors: bool = False,
        backend: str = "auto",
        max_functions: int = 10,
        max_depth: int = 3,
        include_decompile: bool = True,
        char_budget: int = 14000,
    ) -> dict[str, Any]:
        """Extract a token-budgeted call-graph subgraph from entrypoints, seeds, string anchors, API anchors (['suspicious'] or ['crypto']), or crypto constant anchors."""
        resolved = eng.workspace.resolve(sample)
        sliced = eng.slice_graph(
            resolved.sha256,
            backend=backend,
            seed_targets=seed_targets,
            string_anchors=string_anchors,
            api_anchors=api_anchors,
            crypto_anchors=crypto_anchors,
            max_functions=max_functions,
            max_depth=max_depth,
            include_decompile=include_decompile,
            char_budget=char_budget,
        )
        return eng.guard.bound_payload(
            sliced.model_dump(),
            sample_sha256=resolved.sha256,
            kind="call_graph_slice",
            title="Call-graph slice",
        )

    @server.tool(name="function_decompile", annotations=READ_ONLY)
    def function_decompile(
        sample: str,
        target: str,
        backend: str = "auto",
        include_disasm: bool = False,
        lift: bool = False,
        deobf: bool = False,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        """Decompile a function by name or hex address, automatically applying live renames, comments, and verified decoded values. Pass lift=True for structured C-like CFG pseudocode, or deobf=True to also run OLLVM unflattening, opaque-predicate pruning, and MBA simplification."""
        resolved = eng.workspace.resolve(sample)
        res = eng.decompile(
            resolved.sha256,
            target,
            backend=backend,
            include_disasm=include_disasm,
            lift=lift,
            deobf=deobf,
            max_chars=max_chars,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="decompile",
            title=f"Decompile {target}",
        )

    @server.tool(name="function_xrefs", annotations=READ_ONLY)
    def function_xrefs(sample: str, target: str, backend: str = "auto") -> dict[str, Any]:
        """Return callers and callees for a target function name or hex address."""
        resolved = eng.workspace.resolve(sample)
        xr = eng.xrefs(resolved.sha256, target, backend=backend)
        return {
            "sample_sha256": resolved.sha256,
            "target": target,
            "callers": [c.model_dump() for c in xr["callers"]],
            "callees": [c.model_dump() for c in xr["callees"]],
        }

    @server.tool(name="function_cfg", annotations=READ_ONLY)
    def function_cfg(sample: str, target: str, backend: str = "auto") -> dict[str, Any]:
        """Return basic-block control flow graph (CFG) with jump/fail edges for a target function."""
        resolved = eng.workspace.resolve(sample)
        cfg_res = eng.cfg(resolved.sha256, target, backend=backend)
        return eng.guard.bound_payload(
            cfg_res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="cfg",
            title=f"CFG {target}",
        )

    @server.tool(name="binary_diff", annotations=READ_ONLY)
    def binary_diff(
        sample_a: str,
        sample_b: str,
        backend: str = "auto",
        semantic_target: str | None = None,
        semantic_target_b: str | None = None,
        audit: bool = False,
        top_k: int = 15,
    ) -> dict[str, Any]:
        """Compare functions across two binaries. Pass semantic_target for single-function CFG patch diff, or audit=True for whole-binary semantic patch risk ranking."""
        if audit:
            rec_a = eng.workspace.resolve(sample_a)
            rep = eng.audit_patch(sample_a, sample_b, backend=backend, top_k=top_k)
            return eng.guard.bound_payload(
                rep.model_dump(),
                sample_sha256=rec_a.sha256,
                kind="patch_audit",
                title="Whole-binary semantic patch audit",
            )
        if semantic_target:
            rec_a = eng.workspace.resolve(sample_a)
            sem = eng.diff_function_semantic(
                sample_a,
                sample_b,
                semantic_target,
                target_b=semantic_target_b,
                backend=backend,
            )
            return eng.guard.bound_payload(
                sem.model_dump(),
                sample_sha256=rec_a.sha256,
                kind="semantic_diff",
                title=f"Semantic CFG diff ({semantic_target})",
            )
        res = eng.diff_binaries(sample_a, sample_b, backend=backend)
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=res.sample_a,
            kind="binary_diff",
            title=f"Diff {res.sample_a[:8]} vs {res.sample_b[:8]}",
        )

    @server.tool(name="annotate_symbol", annotations=MUTATING)
    def annotate_symbol(
        sample: str,
        address: str,
        kind: str,
        value: str,
        verified: bool = False,
        source: str = "agent",
    ) -> dict[str, Any]:
        """Persist a rename, comment, decoded_value, tag, or type (C prototype/struct) on an address; automatically overlaid in future function lists & decompilations."""
        addr_int = _parse_int_addr(address)
        return eng.annotate(
            sample,
            address=addr_int,
            kind=kind,
            value=value,
            verified=verified,
            source=source,
        ).model_dump()

    @server.tool(name="export_annotations", annotations=READ_ONLY)
    def export_annotations_tool(
        sample: str,
        fmt: ExportFormat = "markdown",
        include_triage: bool = True,
        include_lineage: bool = True,
        push_to_bridge: bool = False,
    ) -> dict[str, Any]:
        """Export verified renames, comments, decoded values, types, and sample lineage to 'ida', 'ghidra', 'rizin', or 'markdown'; optionally push directly to a configured live IDE bridge."""
        resolved = eng.workspace.resolve(sample)
        content = eng.export_annotations(
            resolved.sha256,
            fmt=fmt,
            include_triage=include_triage,
            include_lineage=include_lineage,
        )
        payload: dict[str, Any] = {
            "sample_sha256": resolved.sha256,
            "format": fmt,
            "content": content,
        }
        if push_to_bridge:
            payload["bridge_sync"] = eng.push_annotations_to_bridge(resolved.sha256)
        return eng.guard.bound_payload(
            payload,
            sample_sha256=resolved.sha256,
            kind=f"export_{fmt}",
            title=f"Export ({fmt}) for {resolved.filename}",
        )

    @server.tool(name="unpack_sample", annotations=MUTATING)
    def unpack_sample_tool(sample: str) -> dict[str, Any]:
        """Detect and unpack supported packers (e.g., UPX) in isolation, registering unpacked output as a derived child sample."""
        return eng.unpack(sample).model_dump()

    # ------------------------------------------------------------------
    # 4. Verification Engines: Micro-Emulation, Batch Decrypt & Symbolic (3 tools)
    # ------------------------------------------------------------------

    @server.tool(name="emulate_function", annotations=MUTATING)
    def emulate_function_tool(
        sample: str,
        target: str,
        args: list[int | str] | None = None,
        end_address: str | None = None,
        registers: dict[str, int] | None = None,
        read_memory: dict[str, list[Any]] | None = None,
        write_memory: dict[str, str] | None = None,
        manual_iat_map: dict[str, str] | None = None,
        pre_calls: list[dict[str, Any]] | None = None,
        hook_returns: dict[str, int] | None = None,
        hook_skips: dict[str, str] | None = None,
        max_instructions: int = 10000,
        calling_convention: str | None = None,
        enable_stubs: bool = True,
        stop_on_smc: bool = False,
        smc_cross_section: bool = False,
        record_annotation: bool = True,
        derive_filename: str | None = None,
        derive_memory_label: str | None = None,
        derive_write_index: int | None = None,
        derive_dirty_image_filename: str | None = None,
        set_oep: str | None = None,
    ) -> dict[str, Any]:
        """Micro-emulate a function inside Unicorn (Ring-3 Win64 GDT, TLS, KUSER_SHARED_DATA, synthetic ntdll/kernel32/bcrypt exports, non-invasive hook_returns/hook_skips, @reg read_memory, auto-IAT recovery on dirty-image dump, and stop_on_smc OEP trap)."""
        end_int = _parse_int_addr(end_address) if end_address is not None else None
        oep_int = _parse_int_addr(set_oep) if set_oep is not None else None
        parsed_read_mem: dict[str, tuple[int | str, int]] | None = None
        if read_memory:
            parsed_read_mem = {}
            for label, spec in read_memory.items():
                if not isinstance(spec, list) or len(spec) != 2:
                    raise ValueError(f"read_memory[{label!r}] must be [address_or_@reg, length]")
                raw_addr = spec[0]
                addr_spec: int | str = (
                    raw_addr if isinstance(raw_addr, str) and raw_addr.startswith("@") else _parse_int_addr(raw_addr)
                )
                parsed_read_mem[label] = (addr_spec, int(spec[1]))
        parsed_write_mem: dict[int, bytes] | None = None
        if write_memory:
            parsed_write_mem = {
                _parse_int_addr(addr_s): bytes.fromhex(hex_s.replace(" ", ""))
                for addr_s, hex_s in write_memory.items()
            }
        parsed_iat = {_parse_int_addr(k): v for k, v in manual_iat_map.items()} if manual_iat_map else None
        parsed_hret = {_parse_int_addr(k): int(v) for k, v in hook_returns.items()} if hook_returns else None
        parsed_hskip = (
            {_parse_int_addr(k): _parse_int_addr(v) for k, v in hook_skips.items()} if hook_skips else None
        )
        res = eng.emulate(
            sample,
            target,
            end_address=end_int,
            args=args,
            registers=registers,
            read_memory=parsed_read_mem,
            write_memory=parsed_write_mem,
            manual_iat_map=parsed_iat,
            pre_calls=pre_calls,
            hook_returns=parsed_hret,
            hook_skips=parsed_hskip,
            max_instructions=max_instructions,
            calling_convention=calling_convention,
            enable_stubs=enable_stubs,
            stop_on_smc=stop_on_smc,
            smc_cross_section=smc_cross_section,
            record_decoded_as_annotation=record_annotation,
            derive_filename=derive_filename,
            derive_memory_label=derive_memory_label,
            derive_write_index=derive_write_index,
            derive_dirty_image_filename=derive_dirty_image_filename,
            set_oep=oep_int,
        )
        return res.model_dump()

    @server.tool(name="emulate_trace", annotations=READ_ONLY)
    def emulate_trace_tool(
        sample: str,
        target: str,
        args: list[int | str] | None = None,
        end_address: str | None = None,
        registers: dict[str, int] | None = None,
        pre_calls: list[dict[str, Any]] | None = None,
        breakpoints: list[str] | None = None,
        watch_regs: list[str] | None = None,
        watch_mem: dict[str, list[Any]] | None = None,
        trace_indirect_branches: bool = True,
        trace_direct_calls: bool = False,
        max_instructions: int = 50000,
        max_events: int = 200,
        calling_convention: str | None = None,
        enable_stubs: bool = True,
    ) -> dict[str, Any]:
        """Trace Unicorn breakpoints (recording register & memory snapshots) and dynamic indirect call/jump targets (VM handler dispatch tables)."""
        resolved = eng.workspace.resolve(sample)
        end_int = _parse_int_addr(end_address) if end_address is not None else None
        bp_ints = [_parse_int_addr(b) for b in breakpoints] if breakpoints else None
        parsed_watch_mem: dict[str, tuple[int, int]] | None = None
        if watch_mem:
            parsed_watch_mem = {}
            for label, spec in watch_mem.items():
                if not isinstance(spec, list) or len(spec) != 2:
                    raise ValueError(f"watch_mem[{label!r}] must be [address, length]")
                parsed_watch_mem[label] = (_parse_int_addr(spec[0]), int(spec[1]))
        res = eng.trace_emulation(
            resolved.sha256,
            target,
            end_address=end_int,
            args=args,
            registers=registers,
            pre_calls=pre_calls,
            breakpoints=bp_ints,
            watch_regs=watch_regs,
            watch_mem=parsed_watch_mem,
            trace_indirect_branches=trace_indirect_branches,
            trace_direct_calls=trace_direct_calls,
            max_instructions=max_instructions,
            max_events=max_events,
            calling_convention=calling_convention,
            enable_stubs=enable_stubs,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="emulate_trace",
            title=f"Trace {target}",
        )

    @server.tool(name="emulate_batch_decrypt", annotations=MUTATING)
    def emulate_batch_decrypt_tool(
        sample: str,
        target: str,
        backend: str = "auto",
        persist_annotations: bool = True,
        max_call_sites: int = 64,
        max_instructions: int = 10000,
    ) -> dict[str, Any]:
        """Discover all call-sites of a decryptor function, recover caller arguments via backward window emulation, execute each in Unicorn, and persist [VERIFIED] decoded strings."""
        resolved = eng.workspace.resolve(sample)
        res = eng.batch_decrypt(
            resolved.sha256,
            target,
            backend=backend,
            persist_annotations=persist_annotations,
            max_call_sites=max_call_sites,
            max_instructions=max_instructions,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="batch_decrypt",
            title=f"Batch decrypt for {target}",
        )

    @server.tool(name="resolve_api_hashes", annotations=MUTATING)
    def resolve_api_hashes_tool(
        sample: str,
        hashes: list[str] | None = None,
        scan_function: str | None = None,
        hash_function: str | None = None,
        algorithms: list[str] | None = None,
        extra_names: list[str] | None = None,
        seed: int | None = None,
        bits: int | None = None,
        persist_annotations: bool = True,
    ) -> dict[str, Any]:
        """Resolve 32-bit or 64-bit API hashes (ROR13/ROR7/DJB2/SDBM/FNV1a/CRC32/UTF-16LE DLLs) or dynamically emulate a custom binary hash function in Unicorn, persisting [VERIFIED] API names."""
        resolved = eng.workspace.resolve(sample)
        parsed_hashes = [_parse_int_addr(h) for h in hashes] if hashes else None
        report = eng.resolve_api_hashes(
            resolved.sha256,
            hashes=parsed_hashes,
            scan_function=scan_function,
            hash_function=hash_function,
            algorithms=algorithms,
            extra_names=extra_names,
            seed=seed,
            bits=bits,
            persist_annotations=persist_annotations,
        )
        return eng.guard.bound_payload(
            report.model_dump(),
            sample_sha256=resolved.sha256,
            kind="api_hashes",
            title="API hash resolution",
        )

    @server.tool(name="solve_symbolic", annotations=READ_ONLY)
    def solve_symbolic_tool(
        sample: str,
        start_address: str,
        find_addresses: list[str],
        avoid_addresses: list[str] | None = None,
        symbolic_arg_len: int = 32,
        printable_only: bool = True,
        max_steps: int = 2000,
        verify_with_unicorn: bool = True,
    ) -> dict[str, Any]:
        """Run angr symbolic path solving from start_address to find_addresses while avoiding avoid_addresses, with optional Unicorn cross-verification."""
        res = eng.solve_symbolic(
            sample,
            start_address=_parse_int_addr(start_address),
            find_addresses=[_parse_int_addr(a) for a in find_addresses],
            avoid_addresses=[_parse_int_addr(a) for a in (avoid_addresses or [])],
            symbolic_arg_len=symbolic_arg_len,
            printable_only=printable_only,
            max_steps=max_steps,
            verify_with_unicorn=verify_with_unicorn,
        )
        return res.model_dump()

    @server.tool(name="solve_z3", annotations=READ_ONLY)
    def solve_z3_tool(
        variables: list[str],
        smt2_assertions: list[str],
        bitwidth: int = 8,
    ) -> dict[str, Any]:
        """Solve bitvector SMT-LIB2 constraints directly via Z3 (requires z3-solver / symbolic extra)."""
        return eng.solve_z3(
            variables=variables,
            smt2_assertions=smt2_assertions,
            bitwidth=bitwidth,
        ).model_dump()

    @server.tool(name="crypto_transform", annotations=READ_ONLY)
    def crypto_transform_tool(
        algorithm: str,
        operation: Literal["encrypt", "decrypt"],
        data_hex: str,
        key_hex: str,
        iv_hex: str | None = None,
        rounds: int | None = None,
        counter: int = 0,
        word_endian: Literal["big", "little"] | None = None,
    ) -> dict[str, Any]:
        """Run verified pure-Python standard cipher encrypt/decrypt (aes-ecb/cbc/ctr, sm4-ecb/cbc, chacha20, rc4, xtea-ecb/cbc, tea-ecb, rc5-ecb/cbc, xor)."""
        raw_data = bytes.fromhex(data_hex.strip().removeprefix("0x").replace(" ", ""))
        raw_key = bytes.fromhex(key_hex.strip().removeprefix("0x").replace(" ", ""))
        raw_iv = (
            bytes.fromhex(iv_hex.strip().removeprefix("0x").replace(" ", ""))
            if iv_hex is not None
            else None
        )
        return eng.crypto_transform(
            algorithm=algorithm,
            operation=operation,
            data=raw_data,
            key=raw_key,
            iv=raw_iv,
            rounds=rounds,
            counter=counter,
            word_endian=word_endian,
        ).model_dump()

    @server.tool(name="managed_inspect", annotations=MUTATING)
    def managed_inspect_tool(
        sample: str,
        action: Literal["manifest", "classes", "disasm_method", "extract_native"] = "classes",
        target: str | None = None,
        query: str | None = None,
        limit: int = 100,
        derive: bool = False,
    ) -> dict[str, Any]:
        """Zero-dep Android APK/AXML/DEX & .NET CIL inspection (decode binary manifest, list/disassemble Dalvik & CIL methods, derive APK native .so libs)."""
        resolved = eng.workspace.resolve(sample)
        res = eng.managed_inspect(
            resolved.sha256,
            action=action,
            target=target,
            query=query,
            limit=limit,
            derive=derive,
        )
        return eng.guard.bound_payload(
            res,
            sample_sha256=resolved.sha256,
            kind="managed_inspect",
            title=f"Managed inspect ({action})",
        )

    @server.tool(name="js_deobfuscate", annotations=MUTATING)
    def js_deobfuscate_tool(
        sample: str,
        beautify: bool = True,
        derive: bool = False,
        filename: str | None = None,
        max_output_chars: int = 200_000,
    ) -> dict[str, Any]:
        """Safe offline pure-Python JavaScript / mini-program deobfuscator (zero Node/eval): resolves string arrays, unescapes, folds constants, extracts APIs/headers/keys, optionally derives readable JS."""
        resolved = eng.workspace.resolve(sample)
        res = eng.js_deobfuscate(
            resolved.sha256,
            beautify=beautify,
            derive=derive,
            filename=filename,
            max_output_chars=max_output_chars,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="js_deobfuscate",
            title="JavaScript deobfuscation",
        )

    @server.tool(name="protocol_inspect", annotations=READ_ONLY)
    def protocol_inspect_tool(
        sample: str,
        mode: Literal["auto", "protobuf", "tlv", "pcap"] = "auto",
        max_items: int = 100,
    ) -> dict[str, Any]:
        """Zero-dep binary protocol & capture inspector: schema-less Protobuf wire decoding, TLV/length-prefixed framing detection, and PCAP/PCAPNG packet extraction."""
        resolved = eng.workspace.resolve(sample)
        res = eng.protocol_inspect(resolved.sha256, mode=mode, max_items=max_items)
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="protocol_inspect",
            title=f"Protocol inspect ({mode})",
        )

    @server.tool(name="wasm_inspect", annotations=READ_ONLY)
    def wasm_inspect_tool(
        sample: str,
        target: str | int,
        action: Literal["disasm", "emulate"] = "disasm",
        args: list[int] | None = None,
        write_memory: dict[str, str] | None = None,
        read_memory: dict[str, list[int]] | None = None,
        max_instructions: int = 512,
        max_steps: int = 100_000,
    ) -> dict[str, Any]:
        """Zero-dep WebAssembly 1.0 WAT disassembly or offline stack-machine emulation."""
        resolved = eng.workspace.resolve(sample)
        wmem = (
            {_parse_int_addr(k): bytes.fromhex(v.replace(" ", "")) for k, v in write_memory.items()}
            if write_memory
            else None
        )
        rmem = (
            {k: (int(v[0]), int(v[1])) for k, v in read_memory.items() if len(v) == 2}
            if read_memory
            else None
        )
        res = eng.wasm_inspect(
            resolved.sha256,
            target,
            action=action,
            args=args,
            write_memory=wmem,
            read_memory=rmem,
            max_instructions=max_instructions,
            max_steps=max_steps,
        )
        return eng.guard.bound_payload(
            res,
            sample_sha256=resolved.sha256,
            kind="wasm_inspect",
            title=f"WASM {action} ({target})",
        )

    @server.tool(name="emulate_jni", annotations=READ_ONLY)
    def emulate_jni_tool(
        sample: str,
        target: str | None = None,
        java_args: list[Any] | None = None,
        mode: Literal["jni_method", "jni_onload", "scan_exports"] = "jni_method",
        max_instructions: int = 50000,
    ) -> dict[str, Any]:
        """Scan Android JNI exports or offline-emulate JNI native methods / JNI_OnLoad (RegisterNatives) with synthetic JNIEnv*/JavaVM* stubs."""
        resolved = eng.workspace.resolve(sample)
        parsed_args: list[Any] | None = None
        if java_args is not None:
            parsed_args = [
                bytes.fromhex(a[4:].replace(" ", "")) if isinstance(a, str) and a.startswith("hex:") else a
                for a in java_args
            ]
        res = eng.emulate_jni(
            resolved.sha256,
            target,
            java_args=parsed_args,
            mode=mode,
            max_instructions=max_instructions,
        )
        return eng.guard.bound_payload(
            res,
            sample_sha256=resolved.sha256,
            kind="emulate_jni",
            title=f"JNI {mode} ({target or 'exports'})",
        )

    @server.tool(name="microfuzz_function", annotations=READ_ONLY)
    def microfuzz_function_tool(
        sample: str,
        target: str,
        max_iterations: int = 400,
        max_instructions: int = 4000,
        pass_length_arg: bool = True,
        min_len: int = 1,
        max_len: int = 64,
        seed_inputs: list[str] | None = None,
        dictionary: list[str] | None = None,
        target_address: str | None = None,
        target_return_value: int | None = None,
        printable_only: bool = False,
    ) -> dict[str, Any]:
        """Run coverage-guided Unicorn micro-fuzzing on a target function to discover branch hits, matching return values, or crash PoCs."""
        resolved = eng.workspace.resolve(sample)

        def _dec(val: str) -> bytes:
            return bytes.fromhex(val[4:].replace(" ", "")) if val.startswith("hex:") else val.encode("utf-8")

        res = eng.microfuzz(
            resolved.sha256,
            target,
            max_iterations=max_iterations,
            max_instructions=max_instructions,
            pass_length_arg=pass_length_arg,
            min_len=min_len,
            max_len=max_len,
            seed_inputs=[_dec(s) for s in seed_inputs] if seed_inputs else None,
            dictionary=[_dec(d) for d in dictionary] if dictionary else None,
            target_address=_parse_int_addr(target_address) if target_address else None,
            target_return_value=target_return_value,
            printable_only=printable_only,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="microfuzz",
            title=f"Micro-fuzz {target}",
        )

    @server.tool(name="win_inspect", annotations=MUTATING)
    def win_inspect_tool(
        sample: str,
        resolve_hashes: list[str] | None = None,
        derive_overlay: bool = False,
    ) -> dict[str, Any]:
        """Inspect Windows PE API hashing (ROR13/DJB2/CRC32/FNV1a/SDBM), PEB/TEB/Heaven's Gate/direct&indirect NT syscalls, and PE overlay/.rsrc payloads."""
        resolved = eng.workspace.resolve(sample)
        parsed = [_parse_int_addr(h) for h in resolve_hashes] if resolve_hashes else None
        res = eng.win_inspect(
            resolved.sha256,
            resolve_hashes=parsed,
            derive_overlay=derive_overlay,
        )
        return eng.guard.bound_payload(
            res,
            sample_sha256=resolved.sha256,
            kind="win_inspect",
            title="Windows PE malware & evasion inspection",
        )

    @server.tool(name="macho_inspect", annotations=READ_ONLY)
    def macho_inspect_tool(
        sample: str,
        arch: str | None = None,
        max_classes: int = 200,
        max_cfstrings: int = 200,
    ) -> dict[str, Any]:
        """Pure-Python macOS/iOS 64-bit Mach-O & Fat inspector: Objective-C 2.0 classes/methods/IMPs/CFStrings, Swift 5+ types/demangling, and LC_CODE_SIGNATURE entitlements."""
        resolved = eng.workspace.resolve(sample)
        res = eng.macho_inspect(
            resolved.sha256,
            arch=arch,
            max_classes=max_classes,
            max_cfstrings=max_cfstrings,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="macho_inspect",
            title="Mach-O ObjC/Swift/Entitlements inspection",
        )

    @server.tool(name="bundle_inspect", annotations=MUTATING)
    def bundle_inspect_tool(
        sample: str,
        query: str | None = None,
        derive: bool = False,
        max_entries: int = 200,
        max_extract: int = 20,
    ) -> dict[str, Any]:
        """Inspect or extract cross-platform app bundles & bytecode (PyInstaller MEI/.pyc, Electron ASAR, React Native Hermes .hbc, Flutter Dart AOT)."""
        resolved = eng.workspace.resolve(sample)
        res = eng.bundle_inspect(
            resolved.sha256,
            query=query,
            derive=derive,
            max_entries=max_entries,
            max_extract=max_extract,
        )
        return eng.guard.bound_payload(
            res,
            sample_sha256=resolved.sha256,
            kind="bundle_inspect",
            title="App bundle & bytecode inspection",
        )

    @server.tool(name="deobf_cfg", annotations=READ_ONLY)
    def deobf_cfg_tool(
        sample: str,
        target: str,
        backend: str = "auto",
    ) -> dict[str, Any]:
        """Deobfuscate native x86_64/ARM64 function CFGs: OLLVM control-flow unflattening, opaque-predicate/dead-block pruning, and MBA simplification."""
        resolved = eng.workspace.resolve(sample)
        res = eng.deobf_cfg(resolved.sha256, target, backend=backend)
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="deobf_cfg",
            title=f"CFG deobfuscation for {target}",
        )

    @server.tool(name="recover_types", annotations=READ_ONLY)
    def recover_types_tool(
        sample: str,
        targets: list[str] | None = None,
        base_name: str = "auto_struct",
        limit: int = 12,
        backend: str = "auto",
    ) -> dict[str, Any]:
        """Recover cross-function C struct layouts, field types, compilable C headers, and IDA Python snippets."""
        resolved = eng.workspace.resolve(sample)
        res = eng.recover_types(
            resolved.sha256,
            targets=targets,
            backend=backend,
            base_name=base_name,
            limit=limit,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="recover_types",
            title="Cross-function C struct recovery",
        )

    @server.tool(name="link_project", annotations=READ_ONLY)
    def link_project_tool(
        samples: list[str],
    ) -> dict[str, Any]:
        """Cross-link multi-binary projects: Android APK DEX<->JNI .so, JS/Electron ASAR<->WASM, and native imports<->exports."""
        res = eng.link_project(samples)
        first_sha = eng.workspace.resolve(samples[0]).sha256 if samples else None
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=first_sha,
            kind="link_project",
            title="Multi-binary project cross-linking",
        )

    @server.tool(name="taint_audit", annotations=READ_ONLY)
    def taint_audit_tool(
        sample: str,
        targets: list[str] | None = None,
        limit: int = 15,
        backend: str = "auto",
    ) -> dict[str, Any]:
        """Run defensive static source-to-sink data-flow & missing-validation audit with remediation recommendations."""
        resolved = eng.workspace.resolve(sample)
        res = eng.taint_audit(
            resolved.sha256,
            targets=targets,
            backend=backend,
            limit=limit,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="taint_audit",
            title="Static source-to-sink data-flow audit",
        )

    @server.tool(name="slice_trace", annotations=READ_ONLY)
    def slice_trace_tool(
        sample: str,
        target: str,
        target_reg: str = "rax",
        args: list[int] | None = None,
        max_instructions: int = 4000,
        max_sliced: int = 200,
    ) -> dict[str, Any]:
        """Emulate a function in Unicorn, detect VM indirect-branch dispatchers, and backward-slice execution traces to core semantics."""
        resolved = eng.workspace.resolve(sample)
        res = eng.slice_trace(
            resolved.sha256,
            target,
            target_reg=target_reg,
            args=args,
            max_instructions=max_instructions,
            max_sliced=max_sliced,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="slice_trace",
            title=f"VM trace slice for {target}",
        )

    @server.tool(name="audit_report", annotations=READ_ONLY)
    def audit_report_tool(
        sample: str,
        fmt: str = "markdown",
        include_yara: bool = True,
        rule_name: str | None = None,
    ) -> dict[str, Any]:
        """Generate an evidence-backed audit report (markdown, html, sarif, stix, or any registered ExporterPlugin format) and yara-x-validated defensive YARA rule."""
        resolved = eng.workspace.resolve(sample)
        res = eng.audit_report(
            resolved.sha256,
            fmt=fmt,
            include_yara=include_yara,
            rule_name=rule_name,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="audit_report",
            title=f"Audit report ({fmt})",
        )

    @server.tool(name="ai_inspect", annotations=READ_ONLY)
    def ai_inspect_tool(
        sample: str,
        max_tensors: int = 30,
    ) -> dict[str, Any]:
        """Read-only security & metadata auditor for AI/ML artifacts: PyTorch/Pickle bytecode (zero execution), Safetensors, GGUF template injection, and ONNX."""
        resolved = eng.workspace.resolve(sample)
        res = eng.ai_inspect(resolved.sha256, max_tensors=max_tensors)
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="ai_inspect",
            title="AI/ML artifact inspection",
        )

    @server.tool(name="kernel_ir_inspect", annotations=READ_ONLY)
    def kernel_ir_inspect_tool(
        sample: str,
        max_insns: int = 128,
        max_btf_types: int = 100,
    ) -> dict[str, Any]:
        """Inspect Linux eBPF/BTF bytecode, LLVM Bitcode (.bc), and CUDA Fatbin/PTX kernels with zero external dependencies."""
        resolved = eng.workspace.resolve(sample)
        res = eng.kernel_ir_inspect(
            resolved.sha256,
            max_insns=max_insns,
            max_btf_types=max_btf_types,
        )
        return eng.guard.bound_payload(
            res.model_dump(),
            sample_sha256=resolved.sha256,
            kind="kernel_ir_inspect",
            title="Kernel/GPU/IR bytecode inspection",
        )

    @server.tool(name="plugin_manage", annotations=READ_ONLY)
    def plugin_manage_tool(
        action: Literal["list", "doctor", "enable", "disable", "inspect", "run", "scaffold"] = "list",
        plugin: str | None = None,
        sample: str | None = None,
        kind: Literal[
            "inspector", "backend", "stub", "tool", "deobf_pass", "exporter", "hook", "rule_yaml"
        ] = "inspector",
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """List, diagnose (doctor), enable/disable, inspect, execute, or scaffold Rikune Microkernel plugins (Python & zero-code YAML rules)."""
        res = eng.plugin_manage(
            action,
            plugin=plugin,
            sample=sample,
            kind=kind,
            params=params,
        )
        sha = eng.workspace.resolve(sample).sha256 if sample else None
        return eng.guard.bound_payload(
            res,
            sample_sha256=sha,
            kind="plugin_manage",
            title=f"Plugin {action} ({plugin or 'all'})",
        )

    # ------------------------------------------------------------------
    # 5. Async Jobs, Artifact Pagination & Lightweight Tool Search (3 tools)
    # ------------------------------------------------------------------

    @server.tool(name="tool_search", annotations=READ_ONLY)
    def tool_search(query: str = "", category: str | None = None, limit: int = 10) -> dict[str, Any]:
        """Search Rikune's real executable tools by intent, keyword, or category (workspace, static, graph, verify, jobs). Advisory helper only — all tools are already directly callable."""
        catalog = _TOOL_CATALOG
        tokens = [t for t in query.lower().replace("_", " ").replace("-", " ").split() if t]
        scored: list[tuple[int, dict[str, Any]]] = []
        for entry in catalog:
            if category and entry["category"] != category.lower().strip():
                continue
            if not tokens:
                scored.append((1, entry))
                continue
            hay = f"{entry['name']} {entry['category']} {' '.join(entry['tags'])} {entry['summary']}".lower()
            score = sum(3 if tok in entry["name"] or tok in entry["tags"] else 1 for tok in tokens if tok in hay)
            if score > 0:
                scored.append((score, entry))
        scored.sort(key=lambda pair: (-pair[0], pair[1]["name"]))
        hits = [item for _, item in scored[: max(1, limit)]]
        return {
            "query": query,
            "category": category,
            "total_tools": len(catalog),
            "match_count": len(hits),
            "matches": hits,
        }

    @server.tool(name="job_manage", annotations=MUTATING)
    def job_manage(
        action: str,
        sample: str | None = None,
        job_id: str | None = None,
        backend: str = "ghidra",
    ) -> dict[str, Any]:
        """Start or poll background jobs (e.g., action='index' for headless Ghidra indexing, action='status' with job_id)."""
        if action == "index":
            if not sample:
                raise ValueError("sample is required for action='index'")
            return eng.submit_backend_index_job(sample, backend=backend).model_dump()
        if action == "status":
            if not job_id:
                raise ValueError("job_id is required for action='status'")
            return eng.get_job(job_id).model_dump()
        if action == "list":
            jobs = eng.store.list_jobs(sample_sha256=eng.workspace.resolve(sample).sha256 if sample else None)
            return {"count": len(jobs), "jobs": [j.model_dump() for j in jobs]}
        raise ValueError(f"Unsupported job action: {action!r}. Use 'index', 'status', or 'list'.")

    @server.tool(name="artifact_read", annotations=READ_ONLY)
    def artifact_read(artifact_id: str, offset: int = 0, limit: int = 12000) -> dict[str, Any]:
        """Read a persisted or truncated artifact in paginated character slices."""
        return eng.read_artifact(artifact_id, offset=offset, limit=limit)

    # ------------------------------------------------------------------
    # 6. Native MCP Prompts (3 guided RE workflows; zero extra tools)
    # ------------------------------------------------------------------

    @server.prompt(
        name="triage-binary",
        title="Triage Binary",
        description=(
            "Guided static triage, YARA scanning, and suspicious/crypto call-graph slicing "
            "for a local binary."
        ),
    )
    def triage_binary_prompt(path: str) -> str:
        return (
            f"Perform a structured reverse-engineering triage of the binary at `{path}`.\n\n"
            "Follow this verified workflow:\n"
            f"1. Call `sample_open(path={path!r})` to ingest the binary into the read-only SHA-256 "
            "workspace and capture its `sha256`.\n"
            "2. Call `static_triage(sample=<sha256>)` to inspect format, architecture, binary "
            "hardening, section entropy, suspicious imports, heuristic findings, and notable strings. "
            "If packing (e.g., UPX) is detected, consider `unpack_sample`.\n"
            "3. Call `yara_scan(sample=<sha256>)` to identify matching packer, cryptographic, or "
            "behavioral signatures.\n"
            '4. Call `call_graph_slice(sample=<sha256>, api_anchors=["suspicious", "crypto"])` to '
            "extract a token-budgeted subgraph of the highest-signal functions instead of dumping all "
            "functions.\n"
            "5. Produce a concise, structured assessment covering: metadata & hardening, packing / "
            "entropy indicators, YARA matches, high-signal functions & capabilities, and recommended "
            "next verification steps (emulation, API hash resolution, or symbolic solving)."
        )

    @server.prompt(
        name="decrypt-and-verify",
        title="Decrypt and Verify",
        description=(
            "Decompile a target routine, verify decryption in Unicorn emulation, persist "
            "[VERIFIED] annotations, and export a Markdown report."
        ),
    )
    def decrypt_and_verify_prompt(sample: str, target: str) -> str:
        return (
            f"Analyze and cryptographically verify `{target}` in sample `{sample}`.\n\n"
            "Follow this verified workflow:\n"
            f"1. Call `function_decompile(sample={sample!r}, target={target!r})` (and "
            f"`function_xrefs(sample={sample!r}, target={target!r})` if needed) to inspect the "
            "algorithm, argument layout, and caller sites.\n"
            "2. If the routine is called across multiple sites with encoded blobs/strings, run "
            f"`emulate_batch_decrypt(sample={sample!r}, target={target!r}, persist_annotations=True)` "
            "to recover caller arguments and decode all call sites in Unicorn.\n"
            "3. For targeted inputs, custom registers, or extracting decrypted payloads into a child "
            f"sample (`derive_filename`), run `emulate_function(sample={sample!r}, target={target!r}, "
            "record_annotation=True)`.\n"
            "4. Persist meaningful symbol renames, comments, C types, or decoded values with "
            "`annotate_symbol(..., verified=True)` so `[VERIFIED]` overlays are applied automatically "
            "in subsequent reads.\n"
            f"5. Export the final report via `export_annotations(sample={sample!r}, fmt='markdown')` "
            "(or read `rikune://sample/<sha256>/report.md`) and summarize every verified output and "
            "address."
        )

    @server.prompt(
        name="diff-security-patch",
        title="Diff Security Patch",
        description=(
            "Compare two binary revisions with binary_diff, decompile changed functions, and "
            "pinpoint the patched vulnerability root cause."
        ),
    )
    def diff_security_patch_prompt(sample_a: str, sample_b: str) -> str:
        return (
            f"Perform a security patch diff between `{sample_a}` (before) and `{sample_b}` (after).\n\n"
            "Follow this verified workflow:\n"
            "1. If either identifier is a filesystem path not yet imported, ingest it with "
            "`sample_open` first.\n"
            f"2. Run `binary_diff(sample_a={sample_a!r}, sample_b={sample_b!r})` to list added, "
            "removed, and modified functions.\n"
            "3. Decompile the highest-signal modified and newly added functions across both versions "
            "with `function_decompile`, and check `function_xrefs` to trace reachability from "
            "untrusted inputs.\n"
            "4. Where appropriate, validate edge cases or trigger conditions via `emulate_function` "
            "or `solve_symbolic`, and record key findings with `annotate_symbol`.\n"
            "5. Deliver a structured root-cause report detailing: changed functions & addresses, "
            "exact logic delta (e.g., new bounds/integer/auth check), vulnerability class & root "
            "cause, reachability, and any verified reproduction constraints."
        )

    # ------------------------------------------------------------------
    # 7. Read-only MCP Resources (status, samples, live Markdown report)
    # ------------------------------------------------------------------

    @server.resource(
        "rikune://status",
        name="engine_status",
        title="Rikune Engine Status",
        description="Live JSON status of available decompiler backends, verification engines, and workspace state.",
        mime_type="application/json",
    )
    def resource_status() -> str:
        return json.dumps(eng.status(), indent=2, default=str)

    @server.resource(
        "rikune://samples",
        name="workspace_samples",
        title="Workspace Samples",
        description="JSON list of samples currently stored in the Rikune workspace.",
        mime_type="application/json",
    )
    def resource_samples() -> str:
        return json.dumps([s.model_dump() for s in eng.list_samples()], indent=2, default=str)

    @server.resource(
        "rikune://sample/{sha256}/report.md",
        name="sample_report",
        title="Sample Markdown Analysis Report",
        description="Live Markdown analysis report (triage, lineage, and [VERIFIED] annotations) for a sample.",
        mime_type="text/markdown",
    )
    def resource_sample_report(sha256: str) -> str:
        return eng.export_annotations(sha256, fmt="markdown")

    return server
