"""Next-action triage router, defensive YARA-X rule synthesizer, and audit report generator."""

from __future__ import annotations

import html
import json
import math
import re
from pathlib import Path
from typing import Any, Literal

import yara_x
from pydantic import BaseModel, Field

from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    HeuristicFinding,
    SampleLineageNode,
    StaticTriageReport,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Public Pydantic Models
# ---------------------------------------------------------------------------


class RecommendedAction(BaseModel):
    priority: int
    tool: str
    cli_hint: str
    reason: str


class GeneratedYaraRule(BaseModel):
    rule_name: str
    yara_source: str
    validated: bool
    validation_error: str | None = None
    self_matches: bool = False
    string_count: int = 0
    hex_pattern_count: int = 0
    notes: list[str] = Field(default_factory=list)


class AuditReportResult(BaseModel):
    format: Literal["markdown", "html"]
    sample_sha256: str
    filename: str
    content: str
    yara_rule: GeneratedYaraRule | None = None
    summary: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# 1. Dynamic static_triage Next-Action Router
# ---------------------------------------------------------------------------


def _first_inline_syscall_addr(
    metadata: BinaryMetadata,
    findings: list[HeuristicFinding],
) -> str:
    for finding in findings:
        if finding.kind == "inline_raw_syscall":
            syscalls = finding.evidence.get("syscalls")
            if isinstance(syscalls, list) and syscalls:
                first = syscalls[0]
                if isinstance(first, dict):
                    if isinstance(first.get("address_hex"), str):
                        return first["address_hex"]
                    if isinstance(first.get("address"), int):
                        return hex(first["address"])
    extra_syscalls = metadata.extra.get("inline_syscalls")
    if isinstance(extra_syscalls, list) and extra_syscalls:
        first = extra_syscalls[0]
        if isinstance(first, dict):
            if isinstance(first.get("address_hex"), str):
                return first["address_hex"]
            if isinstance(first.get("address"), int):
                return hex(first["address"])
    return "<addr>"


def _is_go_binary(metadata: BinaryMetadata, findings: list[HeuristicFinding]) -> bool:
    if any(h.lower() == "go" for h in metadata.compiler_hints):
        return True
    lang_meta = metadata.extra.get("language_metadata")
    if isinstance(lang_meta, dict) and str(lang_meta.get("language", "")).lower() == "go":
        return True
    if any(s.name.lower().endswith("gopclntab") for s in metadata.sections):
        return True
    return any(
        f.kind == "language_symbols" and str(f.evidence.get("language", "")).lower() == "go"
        for f in findings
    )


def _format_entry_addr(metadata: BinaryMetadata) -> str:
    return hex(metadata.entry_point) if metadata.entry_point else "<entry>"


def recommend_next_actions(
    metadata: BinaryMetadata,
    findings: list[HeuristicFinding],
    *,
    sample_ref: str = "<sample>",
    max_actions: int = 4,
) -> list[RecommendedAction]:
    """Return the highest-leverage, non-redundant next analysis actions for a triaged sample."""
    if max_actions <= 0:
        return []

    finding_by_kind: dict[str, list[HeuristicFinding]] = {}
    for finding in findings:
        finding_by_kind.setdefault(finding.kind, []).append(finding)

    kinds = set(finding_by_kind)
    fmt = metadata.file_format.lower()
    candidates: list[tuple[int, int, RecommendedAction]] = []
    seq = 0

    def _add(priority: int, tool: str, cli_hint: str, reason: str) -> None:
        nonlocal seq
        candidates.append(
            (
                priority,
                seq,
                RecommendedAction(
                    priority=priority,
                    tool=tool,
                    cli_hint=cli_hint,
                    reason=reason,
                ),
            )
        )
        seq += 1

    # 1. Packing / high entropy
    has_upx = "packer_upx" in kinds
    has_high_entropy = (
        "high_overall_entropy" in kinds
        or "packed_or_encrypted_section" in kinds
        or "sparse_import_table" in kinds
    )
    if has_upx:
        _add(
            1,
            "unpack_sample",
            f"rikune unpack {sample_ref}",
            "UPX packer markers detected; unpack the sample first to expose the original payload.",
        )
        if fmt in ("pe", "elf", "macho"):
            _add(
                2,
                "emulate_function",
                f"rikune emulate {sample_ref} {_format_entry_addr(metadata)} --track-smc --derive-dirty-image unpacked.bin",
                "If static UPX unpacking fails or is modified, micro-emulate from the entry point to track SMC/OEP writes.",
            )
    elif has_high_entropy and fmt in ("pe", "elf", "macho"):
        _add(
            1,
            "emulate_function",
            f"rikune emulate {sample_ref} {_format_entry_addr(metadata)} --track-smc --derive-dirty-image unpacked.bin",
            "High entropy/packing indicators detected; emulate the entry stub with SMC tracking to dump the unpacked image or reach OEP.",
        )
        _add(
            2,
            "unpack_sample",
            f"rikune unpack {sample_ref}",
            "Test automated static unpacking in case a known packer stub wraps the payload.",
        )

    # 2. App bundle (Electron ASAR, PyInstaller, Hermes, pyc, etc.)
    if "app_bundle_detected" in kinds or "app_bundle" in metadata.extra:
        bundle_type = "application bundle"
        app_extra = metadata.extra.get("app_bundle")
        if isinstance(app_extra, dict) and app_extra.get("bundle_type"):
            bundle_type = str(app_extra["bundle_type"])
        elif "app_bundle_detected" in finding_by_kind:
            ev_bt = finding_by_kind["app_bundle_detected"][0].evidence.get("bundle_type")
            if ev_bt:
                bundle_type = str(ev_bt)
        _add(
            1,
            "bundle_inspect",
            f"rikune bundle {sample_ref} --derive",
            f"Detected {bundle_type}; inspect entries and derive embedded scripts/bytecode for direct analysis.",
        )
        if any(tok in bundle_type.lower() for tok in ("asar", "electron", "hermes", "js")):
            _add(
                3,
                "js_deobfuscate",
                "rikune js-deobf <derived_script>",
                "Deobfuscate extracted JavaScript bundle files after deriving them from the archive.",
            )

    # 2b. AI/ML artifacts (PyTorch/Pickle, Safetensors, GGUF, ONNX)
    if "ai_artifact_detected" in kinds or "ai_artifact" in metadata.extra:
        ai_extra = metadata.extra.get("ai_artifact")
        ai_type = str(ai_extra.get("artifact_type", "AI artifact")) if isinstance(ai_extra, dict) else "AI artifact"
        _add(
            1,
            "ai_inspect",
            f"rikune ai-inspect {sample_ref}",
            f"Detected {ai_type}; run read-only AI artifact security & metadata inspection (zero code execution).",
        )

    # 2c. Kernel/GPU/IR bytecode (eBPF/BTF, LLVM Bitcode, CUDA Fatbin/PTX)
    if "kernel_ir_detected" in kinds or "kernel_ir" in metadata.extra:
        kir_extra = metadata.extra.get("kernel_ir")
        kir_type = str(kir_extra.get("artifact_type", "kernel/IR bytecode")) if isinstance(kir_extra, dict) else "kernel/IR bytecode"
        _add(
            1,
            "kernel_ir_inspect",
            f"rikune kernel-ir {sample_ref}",
            f"Detected {kir_type}; disassemble eBPF/PTX/bitcode and inspect BTF/GPU kernel metadata.",
        )

    # 3. Windows PE malware indicators
    pe_signals = [k for k in ("win_api_hashing", "win_evasion", "pe_overlay") if k in kinds]
    if fmt == "pe" and (pe_signals or "win_malware" in metadata.extra):
        signal_label = ", ".join(pe_signals) if pe_signals else "Windows malware indicators"
        _add(
            1,
            "win_inspect",
            f"rikune win-inspect {sample_ref}",
            f"PE exhibits {signal_label}; inspect resolved API hashes, evasion stubs, resources, and overlays.",
        )
        if "win_api_hashing" in kinds:
            _add(
                2,
                "resolve_api_hashes",
                f"rikune api-hash {sample_ref}",
                "Resolve dynamic Win32 API hash constants into symbol annotations for cleaner decompilation.",
            )

    # 4. ELF inline raw syscall
    if fmt == "elf" and ("inline_raw_syscall" in kinds or metadata.extra.get("inline_syscalls")):
        sc_addr = _first_inline_syscall_addr(metadata, findings)
        _add(
            1,
            "function_decompile",
            f"rikune decompile {sample_ref} {sc_addr} --lift",
            f"Inline raw syscall detected near {sc_addr}; decompile with lift=True to recover arguments and syscall intent.",
        )

    # 5. Mach-O ObjC/Swift metadata & entitlements
    macho_signals = [
        k for k in ("macho_objc_swift_meta", "macho_notable_entitlements") if k in kinds
    ]
    if fmt == "macho" and (macho_signals or "macho_meta" in metadata.extra):
        _add(
            1,
            "macho_inspect",
            f"rikune macho-meta {sample_ref}",
            "Recover full Mach-O ObjC/Swift classes, IMP addresses, CFStrings, and code-signing entitlements.",
        )

    # 6. WebAssembly
    if fmt == "wasm":
        export_name = metadata.exports[0].name if metadata.exports else "<export>"
        _add(
            1,
            "wasm_inspect",
            f"rikune wasm {sample_ref} {export_name} --action disasm",
            "WebAssembly module detected; inspect exports/imports and disassemble target WASM functions.",
        )

    # 7. Managed APK / DEX / .NET
    managed_signals = [k for k in ("managed_apk", "managed_dex", "managed_dotnet") if k in kinds]
    if managed_signals or any(k in metadata.extra for k in ("apk", "dex", "dotnet")):
        kind_label = ", ".join(managed_signals) if managed_signals else "managed binary"
        _add(
            1,
            "managed_inspect",
            f"rikune managed {sample_ref} --action classes",
            f"Detected {kind_label}; enumerate classes, methods, strings, and manifests before native inspection.",
        )
        apk_info = metadata.extra.get("apk")
        if isinstance(apk_info, dict) and apk_info.get("native_libs"):
            _add(
                3,
                "carve_payloads",
                f"rikune carve {sample_ref} --derive",
                "APK bundles native shared libraries; extract embedded payloads or inspect JNI libraries.",
            )

    # 8. Firmware images & obfuscated script loaders
    if "firmware_image" in kinds or "firmware" in metadata.extra:
        _add(
            1,
            "carve_payloads",
            f"rikune carve {sample_ref} --derive",
            "Embedded firmware partitions (uImage/SquashFS/FDT/CPIO) detected; carve and derive child images.",
        )
    elif "obfuscated_script_loader" in kinds:
        _add(
            1,
            "carve_payloads",
            f"rikune carve {sample_ref} --derive",
            "Obfuscated script/loader markers detected; carve encoded payload stages into derived samples.",
        )

    # 9. Cryptographic constants
    if "crypto_constant" in kinds or metadata.extra.get("crypto_constants"):
        algos: list[str] = []
        for f in finding_by_kind.get("crypto_constant", []):
            algo = f.evidence.get("algorithm")
            if isinstance(algo, str) and algo not in algos:
                algos.append(algo)
        algo_desc = ", ".join(algos[:4]) if algos else "cryptographic"
        _add(
            2,
            "call_graph_slice",
            f"rikune slice {sample_ref} --crypto-anchors",
            f"Detected {algo_desc} constant(s); slice the call graph with crypto_anchors=True to pinpoint cipher routines.",
        )
        _add(
            3,
            "crypto_transform",
            "rikune crypto --op decrypt --algo <algo>",
            f"Use offline crypto_transform ({algo_desc}) to verify keys and decrypt recovered payloads or configs.",
        )

    # 10. Large Go / stripped native binary
    is_go = _is_go_binary(metadata, findings)
    if fmt in ("pe", "elf", "macho"):
        if is_go or metadata.is_stripped or "stripped_symbols" in kinds:
            target_desc = "Go binary" if is_go else "stripped native binary"
            _add(
                3,
                "functions_list",
                f"rikune functions {sample_ref} --backend fast --exclude-stdlib",
                f"Enumerate user functions quickly in this {target_desc} using backend='fast' with exclude_stdlib=True.",
            )
            _add(
                4,
                "call_graph_slice",
                f"rikune slice {sample_ref} --top 20",
                "Focus decompilation on high-signal call-graph neighborhoods rather than scanning every function.",
            )
        else:
            _add(
                4,
                "functions_list",
                f"rikune functions {sample_ref} --backend fast",
                "List functions ranked by suspicious call/string heuristics to choose decompilation targets.",
            )
            _add(
                5,
                "call_graph_slice",
                f"rikune slice {sample_ref} --top 20",
                "Slice the call graph around interesting imports and entry points to prioritize analysis.",
            )

    # 11. Universal low-priority fallbacks so we always provide 2+ useful actions
    _add(
        6,
        "strings_search",
        f"rikune strings {sample_ref}",
        "Search extracted ASCII/UTF-16LE strings for URLs, file paths, commands, and configuration keys.",
    )
    if fmt in ("raw", "unknown"):
        _add(
            5,
            "carve_payloads",
            f"rikune carve {sample_ref} --derive",
            "Scan raw data for embedded executables, archives, or encoded payloads and derive child samples.",
        )
    _add(
        7,
        "yara_scan",
        f"rikune yara {sample_ref}",
        "Run built-in or custom YARA-X rules to classify known families, packers, and capabilities.",
    )

    # Deduplicate by tool keeping the highest-priority (lowest numeric) entry
    best_by_tool: dict[str, tuple[int, int, RecommendedAction]] = {}
    for prio, order, action in candidates:
        existing = best_by_tool.get(action.tool)
        if existing is None or (prio, order) < (existing[0], existing[1]):
            best_by_tool[action.tool] = (prio, order, action)

    ordered = sorted(best_by_tool.values(), key=lambda item: (item[0], item[1]))[:max_actions]
    return [
        RecommendedAction(
            priority=idx,
            tool=action.tool,
            cli_hint=action.cli_hint,
            reason=action.reason,
        )
        for idx, (_, _, action) in enumerate(ordered, start=1)
    ]


# ---------------------------------------------------------------------------
# 2. Defensive YARA-X Rule Synthesizer
# ---------------------------------------------------------------------------

_YARA_KEYWORDS = frozenset(
    {
        "all",
        "and",
        "any",
        "ascii",
        "at",
        "base64",
        "base64wide",
        "condition",
        "contains",
        "defined",
        "endswith",
        "entrypoint",
        "false",
        "filesize",
        "for",
        "fullword",
        "global",
        "icontains",
        "iendswith",
        "iequals",
        "import",
        "in",
        "include",
        "int16",
        "int16be",
        "int32",
        "int32be",
        "int8",
        "int8be",
        "istartswith",
        "matches",
        "meta",
        "nocase",
        "none",
        "not",
        "of",
        "or",
        "private",
        "rule",
        "startswith",
        "strings",
        "them",
        "true",
        "uint16",
        "uint16be",
        "uint32",
        "uint32be",
        "uint8",
        "uint8be",
        "wide",
        "xor",
    }
)

_BOILERPLATE_SUBSTRINGS: tuple[str, ...] = (
    "gcc:",
    "glibc_",
    "glibcxx_",
    "clang version",
    "/lib64/",
    "/lib/x86_64-linux-gnu/",
    "/lib/aarch64-linux-gnu/",
    "/usr/lib/",
    "/system/library/",
    "ld-linux",
    "ld.so",
    "libc.so",
    "libpthread.so",
    "libm.so",
    "libdl.so",
    "librt.so",
    "libstdc++.so",
    "libgcc_s.so",
    "microsoft visual",
    "this program cannot be run in dos mode",
    "this program must be run under win32",
    "vcruntime",
    "ucrtbase.dll",
    "msvcrt.dll",
    "api-ms-win-",
    "__libc_start_main",
    "__cxa_finalize",
    "__stack_chk_fail",
    "__gmon_start__",
    "_itm_deregistertmclonetable",
    "_itm_registertmclonetable",
    "register_tm_clones",
    "deregister_tm_clones",
    "frame_dummy",
    "crtstuff.c",
    "dyld_stub_binder",
    "libsystem.b.dylib",
    "mingw-w64",
    ".note.gnu.",
    ".eh_frame",
    ".shstrtab",
    ".strtab",
    ".symtab",
    ".dynsym",
    ".dynstr",
    ".gnu.version",
    ".gnu.hash",
)

_BOILERPLATE_EXACT = frozenset(
    {
        ".text",
        ".rdata",
        ".data",
        ".rodata",
        ".bss",
        ".pdata",
        ".xdata",
        ".reloc",
        ".rsrc",
        ".idata",
        ".edata",
        ".plt",
        ".got",
        ".init",
        ".fini",
        ".comment",
        "kernel32.dll",
        "ntdll.dll",
        "user32.dll",
        "advapi32.dll",
        "ws2_32.dll",
        "shell32.dll",
        "ole32.dll",
        "gdi32.dll",
    }
)

_IOC_RE = re.compile(
    r"(https?://|ftp://|wss?://|\b\d{1,3}(?:\.\d{1,3}){3}\b|hklm\\|hkcu\\|software\\|/etc/|/tmp/|/dev/shm/|c:\\|%appdata%|%temp%)",
    re.IGNORECASE,
)
_ASCII_FALLBACK_RE = re.compile(rb"[\x20-\x7e]{6,120}")

_MACHO_MAGICS = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    }
)


def _sanitize_rule_name(name: str | None, triage: StaticTriageReport) -> str:
    if name:
        raw_name = name.strip()
    else:
        stem = Path(triage.sample.filename).stem or "sample"
        raw_name = f"rikune_{stem}_{triage.sample.sha256[:8]}"
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", raw_name).strip("_")
    if not cleaned:
        cleaned = f"rikune_{triage.sample.sha256[:12]}"
    if cleaned[0].isdigit():
        cleaned = f"rikune_{cleaned}"
    if cleaned.lower() in _YARA_KEYWORDS:
        cleaned = f"rikune_{cleaned}"
    return cleaned[:120]


def _escape_yara_string(value: str) -> str:
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        else:
            for b in ch.encode("utf-8"):
                out.append(f"\\x{b:02x}")
    return "".join(out)


def _escape_yara_meta(value: str) -> str:
    single_line = " ".join(value.splitlines()).strip()
    return _escape_yara_string(single_line[:240])


def _is_boilerplate_string(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 5 or len(stripped) > 160:
        return True
    if "... [truncated " in stripped:
        return True
    lower = stripped.lower()
    if lower in _BOILERPLATE_EXACT:
        return True
    if any(pat in lower for pat in _BOILERPLATE_SUBSTRINGS):
        return True
    # Reject repetitive filler or strings lacking meaningful characters
    unique_chars = set(stripped)
    if len(unique_chars) <= 2:
        return True
    alnum = sum(1 for c in stripped if c.isalnum())
    if alnum < 4 or (alnum / len(stripped)) < 0.45:
        return True
    return any(ord(c) < 0x20 and c not in ("\t",) for c in stripped)


def _string_match_modifiers(raw: bytes, text: str) -> list[str]:
    """Return YARA modifiers ('ascii', 'wide') verified to match `raw`, or empty list."""
    mods: list[str] = []
    try:
        ascii_bytes = text.encode("ascii")
    except UnicodeEncodeError:
        ascii_bytes = b""
    if ascii_bytes and ascii_bytes in raw:
        mods.append("ascii")
    try:
        wide_bytes = text.encode("utf-16le")
    except UnicodeEncodeError:
        wide_bytes = b""
    if wide_bytes and wide_bytes in raw:
        mods.append("wide")
    return mods


def _score_string_candidate(text: str, *, base_bonus: int = 0) -> float:
    score = float(base_bonus)
    if _IOC_RE.search(text):
        score += 50.0
    length = len(text)
    score += min(length, 64) * 0.5
    classes = sum(
        [
            any(c.islower() for c in text),
            any(c.isupper() for c in text),
            any(c.isdigit() for c in text),
            any(c in "/\\:._-@=" for c in text),
        ]
    )
    score += classes * 4.0
    return score


def _va_to_file_offset(metadata: BinaryMetadata, va: int) -> tuple[int, int, int] | None:
    """Map a virtual address to (file_offset, sec_start, sec_end) using section headers."""
    for sec in metadata.sections:
        if sec.raw_size <= 0:
            continue
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= va < sec.virtual_address + span:
            rel = va - sec.virtual_address
            if rel < sec.raw_size:
                return (
                    sec.raw_offset + rel,
                    sec.raw_offset,
                    sec.raw_offset + sec.raw_size,
                )
    return None


def _is_nontrivial_bytes(chunk: bytes) -> bool:
    if len(chunk) < 6:
        return False
    distinct = set(chunk)
    if len(distinct) < 3:
        return False
    return not distinct.issubset({0x00, 0x90, 0xCC, 0xFF})


def _extract_hex_indicators(
    triage: StaticTriageReport,
    raw: bytes,
    *,
    max_hex: int = 4,
) -> list[tuple[bytes, str]]:
    """Extract high-confidence byte windows from static indicators."""
    indicators: list[tuple[bytes, str]] = []
    seen: set[bytes] = set()
    meta = triage.metadata

    def _push(chunk: bytes, label: str) -> None:
        if len(indicators) >= max_hex:
            return
        if chunk in seen or not _is_nontrivial_bytes(chunk):
            return
        if chunk in raw:
            seen.add(chunk)
            indicators.append((chunk, label))

    # 1. Inline ELF syscalls (12-byte code window around syscall VA)
    inline_syscalls: list[dict[str, Any]] = []
    extra_sc = meta.extra.get("inline_syscalls")
    if isinstance(extra_sc, list):
        inline_syscalls.extend(x for x in extra_sc if isinstance(x, dict))
    for finding in triage.findings:
        if finding.kind == "inline_raw_syscall":
            sc_list = finding.evidence.get("syscalls")
            if isinstance(sc_list, list):
                inline_syscalls.extend(x for x in sc_list if isinstance(x, dict))
    for sc in inline_syscalls:
        va = sc.get("address")
        if isinstance(va, str):
            try:
                va = int(va, 0)
            except ValueError:
                va = None
        if isinstance(va, int):
            mapped = _va_to_file_offset(meta, va)
            if mapped is not None:
                off, sec_start, sec_end = mapped
                win_start = max(sec_start, off - 8)
                win_end = min(len(raw), sec_end, win_start + 12)
                if win_end - win_start < 12 and win_start > sec_start:
                    win_start = max(sec_start, win_end - 12)
                chunk = raw[win_start:win_end]
                sc_label = sc.get("syscall_name") or sc.get("address_hex") or hex(va)
                _push(chunk, f"inline_syscall @ {sc_label}")

    # 2. Windows evasion stubs (12-byte instruction window)
    evasion_hits: list[dict[str, Any]] = []
    win_extra = meta.extra.get("win_malware")
    if isinstance(win_extra, dict) and isinstance(win_extra.get("evasion_hits"), list):
        evasion_hits.extend(x for x in win_extra["evasion_hits"] if isinstance(x, dict))
    for finding in triage.findings:
        if finding.kind == "win_evasion":
            ev_list = finding.evidence.get("hits")
            if isinstance(ev_list, list):
                evasion_hits.extend(x for x in ev_list if isinstance(x, dict))
    for hit in evasion_hits:
        va = hit.get("address")
        if isinstance(va, str):
            try:
                va = int(va, 0)
            except ValueError:
                va = None
        if isinstance(va, int):
            mapped = _va_to_file_offset(meta, va)
            if mapped is not None:
                off, sec_start, sec_end = mapped
                win_start = max(sec_start, off - 4)
                win_end = min(len(raw), sec_end, win_start + 12)
                if win_end - win_start < 12 and win_start > sec_start:
                    win_start = max(sec_start, win_end - 12)
                chunk = raw[win_start:win_end]
                _push(chunk, f"win_evasion:{hit.get('kind', 'stub')} @ {hex(va)}")

    # 3. Cryptographic constant slices (up to 16 bytes at verified file offset)
    crypto_extra = meta.extra.get("crypto_constants")
    if isinstance(crypto_extra, list):
        for ch in crypto_extra:
            if not isinstance(ch, dict):
                continue
            file_off = ch.get("file_offset")
            blen = ch.get("byte_length", 16)
            if isinstance(file_off, int) and 0 <= file_off < len(raw):
                take = min(max(int(blen) if isinstance(blen, int) else 16, 8), 16)
                chunk = raw[file_off : min(len(raw), file_off + take)]
                algo = ch.get("algorithm", "crypto")
                sig = ch.get("signature", "const")
                _push(chunk, f"crypto:{algo}/{sig} @ {hex(file_off)}")

    for finding in triage.findings:
        if finding.kind == "crypto_constant":
            offsets = finding.evidence.get("file_offsets")
            algo = finding.evidence.get("algorithm", "crypto")
            if isinstance(offsets, list):
                for raw_off in offsets:
                    try:
                        parsed_off = int(str(raw_off), 0)
                    except ValueError:
                        continue
                    if 0 <= parsed_off < len(raw):
                        chunk = raw[parsed_off : min(len(raw), parsed_off + 16)]
                        _push(chunk, f"crypto:{algo} @ {hex(parsed_off)}")

    return indicators


def _format_magic_guard(file_format: str, raw: bytes) -> str | None:
    fmt = file_format.lower()
    if fmt == "pe" and raw[:2] == b"MZ":
        return "uint16(0) == 0x5A4D"
    if fmt == "elf" and raw[:4] == b"\x7fELF":
        return "uint32(0) == 0x464C457F"
    if fmt == "macho" and raw[:4] in _MACHO_MAGICS:
        return (
            "(uint32(0) == 0xFEEDFACF or uint32(0) == 0xCFFAEDFE or "
            "uint32(0) == 0xFEEDFACE or uint32(0) == 0xCEFAEDFE or "
            "uint32(0) == 0xBEBAFECA)"
        )
    if fmt == "wasm" and raw[:4] == b"\x00asm":
        return "uint32(0) == 0x6D736100"
    return None


def _filesize_bound_expr(byte_size: int) -> str:
    if byte_size < 64 * 1024:
        return "filesize < 512KB"
    if byte_size < 256 * 1024:
        return "filesize < 2MB"
    if byte_size < 1024 * 1024:
        return "filesize < 5MB"
    if byte_size < 5 * 1024 * 1024:
        return "filesize < 20MB"
    if byte_size < 25 * 1024 * 1024:
        return "filesize < 100MB"
    mb = max(200, (byte_size * 3) // (1024 * 1024) + 1)
    return f"filesize < {mb}MB"


def generate_yara_rule(
    triage: StaticTriageReport,
    sample_path: Path,
    *,
    annotations: list[AnnotationRecord] | None = None,
    rule_name: str | None = None,
    max_strings: int = 10,
) -> GeneratedYaraRule:
    """Synthesize a defensive YARA-X rule and empirically verify compilation & self-match."""
    raw = sample_path.read_bytes()
    final_name = _sanitize_rule_name(rule_name, triage)
    notes: list[str] = []

    # Collect candidate strings: (score, text, modifiers, source_note)
    scored_strings: dict[str, tuple[float, list[str], str]] = {}

    def _consider_string(text: str, *, bonus: int, source_tag: str, skip_note: bool = False) -> None:
        cleaned = text.strip()
        if _is_boilerplate_string(cleaned):
            return
        mods = _string_match_modifiers(raw, cleaned)
        if not mods:
            if skip_note:
                notes.append(
                    f"Omitted annotation string {cleaned[:48]!r} from raw YARA strings (not present verbatim in file bytes)."
                )
            return
        score = _score_string_candidate(cleaned, base_bonus=bonus)
        prev = scored_strings.get(cleaned)
        if prev is None or score > prev[0]:
            scored_strings[cleaned] = (score, mods, source_tag)

    # 1. Analyst decoded_value annotations (verified highest priority)
    for ann in annotations or []:
        if ann.kind == "decoded_value":
            _consider_string(
                ann.value,
                bonus=100 if ann.verified else 70,
                source_tag="verified_annotation" if ann.verified else "annotation",
                skip_note=ann.verified,
            )

    # 2. High-signal strings from static triage
    for s in triage.top_strings:
        _consider_string(s, bonus=20, source_tag="triage_string")

    # 3. Fallback ASCII scan on raw bytes if triage strings were mostly boilerplate
    if len(scored_strings) < min(max_strings, 4):
        for match in _ASCII_FALLBACK_RE.finditer(raw):
            candidate = match.group(0).decode("ascii", errors="ignore")
            _consider_string(candidate, bonus=5, source_tag="raw_scan")
            if len(scored_strings) >= max(max_strings * 3, 24):
                break

    selected_strings = sorted(
        scored_strings.items(),
        key=lambda item: (-item[1][0], item[0]),
    )[: max(0, max_strings)]

    # 4. Hex byte patterns from high-confidence static indicators
    hex_patterns = _extract_hex_indicators(triage, raw, max_hex=4)

    # 5. Fallback byte anchor if neither strings nor hex indicators survived
    if not selected_strings and not hex_patterns and len(raw) >= 8:
        anchor_off = min(max(0, len(raw) // 2 - 8), max(0, len(raw) - 16))
        anchor_chunk = raw[anchor_off : min(len(raw), anchor_off + 16)]
        hex_patterns.append((anchor_chunk, f"fallback_anchor @ {hex(anchor_off)}"))
        notes.append(
            "No distinctive strings or static indicator byte windows survived filtering; added a fallback binary byte anchor."
        )

    # Build YARA rule text
    generated_at = utc_now_iso()
    finding_kinds = list(dict.fromkeys(f.kind for f in triage.findings))[:6]
    desc = f"Auto-synthesized defensive rule for {triage.sample.filename}"
    if finding_kinds:
        desc += f" ({', '.join(finding_kinds)})"

    lines: list[str] = [
        f"rule {final_name} {{",
        "    meta:",
        '        author = "rikune"',
        f'        description = "{_escape_yara_meta(desc)}"',
        f'        sha256 = "{_escape_yara_meta(triage.sample.sha256)}"',
        f'        format = "{_escape_yara_meta(triage.metadata.file_format)}"',
        f'        arch = "{_escape_yara_meta(triage.metadata.arch)}"',
        f'        generated_at = "{_escape_yara_meta(generated_at)}"',
    ]

    if selected_strings or hex_patterns:
        lines.append("    strings:")
        for idx, (text, (_, mods, _)) in enumerate(selected_strings, start=1):
            escaped = _escape_yara_string(text)
            mod_str = " ".join(mods)
            lines.append(f'        $s{idx} = "{escaped}" {mod_str}')
        for idx, (chunk, label) in enumerate(hex_patterns, start=1):
            hex_body = " ".join(f"{b:02X}" for b in chunk)
            safe_label = " ".join(label.splitlines())
            lines.append(f"        $h{idx} = {{ {hex_body} }} // {safe_label}")

    cond_clauses: list[str] = []
    magic_guard = _format_magic_guard(triage.metadata.file_format, raw)
    if magic_guard:
        cond_clauses.append(magic_guard)
    cond_clauses.append(_filesize_bound_expr(len(raw)))

    str_count = len(selected_strings)
    hex_count = len(hex_patterns)
    if str_count > 0 and hex_count > 0:
        threshold = 1 if str_count == 1 else min(str_count, max(2, math.ceil(str_count * 0.6)))
        cond_clauses.append(f"({threshold} of ($s*) or any of ($h*))")
    elif str_count > 0:
        threshold = 1 if str_count == 1 else min(str_count, max(2, math.ceil(str_count * 0.6)))
        cond_clauses.append(f"{threshold} of ($s*)")
    elif hex_count > 0:
        cond_clauses.append("any of ($h*)")

    lines.append("    condition:")
    lines.append("        " + " and\n        ".join(cond_clauses))
    lines.append("}")
    yara_source = "\n".join(lines) + "\n"

    # Empirically compile and scan sample bytes with YARA-X
    validated = False
    validation_error: str | None = None
    self_matches = False
    try:
        compiled = yara_x.compile(yara_source)
        validated = True
        scan_result = compiled.scan(raw)
        self_matches = any(m.identifier == final_name for m in scan_result.matching_rules)
        if not self_matches:
            notes.append("Rule compiled cleanly but did not self-match the input sample bytes.")
    except Exception as exc:  # noqa: BLE001
        validation_error = str(exc)
        notes.append(f"YARA-X validation failed: {validation_error}")

    return GeneratedYaraRule(
        rule_name=final_name,
        yara_source=yara_source,
        validated=validated,
        validation_error=validation_error,
        self_matches=self_matches,
        string_count=str_count,
        hex_pattern_count=hex_count,
        notes=notes,
    )


# ---------------------------------------------------------------------------
# 3. Evidence-Backed Audit Report Generator
# ---------------------------------------------------------------------------

_SEVERITY_ORDER: dict[str, int] = {
    "high": 0,
    "medium": 1,
    "low": 2,
    "info": 3,
}


def _human_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 * 1024):.2f} MiB"


def _format_evidence_brief(evidence: dict[str, Any]) -> str:
    if not evidence:
        return ""
    try:
        rendered = json.dumps(evidence, sort_keys=True, ensure_ascii=True)
    except TypeError:
        rendered = str(evidence)
    if len(rendered) > 260:
        rendered = rendered[:257] + "..."
    return rendered


def _sort_findings(findings: list[HeuristicFinding]) -> list[HeuristicFinding]:
    return sorted(
        findings,
        key=lambda f: _SEVERITY_ORDER.get(f.severity, 99),
    )


def _render_lineage_lines(
    node: SampleLineageNode,
    *,
    current_sha: str,
    prefix: str = "",
    is_last: bool = True,
    is_root: bool = True,
) -> list[str]:
    connector = "" if is_root else ("└── " if is_last else "├── ")
    marker = " [CURRENT]" if node.sha256 == current_sha else ""
    note = f" — {node.derivation_note}" if node.derivation_note else ""
    line = (
        f"{prefix}{connector}{node.filename} "
        f"({node.sha256[:12]}, {node.file_format}, {_human_size(node.size)}){note}{marker}"
    )
    out = [line]
    child_prefix = prefix if is_root else (prefix + ("    " if is_last else "│   "))
    for idx, child in enumerate(node.children):
        out.extend(
            _render_lineage_lines(
                child,
                current_sha=current_sha,
                prefix=child_prefix,
                is_last=(idx == len(node.children) - 1),
                is_root=False,
            )
        )
    return out


def _reproducible_commands(
    triage: StaticTriageReport,
    actions: list[RecommendedAction],
    *,
    annotations: list[AnnotationRecord],
    lineage: SampleLineageNode | None,
    yara_rule: GeneratedYaraRule | None,
) -> list[str]:
    sha_ref = triage.sample.sha256[:12]
    cmds = [
        f"rikune open {triage.sample.filename}",
        f"rikune triage {sha_ref}",
    ]
    for act in actions:
        if act.cli_hint not in cmds:
            cmds.append(act.cli_hint)
    if lineage is not None:
        cmds.append(f"rikune lineage {sha_ref}")
    if annotations:
        cmds.append(f"rikune export {sha_ref} --format json")
    if yara_rule is not None:
        cmds.append(f"rikune yara {sha_ref} --rules {yara_rule.rule_name}.yar")
    return cmds


def _build_markdown_report(
    triage: StaticTriageReport,
    *,
    sorted_findings: list[HeuristicFinding],
    actions: list[RecommendedAction],
    verified_anns: list[AnnotationRecord],
    hypothesis_anns: list[AnnotationRecord],
    lineage: SampleLineageNode | None,
    yara_rule: GeneratedYaraRule | None,
    commands: list[str],
    finding_counts: dict[str, int],
) -> str:
    sample = triage.sample
    meta = triage.metadata
    md: list[str] = [
        f"# Rikune Audit Report: `{sample.filename}`",
        "",
        "## Executive Summary & Sample Fingerprint",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Filename | `{sample.filename}` |",
        f"| SHA-256 | `{sample.sha256}` |",
        f"| Size | {sample.size} bytes ({_human_size(sample.size)}) |",
        f"| Format / Arch | `{meta.file_format}` / `{meta.arch}` ({meta.bits}-bit, {meta.endianness}-endian) |",
        f"| Entry Point / Image Base | `{hex(meta.entry_point)}` / `{hex(meta.image_base)}` |",
        f"| Overall Entropy | `{triage.overall_entropy:.4f}` |",
        f"| Hardening | PIE={meta.is_pie}, NX={meta.is_nx}, Canary={meta.has_canary}, Stripped={meta.is_stripped} |",
        f"| Compiler Hints | {', '.join(meta.compiler_hints) if meta.compiler_hints else 'none'} |",
        f"| Structure | {len(meta.sections)} section(s), {len(meta.imports)} import(s), {len(meta.exports)} export(s) |",
        (
            f"| Findings | {finding_counts['total']} total "
            f"(high={finding_counts['high']}, medium={finding_counts['medium']}, "
            f"low={finding_counts['low']}, info={finding_counts['info']}) |"
        ),
        "",
        "## Heuristic Findings",
        "",
    ]

    if sorted_findings:
        for f in sorted_findings:
            ev_text = _format_evidence_brief(f.evidence)
            ev_suffix = f" — evidence: `{ev_text}`" if ev_text else ""
            md.append(f"- **[{f.severity.upper()}] `{f.kind}`**: {f.summary}{ev_suffix}")
    else:
        md.append("- No heuristic anomalies flagged during static triage.")

    md.extend(["", "## Recommended Next Actions", ""])
    for act in actions:
        md.append(f"{act.priority}. **`{act.tool}`** — {act.reason}")
        md.append(f"   - CLI: `{act.cli_hint}`")

    if triage.suspicious_imports:
        md.extend(["", "## Suspicious Imports", ""])
        for cat, names in sorted(triage.suspicious_imports.items()):
            md.append(f"- **{cat}**: {', '.join(f'`{n}`' for n in names[:16])}")

    md.extend(["", "## Verified Evidence & Analyst Annotations", ""])
    md.append("### Verified Evidence")
    if verified_anns:
        for ann in verified_anns:
            md.append(
                f"- **[VERIFIED]** `{hex(ann.address)}` (`{ann.kind}`, source=`{ann.source}`): {ann.value}"
            )
    else:
        md.append("- No verified annotations recorded yet.")

    md.extend(["", "### Hypotheses & Unverified Notes"])
    if hypothesis_anns:
        for ann in hypothesis_anns:
            md.append(
                f"- **[HYPOTHESIS]** `{hex(ann.address)}` (`{ann.kind}`, source=`{ann.source}`): {ann.value}"
            )
    else:
        md.append("- No unverified hypotheses recorded.")

    if triage.top_strings:
        md.extend(["", "## Notable Extracted Strings", ""])
        for s in triage.top_strings[:15]:
            md.append(f"- `{s}`")

    if lineage is not None:
        md.extend(["", "## Sample Derivation Lineage", "", "```text"])
        md.extend(_render_lineage_lines(lineage, current_sha=sample.sha256))
        md.append("```")

    if yara_rule is not None:
        md.extend(
            [
                "",
                "## Validated YARA Detection Rule",
                "",
                (
                    f"- Rule: `{yara_rule.rule_name}` | Validated: `{yara_rule.validated}` | "
                    f"Self-matches: `{yara_rule.self_matches}` | "
                    f"Strings: `{yara_rule.string_count}` | Hex patterns: `{yara_rule.hex_pattern_count}`"
                ),
            ]
        )
        if yara_rule.validation_error:
            md.append(f"- Validation error: `{yara_rule.validation_error}`")
        for note in yara_rule.notes:
            md.append(f"- Note: {note}")
        md.extend(["", "```yara", yara_rule.yara_source.rstrip(), "```"])

    md.extend(["", "## Reproducible Rikune CLI Commands", "", "```bash"])
    md.extend(commands)
    md.append("```")
    return "\n".join(md) + "\n"


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _build_html_report(
    triage: StaticTriageReport,
    *,
    sorted_findings: list[HeuristicFinding],
    actions: list[RecommendedAction],
    verified_anns: list[AnnotationRecord],
    hypothesis_anns: list[AnnotationRecord],
    lineage: SampleLineageNode | None,
    yara_rule: GeneratedYaraRule | None,
    commands: list[str],
    finding_counts: dict[str, int],
) -> str:
    sample = triage.sample
    meta = triage.metadata

    findings_html_items: list[str] = []
    for f in sorted_findings:
        sev = _esc(f.severity)
        ev_text = _format_evidence_brief(f.evidence)
        ev_block = f'<div class="evidence"><code>{_esc(ev_text)}</code></div>' if ev_text else ""
        findings_html_items.append(
            f'<li><span class="badge sev-{sev}">{_esc(f.severity.upper())}</span> '
            f"<code>{_esc(f.kind)}</code>: {_esc(f.summary)}{ev_block}</li>"
        )
    findings_section = (
        f'<ul class="list">{"".join(findings_html_items)}</ul>'
        if findings_html_items
        else "<p class='muted'>No heuristic anomalies flagged during static triage.</p>"
    )

    actions_items = "".join(
        f"<li><strong>#{act.priority} <code>{_esc(act.tool)}</code></strong> — {_esc(act.reason)}"
        f'<div class="cli-hint"><code>{_esc(act.cli_hint)}</code></div></li>'
        for act in actions
    )

    verified_items = (
        "<ul class='list'>"
        + "".join(
            f'<li><span class="badge verified">[VERIFIED]</span> '
            f"<code>{_esc(hex(a.address))}</code> (<code>{_esc(a.kind)}</code>, "
            f"source=<code>{_esc(a.source)}</code>): {_esc(a.value)}</li>"
            for a in verified_anns
        )
        + "</ul>"
        if verified_anns
        else "<p class='muted'>No verified annotations recorded yet.</p>"
    )

    hypothesis_items = (
        "<ul class='list'>"
        + "".join(
            f'<li><span class="badge hypothesis">[HYPOTHESIS]</span> '
            f"<code>{_esc(hex(a.address))}</code> (<code>{_esc(a.kind)}</code>, "
            f"source=<code>{_esc(a.source)}</code>): {_esc(a.value)}</li>"
            for a in hypothesis_anns
        )
        + "</ul>"
        if hypothesis_anns
        else "<p class='muted'>No unverified hypotheses recorded.</p>"
    )

    imports_block = ""
    if triage.suspicious_imports:
        imp_rows = "".join(
            f"<li><strong>{_esc(cat)}</strong>: "
            + ", ".join(f"<code>{_esc(n)}</code>" for n in names[:16])
            + "</li>"
            for cat, names in sorted(triage.suspicious_imports.items())
        )
        imports_block = f"<section><h2>Suspicious Imports</h2><ul class='list'>{imp_rows}</ul></section>"

    strings_block = ""
    if triage.top_strings:
        str_rows = "".join(f"<li><code>{_esc(s)}</code></li>" for s in triage.top_strings[:15])
        strings_block = (
            f"<section><h2>Notable Extracted Strings</h2><ul class='list'>{str_rows}</ul></section>"
        )

    lineage_block = ""
    if lineage is not None:
        tree_text = "\n".join(_render_lineage_lines(lineage, current_sha=sample.sha256))
        lineage_block = (
            f"<section><h2>Sample Derivation Lineage</h2><pre><code>{_esc(tree_text)}</code></pre></section>"
        )

    yara_block = ""
    if yara_rule is not None:
        val_badge = (
            '<span class="badge verified">VALIDATED</span>'
            if yara_rule.validated
            else '<span class="badge sev-high">INVALID</span>'
        )
        match_badge = (
            '<span class="badge verified">SELF-MATCHES</span>'
            if yara_rule.self_matches
            else '<span class="badge sev-medium">NO SELF-MATCH</span>'
        )
        notes_html = (
            "<ul class='list'>"
            + "".join(f"<li>{_esc(n)}</li>" for n in yara_rule.notes)
            + "</ul>"
            if yara_rule.notes
            else ""
        )
        err_html = (
            f"<p class='err'>Validation error: <code>{_esc(yara_rule.validation_error)}</code></p>"
            if yara_rule.validation_error
            else ""
        )
        yara_block = (
            "<section><h2>Validated YARA Detection Rule</h2>"
            f"<p><code>{_esc(yara_rule.rule_name)}</code> {val_badge} {match_badge} "
            f"(strings={yara_rule.string_count}, hex={yara_rule.hex_pattern_count})</p>"
            f"{err_html}{notes_html}"
            f"<pre><code>{_esc(yara_rule.yara_source.rstrip())}</code></pre></section>"
        )

    commands_text = "\n".join(commands)
    compiler_text = ", ".join(meta.compiler_hints) if meta.compiler_hints else "none"
    hardening_text = (
        f"PIE={meta.is_pie}, NX={meta.is_nx}, Canary={meta.has_canary}, Stripped={meta.is_stripped}"
    )
    findings_summary = (
        f"{finding_counts['total']} total (high={finding_counts['high']}, "
        f"medium={finding_counts['medium']}, low={finding_counts['low']}, info={finding_counts['info']})"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rikune Audit Report — {_esc(sample.filename)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1f2937; background: #f8fafc; margin: 0; padding: 24px; line-height: 1.5; }}
  main {{ max-width: 960px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 28px 32px; box-shadow: 0 2px 10px rgba(15, 23, 42, 0.05); }}
  h1 {{ margin-top: 0; font-size: 1.6rem; border-bottom: 2px solid #e2e8f0; padding-bottom: 10px; }}
  h2 {{ margin-top: 28px; font-size: 1.15rem; color: #0f172a; border-bottom: 1px solid #f1f5f9; padding-bottom: 6px; }}
  h3 {{ margin-top: 16px; font-size: 1rem; color: #334155; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.92rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ width: 220px; color: #475569; background: #f8fafc; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.88em; background: #f1f5f9; padding: 2px 5px; border-radius: 4px; word-break: break-word; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 14px 16px; border-radius: 8px; overflow-x: auto; }}
  pre code {{ background: transparent; color: inherit; padding: 0; font-size: 0.86rem; }}
  .list {{ padding-left: 20px; }}
  .list li {{ margin-bottom: 8px; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.02em; }}
  .sev-high {{ background: #fee2e2; color: #991b1b; }}
  .sev-medium {{ background: #fef3c7; color: #92400e; }}
  .sev-low {{ background: #dbeafe; color: #1e40af; }}
  .sev-info {{ background: #e2e8f0; color: #334155; }}
  .verified {{ background: #dcfce7; color: #166534; }}
  .hypothesis {{ background: #f3e8ff; color: #6b21a8; }}
  .evidence, .cli-hint {{ margin-top: 4px; }}
  .muted {{ color: #64748b; font-style: italic; }}
  .err {{ color: #b91c1c; }}
</style>
</head>
<body>
<main>
  <h1>Rikune Audit Report: <code>{_esc(sample.filename)}</code></h1>
  <section>
    <h2>Executive Summary &amp; Sample Fingerprint</h2>
    <table>
      <tr><th>Filename</th><td><code>{_esc(sample.filename)}</code></td></tr>
      <tr><th>SHA-256</th><td><code>{_esc(sample.sha256)}</code></td></tr>
      <tr><th>Size</th><td>{sample.size} bytes ({_esc(_human_size(sample.size))})</td></tr>
      <tr><th>Format / Architecture</th><td><code>{_esc(meta.file_format)}</code> / <code>{_esc(meta.arch)}</code> ({meta.bits}-bit, {_esc(meta.endianness)}-endian)</td></tr>
      <tr><th>Entry Point / Image Base</th><td><code>{_esc(hex(meta.entry_point))}</code> / <code>{_esc(hex(meta.image_base))}</code></td></tr>
      <tr><th>Overall Entropy</th><td><code>{triage.overall_entropy:.4f}</code></td></tr>
      <tr><th>Hardening</th><td>{_esc(hardening_text)}</td></tr>
      <tr><th>Compiler Hints</th><td>{_esc(compiler_text)}</td></tr>
      <tr><th>Structure</th><td>{len(meta.sections)} section(s), {len(meta.imports)} import(s), {len(meta.exports)} export(s)</td></tr>
      <tr><th>Findings</th><td>{_esc(findings_summary)}</td></tr>
    </table>
  </section>
  <section>
    <h2>Heuristic Findings</h2>
    {findings_section}
  </section>
  <section>
    <h2>Recommended Next Actions</h2>
    <ol class="list">{actions_items}</ol>
  </section>
  {imports_block}
  <section>
    <h2>Verified Evidence &amp; Analyst Annotations</h2>
    <h3>Verified Evidence</h3>
    {verified_items}
    <h3>Hypotheses &amp; Unverified Notes</h3>
    {hypothesis_items}
  </section>
  {strings_block}
  {lineage_block}
  {yara_block}
  <section>
    <h2>Reproducible Rikune CLI Commands</h2>
    <pre><code>{_esc(commands_text)}</code></pre>
  </section>
</main>
</body>
</html>
"""


def build_audit_report(
    triage: StaticTriageReport,
    *,
    annotations: list[AnnotationRecord] | None = None,
    lineage: SampleLineageNode | None = None,
    yara_rule: GeneratedYaraRule | None = None,
    fmt: Literal["markdown", "html"] = "markdown",
) -> AuditReportResult:
    """Build a self-contained Markdown or XSS-escaped single-file HTML audit report."""
    ann_list = list(annotations or [])
    verified_anns = [a for a in ann_list if a.verified]
    hypothesis_anns = [a for a in ann_list if not a.verified]
    sorted_findings = _sort_findings(triage.findings)

    finding_counts = {
        "high": sum(1 for f in sorted_findings if f.severity == "high"),
        "medium": sum(1 for f in sorted_findings if f.severity == "medium"),
        "low": sum(1 for f in sorted_findings if f.severity == "low"),
        "info": sum(1 for f in sorted_findings if f.severity == "info"),
        "total": len(sorted_findings),
    }

    sha_ref = triage.sample.sha256[:12]
    actions = recommend_next_actions(
        triage.metadata,
        sorted_findings,
        sample_ref=sha_ref,
        max_actions=4,
    )
    commands = _reproducible_commands(
        triage,
        actions,
        annotations=ann_list,
        lineage=lineage,
        yara_rule=yara_rule,
    )

    if fmt == "html":
        content = _build_html_report(
            triage,
            sorted_findings=sorted_findings,
            actions=actions,
            verified_anns=verified_anns,
            hypothesis_anns=hypothesis_anns,
            lineage=lineage,
            yara_rule=yara_rule,
            commands=commands,
            finding_counts=finding_counts,
        )
    else:
        content = _build_markdown_report(
            triage,
            sorted_findings=sorted_findings,
            actions=actions,
            verified_anns=verified_anns,
            hypothesis_anns=hypothesis_anns,
            lineage=lineage,
            yara_rule=yara_rule,
            commands=commands,
            finding_counts=finding_counts,
        )

    summary: dict[str, Any] = {
        "sample_sha256": triage.sample.sha256,
        "filename": triage.sample.filename,
        "file_format": triage.metadata.file_format,
        "arch": triage.metadata.arch,
        "size": triage.sample.size,
        "overall_entropy": triage.overall_entropy,
        "finding_counts": finding_counts,
        "verified_annotation_count": len(verified_anns),
        "hypothesis_annotation_count": len(hypothesis_anns),
        "recommended_action_count": len(actions),
        "recommended_tools": [a.tool for a in actions],
        "has_lineage": lineage is not None,
        "has_yara_rule": yara_rule is not None,
        "yara_validated": yara_rule.validated if yara_rule is not None else False,
        "yara_self_matches": yara_rule.self_matches if yara_rule is not None else False,
    }

    return AuditReportResult(
        format=fmt,
        sample_sha256=triage.sample.sha256,
        filename=triage.sample.filename,
        content=content,
        yara_rule=yara_rule,
        summary=summary,
    )
