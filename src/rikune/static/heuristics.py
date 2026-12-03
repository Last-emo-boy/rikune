"""Entropy, suspicious import categorization, and packer/compiler heuristics."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Literal

from rikune.core.models import (
    BinaryMetadata,
    HeuristicFinding,
    SampleRecord,
    StaticTriageReport,
)
from rikune.core.plugins import PluginRegistry
from rikune.static.ai_artifact import detect_ai_artifact
from rikune.static.app_bundle import detect_app_bundle
from rikune.static.crypto_scan import CryptoConstantHit, scan_crypto_bytes
from rikune.static.disasm import _capstone_engine
from rikune.static.firmware import inspect_firmware_bytes
from rikune.static.kernel_ir import detect_kernel_ir
from rikune.static.lang_symbols import extract_language_metadata
from rikune.static.macho_meta import inspect_macho_metadata
from rikune.static.managed import inspect_managed_binary
from rikune.static.report_yara import recommend_next_actions
from rikune.static.rtti import extract_cpp_rtti
from rikune.static.strings import extract_strings
from rikune.static.win_malware import inspect_win_malware

IMPORT_CATEGORIES: dict[str, tuple[str, ...]] = {
    "process_injection": (
        "virtualalloc",
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "ntunmapviewofsection",
        "queueuserapc",
        "setthreadcontext",
        "resumethread",
        "ptrace",
        "process_vm_writev",
    ),
    "dynamic_loading": (
        "loadlibrary",
        "getprocaddress",
        "ldrloaddll",
        "dlopen",
        "dlsym",
    ),
    "network": (
        "wsastartup",
        "connect",
        "send",
        "recv",
        "internetopen",
        "internetconnect",
        "httpopenrequest",
        "winhttp",
        "urldownloadtofile",
        "getaddrinfo",
        "socket",
        "curl_easy",
    ),
    "crypto": (
        "cryptencrypt",
        "cryptdecrypt",
        "bcrypt",
        "evp_cipher",
        "aes_",
        "sha256",
        "cc_crypt",
        "cccrypt",
    ),
    "anti_debug": (
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "outputdebugstring",
        "gettickcount",
        "gettickcount64",
        "queryperformancecounter",
        "getthreadcontext",
        "setthreadcontext",
    ),
    "memory_protection": (
        "virtualprotect",
        "virtualprotectex",
        "ntprotectvirtualmemory",
        "mprotect",
    ),
    "execution": (
        "createprocess",
        "shellexecute",
        "winexec",
        "system",
        "execve",
        "popen",
        "posix_spawn",
    ),
    "persistence": (
        "regsetvalue",
        "regcreatekey",
        "createservice",
        "startservice",
    ),
}


_COMMON_READABLE_PUNCT = frozenset(" ._-/:,'\"")


def _is_readable_string(value: str) -> bool:
    """Return True when a string looks readable rather than random symbol garbage."""
    sample = value.split("... [truncated ", 1)[0]
    if not sample:
        return False
    total = len(sample)
    alnum = sum(1 for c in sample if c.isalnum())
    if alnum == 0 or (alnum / total) < 0.4:
        return False
    readable = sum(1 for c in sample if c.isalnum() or c in _COMMON_READABLE_PUNCT)
    return (readable / total) >= 0.6


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 4)


def classify_imports(metadata: BinaryMetadata) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for imp in metadata.imports:
        lower = imp.name.lower().lstrip("_")
        for category, patterns in IMPORT_CATEGORIES.items():
            if any(pat in lower for pat in patterns):
                imp.category = category
                bucket = grouped.setdefault(category, [])
                if imp.name not in bucket:
                    bucket.append(imp.name)
                break
    return grouped


_X64_LINUX_SYSCALL_NAMES: dict[int, str] = {
    0: "read",
    1: "write",
    2: "open",
    9: "mmap",
    10: "mprotect",
    41: "socket",
    42: "connect",
    56: "clone",
    57: "fork",
    58: "vfork",
    59: "execve",
    60: "exit",
    101: "ptrace",
    257: "openat",
    319: "memfd_create",
    322: "execveat",
}


def _scan_inline_syscalls(raw: bytes, metadata: BinaryMetadata, *, max_hits: int = 16) -> list[dict[str, object]]:
    """Detect genuine inline `syscall` instructions inside dynamically linked x86_64 ELF .text."""
    if metadata.file_format != "elf" or metadata.arch.lower() not in ("x86_64", "amd64", "x64"):
        return []
    # Only flag dynamically linked binaries (static Go/musl/libc naturally contain raw syscalls).
    if not metadata.libraries and not metadata.imports:
        return []
    # Skip binaries that appear to be Go binaries (Go runtime emits direct syscalls).
    if any(h.lower() == "go" for h in metadata.compiler_hints):
        return []
    if any(s.name.lower().endswith("gopclntab") for s in metadata.sections):
        return []

    try:
        cs = _capstone_engine("x86_64", bits=64, endianness="little")
    except Exception:  # noqa: BLE001
        return []

    hits: list[dict[str, object]] = []
    for sec in metadata.sections:
        if sec.raw_size <= 0 or "x" not in sec.permissions.lower():
            continue
        sec_start = max(0, sec.raw_offset)
        sec_end = min(len(raw), sec_start + sec.raw_size)
        pos = sec_start
        while len(hits) < max_hits:
            idx = raw.find(b"\x0f\x05", pos, sec_end)
            if idx == -1:
                break
            pos = idx + 2
            hit_va = sec.virtual_address + (idx - sec.raw_offset)
            # Verify `0f 05` aligns as a genuine `syscall` instruction (not inside a displacement/immediate)
            # by disassembling from several nearby preceding offsets and checking consensus.
            verified_prev: list[tuple[int, str, str]] | None = None
            for back in (24, 20, 16, 12, 8, 5, 0):
                probe_off = idx - back
                if probe_off < sec_start:
                    continue
                probe_va = sec.virtual_address + (probe_off - sec.raw_offset)
                chunk = raw[probe_off : min(sec_end, idx + 8)]
                insns = list(cs.disasm(chunk, probe_va))
                if any(i.address == hit_va and i.mnemonic == "syscall" for i in insns):
                    prev = [(int(i.address), str(i.mnemonic), str(i.op_str)) for i in insns if i.address < hit_va]
                    if back > 0:
                        verified_prev = prev
                        break
                    if verified_prev is None:
                        verified_prev = prev
            if verified_prev is None:
                continue
            # Also confirm preceding instruction isn't a multi-byte insn spanning across hit_va
            if not verified_prev:
                # Re-verify with a larger 40-byte backward sync window to reject accidental opcode bytes.
                probe_off = max(sec_start, idx - 40)
                probe_va = sec.virtual_address + (probe_off - sec.raw_offset)
                insns = list(cs.disasm(raw[probe_off : min(sec_end, idx + 8)], probe_va))
                if not any(i.address == hit_va and i.mnemonic == "syscall" for i in insns):
                    continue
                verified_prev = [(int(i.address), str(i.mnemonic), str(i.op_str)) for i in insns if i.address < hit_va]

            # Infer syscall number from recent `mov eax/rax, imm` or `xor eax, eax`
            sc_nr: int | None = None
            for _, mnem, op_str in reversed(verified_prev[-6:]):
                if mnem in ("mov", "movabs"):
                    parts = [p.strip().lower() for p in op_str.split(",")]
                    if len(parts) == 2 and parts[0] in ("eax", "rax", "al"):
                        try:
                            sc_nr = int(parts[1], 0)
                            break
                        except ValueError:
                            pass
                elif mnem == "xor" and op_str.lower().replace(" ", "") in ("eax,eax", "rax,rax"):
                    sc_nr = 0
                    break

            sc_name = _X64_LINUX_SYSCALL_NAMES.get(sc_nr) if sc_nr is not None else None
            hits.append(
                {
                    "address": hit_va,
                    "address_hex": hex(hit_va),
                    "section": sec.name,
                    "syscall_nr": sc_nr,
                    "syscall_name": sc_name,
                }
            )
    return hits


def build_static_triage(
    sample: SampleRecord,
    path: Path,
    metadata: BinaryMetadata,
    *,
    plugin_registry: PluginRegistry | None = None,
) -> StaticTriageReport:
    raw = path.read_bytes()
    overall_entropy = shannon_entropy(raw)
    suspicious_imports = classify_imports(metadata)
    findings: list[HeuristicFinding] = []

    if overall_entropy >= 7.2:
        findings.append(
            HeuristicFinding(
                kind="high_overall_entropy",
                severity="medium",
                summary=f"Whole-file entropy is {overall_entropy:.2f}, suggesting packing, compression, or embedded encrypted payload.",
                evidence={"entropy": overall_entropy},
            )
        )

    high_ent_sections = [s for s in metadata.sections if s.entropy >= 7.2 and s.raw_size >= 512]
    if high_ent_sections:
        findings.append(
            HeuristicFinding(
                kind="packed_or_encrypted_section",
                severity="medium",
                summary=f"{len(high_ent_sections)} section(s) exhibit entropy >= 7.2.",
                evidence={
                    "sections": [
                        {"name": s.name, "entropy": s.entropy, "size": s.raw_size}
                        for s in high_ent_sections
                    ]
                },
            )
        )

    rwx_sections = [s for s in metadata.sections if "w" in s.permissions and "x" in s.permissions]
    if rwx_sections:
        findings.append(
            HeuristicFinding(
                kind="rwx_section",
                severity="high",
                summary=f"{len(rwx_sections)} section(s) are both writable and executable (RWX).",
                evidence={"sections": [s.name for s in rwx_sections]},
            )
        )

    if metadata.file_format == "pe" and len(metadata.imports) <= 8 and overall_entropy >= 6.8:
        findings.append(
            HeuristicFinding(
                kind="sparse_import_table",
                severity="medium",
                summary="PE has very few static imports combined with elevated entropy — strong packer/loader indicator.",
                evidence={"import_count": len(metadata.imports), "entropy": overall_entropy},
            )
        )

    if "upx" in metadata.compiler_hints:
        findings.append(
            HeuristicFinding(
                kind="packer_upx",
                severity="medium",
                summary="UPX packer markers detected.",
                evidence={"hints": metadata.compiler_hints},
            )
        )

    if suspicious_imports:
        for cat, names in suspicious_imports.items():
            sev: Literal["info", "low", "medium", "high"]
            if cat in ("process_injection", "anti_debug"):
                sev = "high"
            elif cat == "memory_protection":
                sev = "medium"
            else:
                sev = "low"
            findings.append(
                HeuristicFinding(
                    kind=f"imports_{cat}",
                    severity=sev,
                    summary=f"Detected {len(names)} {cat.replace('_', ' ')} API import(s).",
                    evidence={"apis": names[:12]},
                )
            )

    if metadata.is_stripped:
        findings.append(
            HeuristicFinding(
                kind="stripped_symbols",
                severity="info",
                summary="Debug/symbol table appears stripped; rely on decompilation and call-graph slicing.",
            )
        )

    inline_syscalls = _scan_inline_syscalls(raw, metadata)
    if inline_syscalls:
        metadata.extra["inline_syscalls"] = inline_syscalls
        named = [
            f"{h['address_hex']} ({h['syscall_name'] or h['syscall_nr']})"
            if h.get("syscall_nr") is not None
            else str(h["address_hex"])
            for h in inline_syscalls[:6]
        ]
        findings.append(
            HeuristicFinding(
                kind="inline_raw_syscall",
                severity="high",
                summary=(
                    f"Detected {len(inline_syscalls)} raw inline `syscall` instruction(s) in a dynamically linked ELF "
                    f"({', '.join(named)}) — strong indicator of import-less backdoor or evasion."
                ),
                evidence={"syscalls": inline_syscalls[:8]},
            )
        )

    tls_callbacks = metadata.extra.get("tls_callbacks")
    if isinstance(tls_callbacks, list) and tls_callbacks:
        cb_hex = [hex(int(cb)) for cb in tls_callbacks]
        is_mingw_crt_tls = (
            any(h in ("mingw", "gcc") for h in metadata.compiler_hints)
            and len(tls_callbacks) <= 2
        )
        findings.append(
            HeuristicFinding(
                kind="tls_callbacks",
                severity="info" if is_mingw_crt_tls else "medium",
                summary=(
                    f"Detected {len(tls_callbacks)} PE TLS callback(s)"
                    + (
                        " (likely standard MinGW CRT __dyn_tls_init/__dyn_tls_dtor)."
                        if is_mingw_crt_tls
                        else " executing before the main entry point."
                    )
                ),
                evidence={"callbacks": cb_hex, "likely_mingw_crt": is_mingw_crt_tls},
            )
        )

    crypto_hits = scan_crypto_bytes(raw, metadata=metadata, max_hits=64)
    metadata.extra["crypto_constants"] = [h.model_dump() for h in crypto_hits]
    if crypto_hits:
        grouped_crypto: dict[str, list[CryptoConstantHit]] = {}
        for hit in crypto_hits:
            grouped_crypto.setdefault(hit.algorithm, []).append(hit)
        for algorithm, algo_hits in grouped_crypto.items():
            category = algo_hits[0].category
            crypto_sev: Literal["info", "low", "medium", "high"] = (
                "medium" if category == "symmetric_cipher" else "info"
            )
            signatures = list(dict.fromkeys(h.signature for h in algo_hits))
            sections = list(dict.fromkeys(h.section for h in algo_hits if h.section))
            offsets = [hex(h.file_offset) for h in algo_hits[:8]]
            vaddrs = [hex(h.virtual_address) for h in algo_hits[:8] if h.virtual_address is not None]
            findings.append(
                HeuristicFinding(
                    kind="crypto_constant",
                    severity=crypto_sev,
                    summary=(
                        f"Detected {len(algo_hits)} {algorithm} ({category.replace('_', ' ')}) "
                        f"constant signature(s): {', '.join(signatures[:4])}."
                    ),
                    evidence={
                        "algorithm": algorithm,
                        "category": category,
                        "count": len(algo_hits),
                        "signatures": signatures[:8],
                        "sections": sections[:8],
                        "file_offsets": offsets,
                        "virtual_addresses": vaddrs,
                    },
                )
            )

    lang_meta = extract_language_metadata(path, metadata=metadata)
    if lang_meta.language != "unknown" or lang_meta.recovered_symbols:
        metadata.extra["language_metadata"] = {
            "language": lang_meta.language,
            "go_version": lang_meta.go_version,
            "packages": lang_meta.packages[:32],
            "recovered_symbol_count": len(lang_meta.recovered_symbols),
        }
        findings.append(
            HeuristicFinding(
                kind="language_symbols",
                severity="info",
                summary=(
                    f"Detected {lang_meta.language} binary"
                    + (f" ({lang_meta.go_version})" if lang_meta.go_version else "")
                    + f" with {len(lang_meta.recovered_symbols)} recovered symbol(s) and "
                    + f"{len(lang_meta.packages)} package(s)."
                ),
                evidence={
                    "language": lang_meta.language,
                    "go_version": lang_meta.go_version,
                    "packages": lang_meta.packages[:12],
                    "recovered_symbol_count": len(lang_meta.recovered_symbols),
                },
            )
        )

    if metadata.file_format in ("pe", "elf", "macho"):
        rtti_report = extract_cpp_rtti(path, metadata=metadata, max_classes=64)
        if rtti_report.classes:
            metadata.extra["cpp_rtti"] = {
                "class_count": len(rtti_report.classes),
                "vtable_count": rtti_report.vtable_count,
                "classes": [c.model_dump() for c in rtti_report.classes[:24]],
            }
            findings.append(
                HeuristicFinding(
                    kind="cpp_rtti",
                    severity="info",
                    summary=(
                        f"Recovered {len(rtti_report.classes)} C++ RTTI class(es) and "
                        f"{rtti_report.vtable_count} vtable(s)."
                    ),
                    evidence={
                        "classes": [c.name for c in rtti_report.classes[:12]],
                        "vtable_count": rtti_report.vtable_count,
                    },
                )
            )

    managed_info = inspect_managed_binary(path)
    if managed_info:
        metadata.extra.update(managed_info)
        if "dotnet" in managed_info:
            dn = managed_info["dotnet"]
            findings.append(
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
            )
        if "apk" in managed_info:
            apk = managed_info["apk"]
            findings.append(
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
            )
        elif "dex" in managed_info:
            dex = managed_info["dex"]
            findings.append(
                HeuristicFinding(
                    kind="managed_dex",
                    severity="info",
                    summary=f"Detected Android DEX ({dex.get('version')}) with {dex.get('class_count', 0)} class(es).",
                    evidence={"classes": dex.get("classes", [])[:12]},
                )
            )

    if metadata.file_format == "pe":
        win_rep = inspect_win_malware(path, metadata=metadata)
        if win_rep.api_hashes or win_rep.evasion_hits or win_rep.overlay or win_rep.suspicious_resources:
            metadata.extra["win_malware"] = {
                "api_hash_count": len(win_rep.api_hashes),
                "api_hashes": [h.model_dump() for h in win_rep.api_hashes[:24]],
                "evasion_hits": [e.model_dump() for e in win_rep.evasion_hits[:16]],
                "overlay": win_rep.overlay.model_dump() if win_rep.overlay else None,
                "suspicious_resources": [r.model_dump() for r in win_rep.suspicious_resources[:12]],
            }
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
            if win_rep.overlay and (win_rep.overlay.entropy >= 6.8 or win_rep.overlay.magic_hint != "ascii_or_data"):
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

    if metadata.file_format == "macho":
        macho_rep = inspect_macho_metadata(path, max_classes=64, max_cfstrings=64)
        if macho_rep.is_macho and (
            macho_rep.objc_classes
            or macho_rep.swift_types
            or macho_rep.objc_cfstrings
            or (macho_rep.code_signature and macho_rep.code_signature.signed)
        ):
            sig = macho_rep.code_signature
            metadata.extra["macho_meta"] = {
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

    bundle_kind = detect_app_bundle(path)
    if bundle_kind:
        metadata.extra["app_bundle"] = {"bundle_type": bundle_kind}
        findings.append(
            HeuristicFinding(
                kind="app_bundle_detected",
                severity="info",
                summary=f"Detected {bundle_kind} application bundle/bytecode; use bundle_inspect to list or extract entries.",
                evidence={"bundle_type": bundle_kind},
            )
        )

    ai_kind = detect_ai_artifact(path)
    if ai_kind:
        metadata.extra["ai_artifact"] = {"artifact_type": ai_kind}
        findings.append(
            HeuristicFinding(
                kind="ai_artifact_detected",
                severity="medium" if ai_kind in ("pickle", "pytorch_zip") else "info",
                summary=f"Detected {ai_kind} AI/ML artifact; run ai_inspect for read-only security & metadata auditing.",
                evidence={"artifact_type": ai_kind},
            )
        )

    kir_kind = detect_kernel_ir(path)
    if kir_kind:
        metadata.extra["kernel_ir"] = {"artifact_type": kir_kind}
        findings.append(
            HeuristicFinding(
                kind="kernel_ir_detected",
                severity="info",
                summary=f"Detected {kir_kind} kernel/GPU/IR bytecode; run kernel_ir_inspect for disassembly & metadata.",
                evidence={"artifact_type": kir_kind},
            )
        )

    plugin_next_actions: list[dict[str, object]] = []
    if plugin_registry is not None:
        for pout in plugin_registry.run_triage_inspectors(path, metadata, only_external=True):
            metadata.extra[pout.extra_key] = pout.extra_value
            findings.extend(pout.findings)
            if pout.recommended_action:
                plugin_next_actions.append(dict(pout.recommended_action))

    if metadata.file_format == "raw" and len(raw) >= 64:
        fw_info = inspect_firmware_bytes(raw)
        if fw_info is not None:
            metadata.extra["firmware"] = fw_info
            parts = []
            if fw_info["uimages"]:
                parts.append(f"{len(fw_info['uimages'])} uImage")
            if fw_info["squashfs"]:
                parts.append(f"{len(fw_info['squashfs'])} SquashFS")
            if fw_info["fdts"]:
                parts.append(f"{len(fw_info['fdts'])} FDT")
            if fw_info["cpio_files"]:
                parts.append(f"{len(fw_info['cpio_files'])} CPIO file(s)")
            findings.append(
                HeuristicFinding(
                    kind="firmware_image",
                    severity="info",
                    summary=f"Detected embedded firmware structures ({', '.join(parts)}); use carve_payloads to extract partitions.",
                    evidence={
                        "uimage_count": len(fw_info["uimages"]),
                        "squashfs_count": len(fw_info["squashfs"]),
                        "fdt_count": len(fw_info["fdts"]),
                        "cpio_file_count": len(fw_info["cpio_files"]),
                    },
                )
            )

    if metadata.file_format == "raw" and len(raw) >= 512:
        head = raw[:4096]
        printable_ratio = sum(1 for b in head if 0x20 <= b <= 0x7E or b in (9, 10, 13)) / len(head)
        if printable_ratio >= 0.85:
            lower_head = head.lower()
            has_loader = any(
                tok in lower_head
                for tok in (b"exec", b"eval", b"b85decode", b"b64decode", b"fromcharcode", b"marshal", b"atob")
            )
            if has_loader or overall_entropy >= 5.8:
                findings.append(
                    HeuristicFinding(
                        kind="obfuscated_script_loader",
                        severity="medium",
                        summary="Printable text/script with elevated entropy or dynamic loader markers; run carve_payloads to extract encoded stages.",
                        evidence={"entropy": overall_entropy, "size": len(raw)},
                    )
                )

    hits = extract_strings(
        path,
        metadata=metadata,
        min_length=5,
        exclude_executable=True,
        limit=200,
        max_string_length=200,
    )
    if not hits:
        hits = extract_strings(
            path,
            metadata=metadata,
            min_length=5,
            limit=200,
            max_string_length=200,
        )
    raw_strings = [h.value for h in hits]
    readable_strings = [s for s in raw_strings if _is_readable_string(s)]
    top_strings = (readable_strings if readable_strings else raw_strings)[:30]

    next_actions = recommend_next_actions(metadata, findings, sample_ref=sample.sha256[:12])
    combined_next: list[dict[str, object]] = [a.model_dump() for a in next_actions]
    for pa in plugin_next_actions:
        if len(combined_next) < 6:
            combined_next.append(pa)
    if combined_next:
        metadata.extra["recommended_next_steps"] = combined_next

    return StaticTriageReport(
        sample=sample,
        metadata=metadata,
        overall_entropy=overall_entropy,
        suspicious_imports=suspicious_imports,
        findings=findings,
        top_strings=top_strings,
    )
