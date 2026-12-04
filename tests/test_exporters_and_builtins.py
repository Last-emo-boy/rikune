"""Unit tests for Rikune v2.8.0 SARIF 2.1.0 / STIX 2.1 exporters and built-in plugins."""

from __future__ import annotations

import json
import os
import struct
import uuid
import zlib
from pathlib import Path
from typing import Any

import pytest

from rikune.core.builtin_plugins import (
    AiArtifactInspectorPlugin,
    AppBundleInspectorPlugin,
    FirmwareInspectorPlugin,
    JsDeobfInspectorPlugin,
    KernelIrInspectorPlugin,
    MachOMetaInspectorPlugin,
    ManagedInspectorPlugin,
    ProtocolInspectorPlugin,
    SarifExporterPlugin,
    StixExporterPlugin,
    WinMalwareInspectorPlugin,
    register_builtin_plugins,
    run_builtin_domain_triage,
)
from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    HeuristicFinding,
    SampleLineageNode,
    SampleRecord,
    StaticTriageReport,
)
from rikune.core.plugins import InspectorPlugin, PluginRegistry
from rikune.static.exporters import (
    RIKUNE_INFO_URI,
    SARIF_SCHEMA_URL,
    SARIF_VERSION,
    export_sarif,
    export_stix,
)
from rikune.static.macho_meta import (
    CodeSignatureInfo,
    MachOMetadataReport,
    ObjCClassInfo,
    SwiftTypeInfo,
)

# ---------------------------------------------------------------------------
# Helpers & Fixtures
# ---------------------------------------------------------------------------


def _sample_triage_report(
    *,
    sha256: str = "a" * 64,
    filename: str = "implant.exe",
    findings: list[HeuristicFinding] | None = None,
) -> StaticTriageReport:
    sample = SampleRecord(
        sha256=sha256,
        filename=filename,
        size=4096,
        file_format="pe",
        arch="x86_64",
        bits=64,
        endianness="little",
        stored_path=f"/workspace/{sha256[:12]}_{filename}",
        created_at="2026-04-12T10:30:00+00:00",
    )
    meta = BinaryMetadata(
        file_format="pe",
        arch="x86_64",
        bits=64,
        endianness="little",
        entry_point=0x140001000,
        image_base=0x140000000,
    )
    default_findings = [
        HeuristicFinding(
            kind="packer_upx",
            severity="info",
            summary="UPX section names detected.",
            evidence={"section": "UPX0"},
        ),
        HeuristicFinding(
            kind="win_api_hashing",
            severity="high",
            summary="Detected 3 Win32 API hash constants (ror13): VirtualAlloc, LoadLibraryA.",
            evidence={
                "algorithms": ["ror13"],
                "apis": ["VirtualAlloc", "LoadLibraryA"],
                "offset": 512,
                "size": 32,
                "address": 0x140001200,
            },
        ),
        HeuristicFinding(
            kind="pe_overlay",
            severity="medium",
            summary="PE has 1024-byte encrypted overlay.",
            evidence={"offset": 3072, "size": 1024, "entropy": 7.91},
        ),
        HeuristicFinding(
            kind="suspicious_strings",
            severity="low",
            summary="Suspicious URL pattern found.",
            evidence={"count": 1},
        ),
    ]
    return StaticTriageReport(
        sample=sample,
        metadata=meta,
        overall_entropy=7.42,
        findings=default_findings if findings is None else findings,
        top_strings=["http://c2.example/beacon", "VirtualAlloc"],
    )


def _sample_annotations(sha256: str = "a" * 64) -> list[AnnotationRecord]:
    return [
        AnnotationRecord(
            id="ann-1",
            sample_sha256=sha256,
            address=0x140001200,
            kind="decoded_value",
            value="https://c2.example/stage2",
            verified=True,
            source="unicorn",
            created_at="2026-04-12T10:31:00+00:00",
        ),
        AnnotationRecord(
            id="ann-2",
            sample_sha256=sha256,
            address=0x140001400,
            kind="comment",
            value="Unverified analyst guess",
            verified=False,
            source="analyst",
            created_at="2026-04-12T10:32:00+00:00",
        ),
    ]


def _make_minimal_dex(path: Path) -> Path:
    """Create a minimal valid Android DEX 035 header with 1 string and 0 classes."""
    header = bytearray(112)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, 112)  # file_size
    struct.pack_into("<I", header, 36, 112)  # header_size
    struct.pack_into("<I", header, 40, 0x12345678)  # endian_tag
    path.write_bytes(bytes(header))
    return path


def _make_minimal_asar(path: Path) -> Path:
    manifest = json.dumps(
        {"files": {"package.json": {"size": 17, "offset": "0"}}},
        separators=(",", ":"),
    ).encode("utf-8")
    pad = (4 - (len(manifest) % 4)) % 4
    padded_manifest = manifest + (b"\x00" * pad)
    header_payload = struct.pack("<I", len(manifest)) + padded_manifest
    outer_header = struct.pack("<III", 4, len(header_payload) + 4, len(header_payload))
    body = b'{"name":"demoapp"}'
    path.write_bytes(outer_header + header_payload + body)
    return path


def _make_minimal_uimage(path: Path) -> Path:
    payload = b"KERNEL_PAYLOAD_BYTES" * 4
    hdr = bytearray(64)
    struct.pack_into(
        ">IIIIIIIBBBB",
        hdr,
        0,
        0x27051956,  # magic
        0,  # hcrc placeholder
        1700000000,  # timestamp
        len(payload),  # size
        0x80008000,  # load
        0x80008000,  # ep
        zlib.crc32(payload) & 0xFFFFFFFF,  # dcrc
        5,  # Linux OS
        2,  # ARM arch
        2,  # Kernel type
        0,  # No compression
    )
    name = b"rikune-fw-test"
    hdr[32 : 32 + len(name)] = name
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    struct.pack_into(">I", hdr, 4, hcrc)
    path.write_bytes(bytes(hdr) + payload)
    return path


def _make_minimal_pe_with_overlay(path: Path) -> Path:
    """Create a minimal PE32+ image with an inline evasion stub and high-entropy overlay."""
    pe_offset = 0x80
    num_sections = 1
    opt_header_size = 0xF0
    sec_table_off = pe_offset + 24 + opt_header_size
    raw_ptr = 0x200
    raw_size = 0x200

    buf = bytearray(raw_ptr + raw_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_offset)
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    # COFF header: AMD64, 1 section, opt header size
    struct.pack_into("<HHIIIHH", buf, pe_offset + 4, 0x8664, num_sections, 0, 0, 0, opt_header_size, 0x22)
    # Optional header magic: PE32+
    struct.pack_into("<H", buf, pe_offset + 24, 0x20B)
    # Section header (.text)
    buf[sec_table_off : sec_table_off + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec_table_off + 8, raw_size, 0x1000, raw_size, raw_ptr)
    struct.pack_into("<I", buf, sec_table_off + 36, 0x60000020)

    # Put a direct NT syscall stub inside .text (mov r10, rcx; mov eax, 0x18; syscall; ret)
    stub = b"\x4c\x8b\xd1\xb8\x18\x00\x00\x00\x0f\x05\xc3"
    buf[raw_ptr : raw_ptr + len(stub)] = stub

    # Append a deterministic high-entropy overlay (>= 256 bytes, ~8.0 entropy)
    overlay = bytes((i * 73 + 41) & 0xFF for i in range(512))
    # Mix with urandom-free pseudo-random permutation so entropy is ~8.0
    rng_bytes = bytearray()
    state = 0x12345678
    for _ in range(1024):
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        rng_bytes.append((state >> 16) & 0xFF)
    assert len(overlay) == 512
    path.write_bytes(bytes(buf) + bytes(rng_bytes))
    return path


# ---------------------------------------------------------------------------
# 1. SARIF 2.1.0 Exporter Tests
# ---------------------------------------------------------------------------


def test_export_sarif_schema_rules_levels_and_annotations() -> None:
    triage = _sample_triage_report()
    annotations = _sample_annotations(triage.sample.sha256)
    extra_findings = [
        {
            "kind": "taint_sink_reach",
            "severity": "high",
            "summary": "Unvalidated input reaches memcpy sink.",
            "evidence": {"address": 0x140001800, "section": ".text"},
        },
        {
            # Duplicate kind to verify rule deduplication
            "kind": "pe_overlay",
            "severity": "low",
            "summary": "Secondary trailing marker.",
            "evidence": {"offset": 4000},
        },
    ]

    raw_json = export_sarif(
        triage,
        annotations=annotations,
        extra_findings=extra_findings,
        tool_version="2.8.0",
    )
    doc = json.loads(raw_json)

    assert doc["$schema"] == SARIF_SCHEMA_URL
    assert doc["version"] == SARIF_VERSION
    assert len(doc["runs"]) == 1

    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Rikune"
    assert driver["version"] == "2.8.0"
    assert driver["informationUri"] == RIKUNE_INFO_URI

    # Artifacts block
    assert len(run["artifacts"]) == 1
    artifact = run["artifacts"][0]
    assert artifact["location"]["uri"] == "implant.exe"
    assert artifact["hashes"]["sha-256"] == triage.sample.sha256
    assert artifact["length"] == 4096

    # Rules deduplication (4 triage kinds + 1 new extra kind; duplicate pe_overlay deduplicated)
    rule_ids = [r["id"] for r in driver["rules"]]
    assert len(rule_ids) == len(set(rule_ids)) == 5
    assert set(rule_ids) == {
        "rikune/packer_upx",
        "rikune/win_api_hashing",
        "rikune/pe_overlay",
        "rikune/suspicious_strings",
        "rikune/taint_sink_reach",
    }

    # Results & level mapping
    results = run["results"]
    assert len(results) == 6
    by_summary = {r["message"]["text"]: r for r in results}

    high_res = by_summary["Detected 3 Win32 API hash constants (ror13): VirtualAlloc, LoadLibraryA."]
    assert high_res["ruleId"] == "rikune/win_api_hashing"
    assert high_res["level"] == "error"
    assert driver["rules"][high_res["ruleIndex"]]["id"] == "rikune/win_api_hashing"
    loc = high_res["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "implant.exe"
    assert loc["physicalLocation"]["region"] == {"byteOffset": 512, "byteLength": 32}
    assert any(ll["name"] == "0x140001200" for ll in loc["logicalLocations"])
    assert high_res["properties"]["sample_sha256"] == triage.sample.sha256
    assert high_res["properties"]["evidence"]["algorithms"] == ["ror13"]

    med_res = by_summary["PE has 1024-byte encrypted overlay."]
    assert med_res["level"] == "warning"

    low_res = by_summary["Suspicious URL pattern found."]
    assert low_res["level"] == "note"

    info_res = by_summary["UPX section names detected."]
    assert info_res["level"] == "note"

    extra_res = by_summary["Unvalidated input reaches memcpy sink."]
    assert extra_res["ruleId"] == "rikune/taint_sink_reach"
    assert extra_res["level"] == "error"

    # Verified annotations only
    verified_anns = run["properties"]["verified_annotations"]
    assert len(verified_anns) == 1
    assert verified_anns[0]["id"] == "ann-1"
    assert verified_anns[0]["verified"] is True
    assert verified_anns[0]["address_hex"] == "0x140001200"
    assert verified_anns[0]["value"] == "https://c2.example/stage2"


# ---------------------------------------------------------------------------
# 2. STIX 2.1 Bundle Exporter Tests
# ---------------------------------------------------------------------------


def test_export_stix_bundle_structure_determinism_yara_and_lineage() -> None:
    triage = _sample_triage_report()
    annotations = _sample_annotations(triage.sample.sha256)
    yara_src = 'rule rikune_implant { strings: $s1 = "VirtualAlloc" condition: $s1 }'
    lineage = SampleLineageNode(
        sha256="b" * 64,
        filename="dropper.bin",
        file_format="pe",
        size=8192,
        children=[
            SampleLineageNode(
                sha256=triage.sample.sha256,
                filename=triage.sample.filename,
                file_format="pe",
                size=triage.sample.size,
                derivation_note="unpacked via emulate",
            )
        ],
    )

    out_1 = export_stix(
        triage,
        annotations=annotations,
        yara_source=yara_src,
        lineage=lineage,
    )
    out_2 = export_stix(
        triage,
        annotations=annotations,
        yara_source=yara_src,
        lineage=lineage,
    )
    # Fully deterministic & idempotent
    assert out_1 == out_2

    bundle = json.loads(out_1)
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    # Validate UUIDv5 format
    parsed_uuid = uuid.UUID(bundle["id"].split("--", 1)[1])
    assert parsed_uuid.version == 5

    # Different sample SHA-256 produces a different bundle UUID
    other_bundle = json.loads(export_stix(_sample_triage_report(sha256="c" * 64)))
    assert other_bundle["id"] != bundle["id"]

    objs = bundle["objects"]
    by_type: dict[str, list[dict[str, Any]]] = {}
    for obj in objs:
        by_type.setdefault(obj["type"], []).append(obj)

    # 1. Identity
    assert len(by_type["identity"]) == 1
    identity = by_type["identity"][0]
    assert identity["name"] == "Rikune Reverse-Engineering Engine"
    assert identity["spec_version"] == "2.1"

    # 2. File SCO (primary + parent from lineage)
    files_by_sha = {f["hashes"]["SHA-256"]: f for f in by_type["file"]}
    assert triage.sample.sha256 in files_by_sha
    assert "b" * 64 in files_by_sha
    primary_file = files_by_sha[triage.sample.sha256]
    assert primary_file["name"] == "implant.exe"
    assert primary_file["size"] == 4096
    assert primary_file["x_rikune_format"] == "pe"
    assert primary_file["x_rikune_arch"] == "x86_64"
    assert primary_file["x_rikune_entropy"] == pytest.approx(7.42)

    # 3. Indicators (STIX hash + YARA) and relationships
    indicators = by_type["indicator"]
    assert len(indicators) == 2
    by_pattern_type = {ind["pattern_type"]: ind for ind in indicators}
    assert set(by_pattern_type) == {"stix", "yara"}

    stix_ind = by_pattern_type["stix"]
    assert stix_ind["pattern"] == f"[file:hashes.'SHA-256' = '{triage.sample.sha256}']"
    assert stix_ind["indicator_types"] == ["malicious-activity"]

    yara_ind = by_pattern_type["yara"]
    assert yara_ind["pattern"] == yara_src

    rels = by_type["relationship"]
    rel_triples = {(r["source_ref"], r["relationship_type"], r["target_ref"]) for r in rels}
    assert (stix_ind["id"], "based-on", primary_file["id"]) in rel_triples
    assert (yara_ind["id"], "based-on", primary_file["id"]) in rel_triples
    assert (primary_file["id"], "derived-from", files_by_sha["b" * 64]["id"]) in rel_triples

    # 4. Note summarizing severity-sorted findings & [VERIFIED] annotations
    assert len(by_type["note"]) == 1
    note = by_type["note"][0]
    assert note["object_refs"] == [primary_file["id"]]
    content = note["content"]
    assert content.index("[HIGH]") < content.index("[MEDIUM]") < content.index("[LOW]") < content.index("[INFO]")
    assert "[VERIFIED] 0x140001200" in content
    assert "https://c2.example/stage2" in content
    assert "Unverified analyst guess" not in content
    assert "dropper.bin" in content


def test_export_stix_without_yara_emits_only_hash_indicator() -> None:
    triage = _sample_triage_report(findings=[])
    bundle = json.loads(export_stix(triage, yara_source="   "))
    indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert len(indicators) == 1
    assert indicators[0]["pattern_type"] == "stix"
    assert indicators[0]["indicator_types"] == ["benign"]

    # Empty SARIF export still conforms to 2.1.0 schema
    sarif_empty = json.loads(export_sarif(triage))
    assert sarif_empty["$schema"] == SARIF_SCHEMA_URL
    assert sarif_empty["version"] == "2.1.0"
    assert sarif_empty["runs"][0]["tool"]["driver"]["rules"] == []
    assert sarif_empty["runs"][0]["results"] == []
    assert sarif_empty["runs"][0]["properties"]["verified_annotations"] == []


def test_managed_dotnet_apk_and_win_api_hash_exact_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rikune.static.win_malware import ApiHashHit, WinMalwareReport

    sample = tmp_path / "dummy.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    meta = BinaryMetadata(file_format="pe", arch="x86_64", bits=64)

    # .NET obfuscated -> medium severity
    monkeypatch.setattr(
        "rikune.core.builtin_plugins.inspect_managed_binary",
        lambda _p: {
            "dotnet": {
                "runtime_version": "v4.0.30319",
                "assembly_name": "Dropper",
                "streams": ["#Strings", "#US", "#~"],
                "type_names": ["A", "B"],
                "user_strings": ["secret"],
                "is_obfuscated_hint": True,
            }
        },
    )
    dn_out = ManagedInspectorPlugin().triage(sample, meta)
    assert dn_out is not None
    assert dn_out.extra_key == "dotnet"
    assert dn_out.findings[0].kind == "managed_dotnet"
    assert dn_out.findings[0].severity == "medium"
    assert dn_out.findings[0].evidence["assembly_name"] == "Dropper"

    # APK -> info severity
    monkeypatch.setattr(
        "rikune.core.builtin_plugins.inspect_managed_binary",
        lambda _p: {
            "apk": {
                "dex_files": ["classes.dex"],
                "native_libs": ["lib/arm64-v8a/libnative.so"],
            }
        },
    )
    apk_out = ManagedInspectorPlugin().triage(sample, meta)
    assert apk_out is not None
    assert apk_out.extra_key == "apk"
    assert apk_out.findings[0].kind == "managed_apk"
    assert apk_out.findings[0].severity == "info"

    # WinMalware API hashing -> high severity
    fake_win = WinMalwareReport(
        is_pe=True,
        arch="x86_64",
        api_hashes=[
            ApiHashHit(
                hash_value=0xE553A458,
                hash_hex="0xe553a458",
                algorithm="ror13",
                api_name="VirtualAlloc",
                dll="kernel32.dll",
                offset=64,
                offset_hex="0x40",
            )
        ],
    )
    monkeypatch.setattr(
        "rikune.core.builtin_plugins.inspect_win_malware",
        lambda *_a, **_kw: fake_win,
    )
    win_out = WinMalwareInspectorPlugin().triage(sample, meta)
    assert win_out is not None
    assert win_out.extra_key == "win_malware"
    assert win_out.extra_value["api_hash_count"] == 1
    assert win_out.findings[0].kind == "win_api_hashing"
    assert win_out.findings[0].severity == "high"
    assert win_out.findings[0].evidence == {
        "algorithms": ["ror13"],
        "apis": ["VirtualAlloc"],
    }


# ---------------------------------------------------------------------------
# 3. Built-in Plugins & Registry Integration Tests
# ---------------------------------------------------------------------------


def test_register_builtin_plugins_and_priority_order(tmp_path: Path) -> None:
    registry = PluginRegistry(plugin_dir=tmp_path / "plugins", allow_external=False)
    register_builtin_plugins(registry)

    inspectors = registry.list_plugins("inspector")
    assert [d.name for d in inspectors] == [
        "managed",
        "macho_meta",
        "win_malware",
        "app_bundle",
        "ai_artifact",
        "kernel_ir",
        "firmware",
        "protocol",
        "js_deobf",
    ]
    assert all(d.source == "builtin" for d in inspectors)
    for desc in inspectors:
        plugin = registry.get_inspector(desc.name)
        assert plugin is not None
        assert isinstance(plugin, InspectorPlugin)

    # Built-in exporters register cleanly into PluginRegistry when register_exporter is available
    exporters = registry.list_plugins("exporter")
    assert [d.name for d in exporters] == ["sarif", "stix"]
    assert all(d.source == "builtin" for d in exporters)

    # Exporter adapter duck-typing & execution
    sarif_exp = SarifExporterPlugin()
    stix_exp = StixExporterPlugin()
    assert sarif_exp.format_name == "sarif"
    assert sarif_exp.extension == ".sarif.json"
    assert stix_exp.format_name == "stix"
    assert stix_exp.extension == ".stix.json"

    triage = _sample_triage_report()
    sarif_parsed = json.loads(sarif_exp.export(triage, annotations=_sample_annotations()))
    assert sarif_parsed["version"] == "2.1.0"
    stix_parsed = json.loads(stix_exp.export(triage, yara_source="rule x { condition: true }"))
    assert stix_parsed["type"] == "bundle"

    class _ExporterAwareRegistry(PluginRegistry):
        def __init__(self, plugin_dir: Path) -> None:
            super().__init__(plugin_dir=plugin_dir, allow_external=False)
            self.exporters: dict[str, Any] = {}

        def register_exporter(self, plugin: Any, *, source: str | None = None) -> None:
            self.exporters[plugin.format_name] = (plugin, source)

    aware = _ExporterAwareRegistry(tmp_path / "plugins2")
    register_builtin_plugins(aware)
    assert set(aware.exporters) == {"sarif", "stix"}
    assert aware.exporters["sarif"][1] == "builtin"
    assert aware.exporters["stix"][1] == "builtin"


def test_builtin_plugins_triage_and_inspect_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registry = PluginRegistry(plugin_dir=tmp_path / "plugins", allow_external=False)
    register_builtin_plugins(registry)

    # 1. Managed (Android DEX)
    dex_path = _make_minimal_dex(tmp_path / "classes.dex")
    dex_meta = BinaryMetadata(file_format="raw")
    dex_outputs = registry.run_triage_inspectors(dex_path, dex_meta)
    dex_out = next(o for o in dex_outputs if o.extra_key == "dex")
    assert dex_out.findings[0].kind == "managed_dex"
    assert dex_out.findings[0].severity == "info"
    assert "dex" in registry.run_inspector("managed", dex_path)

    # 2. WinMalware (PE with direct syscall stub & high-entropy overlay)
    pe_path = _make_minimal_pe_with_overlay(tmp_path / "loader.exe")
    pe_meta = BinaryMetadata(file_format="pe", arch="x86_64", bits=64)
    pe_outputs = registry.run_triage_inspectors(pe_path, pe_meta)
    win_out = next(o for o in pe_outputs if o.extra_key == "win_malware")
    win_kinds = {f.kind for f in win_out.findings}
    assert "pe_overlay" in win_kinds
    assert "win_evasion" in win_kinds
    ev_finding = next(f for f in win_out.findings if f.kind == "win_evasion")
    assert ev_finding.severity == "high"
    ov_finding = next(f for f in win_out.findings if f.kind == "pe_overlay")
    assert ov_finding.severity == "medium"
    win_inspected = registry.run_inspector("win_malware", pe_path, pe_meta)
    assert win_inspected["overlay"] is not None

    # 3. MachOMeta (verified exact fields and finding kinds)
    macho_path = tmp_path / "app.macho"
    macho_path.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
    macho_meta = BinaryMetadata(file_format="macho", arch="arm64", bits=64)
    fake_macho_report = MachOMetadataReport(
        is_macho=True,
        selected_arch="arm64",
        available_arches=["arm64"],
        min_os="macOS 14.0",
        objc_classes=[ObjCClassInfo(name="RikuneController", address=0x100008000, address_hex="0x100008000")],
        swift_types=[SwiftTypeInfo(kind="struct", name="TelemetryPayload", address=0x100009000, address_hex="0x100009000")],
        code_signature=CodeSignatureInfo(
            signed=True,
            identifier="com.example.agent",
            team_id="TEAM123456",
            hardened_runtime=True,
            notable_entitlements=["com.apple.security.cs.allow-jit"],
        ),
    )
    monkeypatch.setattr(
        "rikune.core.builtin_plugins.inspect_macho_metadata",
        lambda *_a, **_kw: fake_macho_report,
    )
    macho_outputs = registry.run_triage_inspectors(macho_path, macho_meta)
    macho_out = next(o for o in macho_outputs if o.extra_key == "macho_meta")
    assert macho_out.extra_value["objc_class_count"] == 1
    assert macho_out.extra_value["swift_type_count"] == 1
    assert macho_out.extra_value["identifier"] == "com.example.agent"
    assert macho_out.extra_value["notable_entitlements"] == ["com.apple.security.cs.allow-jit"]
    macho_kinds = {f.kind: f.severity for f in macho_out.findings}
    assert macho_kinds == {
        "macho_objc_swift_meta": "info",
        "macho_notable_entitlements": "medium",
    }

    # 4. AppBundle (Electron ASAR)
    asar_path = _make_minimal_asar(tmp_path / "app.asar")
    asar_meta = BinaryMetadata(file_format="raw")
    asar_outputs = registry.run_triage_inspectors(asar_path, asar_meta)
    asar_out = next(o for o in asar_outputs if o.extra_key == "app_bundle")
    assert asar_out.extra_value == {"bundle_type": "electron_asar"}
    assert asar_out.findings[0].kind == "app_bundle_detected"
    asar_inspected = registry.run_inspector("app_bundle", asar_path)
    assert asar_inspected["detected"] is True
    assert asar_inspected["bundle_type"] == "electron_asar"

    # 5. AiArtifact (Pickle -> medium, Safetensors -> info)
    pkl_path = tmp_path / "weights.pkl"
    pkl_path.write_bytes(b"\x80\x04\x8c\x05hello\x94.")
    pkl_meta = BinaryMetadata(file_format="raw")
    pkl_outputs = registry.run_triage_inspectors(pkl_path, pkl_meta)
    pkl_out = next(o for o in pkl_outputs if o.extra_key == "ai_artifact")
    assert pkl_out.extra_value == {"artifact_type": "pickle"}
    assert pkl_out.findings[0].kind == "ai_artifact_detected"
    assert pkl_out.findings[0].severity == "medium"
    assert registry.run_inspector("ai_artifact", pkl_path)["detected"] is True

    st_path = tmp_path / "model.safetensors"
    st_header = json.dumps(
        {"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}
    ).encode("utf-8")
    st_path.write_bytes(struct.pack("<Q", len(st_header)) + st_header + (b"\x00" * 8))
    st_outputs = registry.run_triage_inspectors(st_path, BinaryMetadata(file_format="raw"))
    st_out = next(o for o in st_outputs if o.extra_key == "ai_artifact")
    assert st_out.extra_value == {"artifact_type": "safetensors"}
    assert st_out.findings[0].severity == "info"

    # 6. KernelIr (PTX)
    ptx_path = tmp_path / "kernel.ptx"
    ptx_path.write_text(
        ".version 7.5\n.target sm_80\n.address_size 64\n.visible .entry vec_add() {\n  ret;\n}\n",
        encoding="utf-8",
    )
    ptx_outputs = registry.run_triage_inspectors(ptx_path, BinaryMetadata(file_format="raw"))
    ptx_out = next(o for o in ptx_outputs if o.extra_key == "kernel_ir")
    assert ptx_out.extra_value == {"artifact_type": "ptx"}
    assert ptx_out.findings[0].kind == "kernel_ir_detected"
    assert registry.run_inspector("kernel_ir", ptx_path)["detected"] is True

    # 7. Firmware (U-Boot uImage) — both via PluginRegistry and standalone helper
    fw_path = _make_minimal_uimage(tmp_path / "router.bin")
    fw_meta = BinaryMetadata(file_format="raw")
    fw_outputs = registry.run_triage_inspectors(fw_path, fw_meta)
    fw_out = next(o for o in fw_outputs if o.extra_key == "firmware")
    assert fw_out.findings[0].kind == "firmware_image"
    assert fw_out.findings[0].evidence["uimage_count"] == 1
    assert registry.run_inspector("firmware", fw_path)["detected"] is True

    standalone_extras, standalone_findings = run_builtin_domain_triage(
        fw_path, fw_meta, raw=fw_path.read_bytes()
    )
    assert "firmware" in standalone_extras
    assert any(f.kind == "firmware_image" for f in standalone_findings)

    # 8. Protocol (Protobuf)
    pb_path = tmp_path / "msg.pb"
    pb_path.write_bytes(b"\x08\x96\x01\x12\x05hello")
    pb_plugin = ProtocolInspectorPlugin()
    assert pb_plugin.can_handle(pb_path, BinaryMetadata(file_format="raw")) is True
    assert pb_plugin.triage(pb_path, BinaryMetadata(file_format="raw")) is None
    pb_inspected = registry.run_inspector("protocol", pb_path, mode="protobuf")
    assert pb_inspected["detected_kind"] == "protobuf"
    assert pb_inspected["protobuf"]["valid"] is True

    # 9. JsDeobf (.js)
    js_path = tmp_path / "bundle.js"
    js_path.write_text('const token = "\\x68\\x65\\x6c\\x6c\\x6f" + "_world";\n', encoding="utf-8")
    js_plugin = JsDeobfInspectorPlugin()
    assert js_plugin.can_handle(js_path, BinaryMetadata(file_format="raw")) is True
    assert js_plugin.triage(js_path, BinaryMetadata(file_format="raw")) is None
    js_inspected = registry.run_inspector("js_deobf", js_path, beautify=True)
    assert "hello_world" in js_inspected["deobfuscated_code"]

    # Sanity check direct instantiation of all 9 built-in classes
    all_plugins = [
        ManagedInspectorPlugin(),
        WinMalwareInspectorPlugin(),
        MachOMetaInspectorPlugin(),
        AppBundleInspectorPlugin(),
        AiArtifactInspectorPlugin(),
        KernelIrInspectorPlugin(),
        FirmwareInspectorPlugin(),
        ProtocolInspectorPlugin(),
        JsDeobfInspectorPlugin(),
    ]
    assert len({p.name for p in all_plugins}) == 9
    assert os.path.isfile(fw_path)
