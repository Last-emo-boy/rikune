"""Production-grade SARIF 2.1.0 and STIX 2.1 exporters for Rikune triage reports.

Zero external dependencies — pure Python standard library + Rikune Pydantic models.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from rikune.core.models import (
    AnnotationRecord,
    HeuristicFinding,
    SampleLineageNode,
    StaticTriageReport,
)

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
RIKUNE_INFO_URI = "https://github.com/Last-emo-boy/rikune"
DEFAULT_TOOL_VERSION = "2.8.0"

# Deterministic UUIDv5 namespace derived from Rikune's canonical repository URL.
_RIKUNE_STIX_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, RIKUNE_INFO_URI)

_SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "error": "error",
    "medium": "warning",
    "warning": "warning",
    "low": "note",
    "info": "note",
    "note": "note",
}

_SEVERITY_TO_SECURITY_SCORE: dict[str, str] = {
    "critical": "9.0",
    "high": "8.0",
    "error": "8.0",
    "medium": "5.0",
    "warning": "5.0",
    "low": "2.5",
    "info": "1.0",
    "note": "1.0",
}

_SEVERITY_SORT_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")


def _sarif_level(severity: str) -> str:
    return _SEVERITY_TO_SARIF_LEVEL.get(severity.strip().lower(), "note")


def _sarif_security_score(severity: str) -> str:
    return _SEVERITY_TO_SECURITY_SCORE.get(severity.strip().lower(), "1.0")


def _normalize_rule_id(kind: str) -> str:
    clean = kind.strip() or "finding"
    if clean.startswith("rikune/"):
        return clean
    return f"rikune/{clean}"


def _rule_display_name(rule_id: str) -> str:
    stem = rule_id.removeprefix("rikune/")
    parts = [p for p in _NON_ALNUM_RE.split(stem) if p]
    return "".join(p[:1].upper() + p[1:] for p in parts) or "RikuneFinding"


def _extract_int_field(mapping: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
    return None


def _build_sarif_location(
    uri: str,
    evidence: dict[str, Any],
    *,
    artifact_index: int = 0,
) -> dict[str, Any]:
    physical: dict[str, Any] = {
        "artifactLocation": {
            "uri": uri,
            "index": artifact_index,
        }
    }
    byte_offset = _extract_int_field(evidence, "offset", "raw_offset", "file_offset")
    byte_length = _extract_int_field(evidence, "size", "length", "byte_length")
    if byte_offset is not None:
        region: dict[str, Any] = {"byteOffset": byte_offset}
        if byte_length is not None and byte_length > 0:
            region["byteLength"] = byte_length
        physical["region"] = region

    location: dict[str, Any] = {"physicalLocation": physical}

    logical_locations: list[dict[str, Any]] = []
    section = evidence.get("section")
    if isinstance(section, str) and section.strip():
        logical_locations.append(
            {
                "name": section.strip(),
                "fullyQualifiedName": f"{uri}!{section.strip()}",
                "kind": "section",
            }
        )
    address = _extract_int_field(evidence, "address", "virtual_address", "va")
    if address is not None:
        addr_hex = hex(address)
        logical_locations.append(
            {
                "name": addr_hex,
                "fullyQualifiedName": f"{uri}@{addr_hex}",
                "kind": "address",
            }
        )
    if not logical_locations:
        logical_locations.append(
            {
                "name": uri,
                "fullyQualifiedName": uri,
                "kind": "binary",
            }
        )
    location["logicalLocations"] = logical_locations
    return location


def _result_fingerprint(sample_sha256: str, rule_id: str, summary: str, index: int) -> str:
    payload = f"{sample_sha256}:{rule_id}:{summary}:{index}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:32]


def _normalize_extra_finding(raw: dict[str, Any]) -> tuple[str, str, str, dict[str, Any]]:
    kind = str(raw.get("kind") or raw.get("rule_id") or raw.get("id") or "custom_finding").strip()
    severity = str(raw.get("severity") or raw.get("level") or "info").strip().lower()
    summary = str(raw.get("summary") or raw.get("message") or raw.get("description") or kind)
    evidence_raw = raw.get("evidence")
    evidence: dict[str, Any] = dict(evidence_raw) if isinstance(evidence_raw, dict) else {}
    for passthrough_key in ("offset", "address", "virtual_address", "section", "size"):
        if passthrough_key in raw and passthrough_key not in evidence:
            evidence[passthrough_key] = raw[passthrough_key]
    return kind, severity, summary, evidence


def export_sarif(
    triage: StaticTriageReport,
    *,
    annotations: list[AnnotationRecord] | None = None,
    extra_findings: list[dict[str, Any]] | None = None,
    tool_version: str = DEFAULT_TOOL_VERSION,
) -> str:
    """Export a ``StaticTriageReport`` to a GitHub Code Scanning compatible SARIF 2.1.0 JSON string."""
    sample = triage.sample
    meta = triage.metadata

    normalized_items: list[tuple[str, str, str, dict[str, Any]]] = [
        (f.kind, f.severity, f.summary, dict(f.evidence)) for f in triage.findings
    ]
    if extra_findings:
        for item in extra_findings:
            if isinstance(item, dict):
                normalized_items.append(_normalize_extra_finding(item))

    rules: list[dict[str, Any]] = []
    rule_index_by_id: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for idx, (kind, severity, summary, evidence) in enumerate(normalized_items):
        rule_id = _normalize_rule_id(kind)
        level = _sarif_level(severity)
        if rule_id not in rule_index_by_id:
            rule_index_by_id[rule_id] = len(rules)
            short_desc = f"Rikune heuristic rule '{kind}'"
            rules.append(
                {
                    "id": rule_id,
                    "name": _rule_display_name(rule_id),
                    "shortDescription": {"text": short_desc},
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "tags": ["security", "reverse-engineering", kind],
                        "security-severity": _sarif_security_score(severity),
                    },
                }
            )
        rule_idx = rule_index_by_id[rule_id]

        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rule_idx,
                "level": level,
                "message": {"text": summary},
                "locations": [_build_sarif_location(sample.filename, evidence, artifact_index=0)],
                "partialFingerprints": {
                    "primaryLocationLineHash": _result_fingerprint(
                        sample.sha256, rule_id, summary, idx
                    )
                },
                "properties": {
                    "severity": severity,
                    "evidence": evidence,
                    "sample_sha256": sample.sha256,
                },
            }
        )

    verified_annotations: list[dict[str, Any]] = []
    if annotations:
        for ann in annotations:
            if ann.verified:
                entry = ann.model_dump()
                entry["address_hex"] = hex(ann.address)
                verified_annotations.append(entry)

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Rikune",
                        "version": tool_version,
                        "informationUri": RIKUNE_INFO_URI,
                        "rules": rules,
                    }
                },
                "artifacts": [
                    {
                        "location": {"uri": sample.filename},
                        "hashes": {"sha-256": sample.sha256},
                        "length": sample.size,
                    }
                ],
                "results": results,
                "properties": {
                    "sample_sha256": sample.sha256,
                    "file_format": meta.file_format,
                    "arch": meta.arch,
                    "bits": meta.bits,
                    "overall_entropy": round(triage.overall_entropy, 4),
                    "verified_annotations": verified_annotations,
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# STIX 2.1 Threat Intelligence Bundle Exporter
# ---------------------------------------------------------------------------


def _stix_id(stix_type: str, seed: str) -> str:
    uid = uuid.uuid5(_RIKUNE_STIX_NAMESPACE, f"{stix_type}:{seed}")
    return f"{stix_type}--{uid}"


def _stix_timestamp(iso_value: str | None) -> str:
    if iso_value:
        try:
            dt = datetime.fromisoformat(iso_value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            utc_dt = dt.astimezone(UTC)
            return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc_dt.microsecond // 1000:03d}Z"
        except ValueError:
            pass
    return "1970-01-01T00:00:00.000Z"


def _sorted_findings(findings: list[HeuristicFinding]) -> list[HeuristicFinding]:
    return sorted(
        findings,
        key=lambda f: (_SEVERITY_SORT_RANK.get(f.severity.lower(), 99), f.kind, f.summary),
    )


def _indicator_types_for_findings(findings: list[HeuristicFinding]) -> list[str]:
    severities = {f.severity.lower() for f in findings}
    if "high" in severities or "critical" in severities:
        return ["malicious-activity"]
    if "medium" in severities:
        return ["anomalous-activity"]
    return ["benign"]


def _format_lineage_summary(node: SampleLineageNode, depth: int = 0) -> list[str]:
    indent = "  " * depth
    note = f" ({node.derivation_note})" if node.derivation_note else ""
    lines = [
        f"{indent}- {node.filename} [{node.sha256[:12]}] ({node.file_format}, {node.size} bytes){note}"
    ]
    for child in node.children:
        lines.extend(_format_lineage_summary(child, depth + 1))
    return lines


def _collect_lineage_objects(
    root: SampleLineageNode,
    *,
    primary_sha256: str,
    primary_file_id: str,
    identity_id: str,
    timestamp: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Emit additional STIX ``file`` SCOs and ``derived-from`` relationships for lineage nodes."""
    file_objects: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []
    seen_files: set[str] = {primary_sha256}
    seen_edges: set[tuple[str, str]] = set()

    def _file_id_for(sha: str) -> str:
        if sha == primary_sha256:
            return primary_file_id
        return _stix_id("file", sha)

    def _walk(node: SampleLineageNode) -> None:
        if node.sha256 not in seen_files:
            seen_files.add(node.sha256)
            file_objects.append(
                {
                    "type": "file",
                    "spec_version": "2.1",
                    "id": _file_id_for(node.sha256),
                    "hashes": {"SHA-256": node.sha256},
                    "name": node.filename,
                    "size": node.size,
                    "x_rikune_format": node.file_format,
                }
            )
        parent_id = _file_id_for(node.sha256)
        for child in node.children:
            _walk(child)
            edge = (child.sha256, node.sha256)
            if edge not in seen_edges:
                seen_edges.add(edge)
                child_id = _file_id_for(child.sha256)
                rel: dict[str, Any] = {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": _stix_id("relationship", f"derived-from:{child.sha256}:{node.sha256}"),
                    "created_by_ref": identity_id,
                    "created": timestamp,
                    "modified": timestamp,
                    "relationship_type": "derived-from",
                    "source_ref": child_id,
                    "target_ref": parent_id,
                }
                if child.derivation_note:
                    rel["description"] = child.derivation_note
                relationships.append(rel)

    _walk(root)
    return file_objects, relationships


def export_stix(
    triage: StaticTriageReport,
    *,
    annotations: list[AnnotationRecord] | None = None,
    yara_source: str | None = None,
    lineage: SampleLineageNode | None = None,
) -> str:
    """Export a ``StaticTriageReport`` to a deterministic STIX 2.1 Threat Intelligence JSON bundle."""
    sample = triage.sample
    meta = triage.metadata
    sha256 = sample.sha256
    timestamp = _stix_timestamp(sample.created_at)

    bundle_id = _stix_id("bundle", sha256)
    identity_id = _stix_id("identity", f"rikune:{sha256}")
    file_id = _stix_id("file", sha256)
    hash_indicator_id = _stix_id("indicator", f"sha256:{sha256}")
    hash_rel_id = _stix_id("relationship", f"based-on:sha256:{sha256}")
    note_id = _stix_id("note", sha256)

    identity_obj: dict[str, Any] = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": timestamp,
        "modified": timestamp,
        "name": "Rikune Reverse-Engineering Engine",
        "identity_class": "system",
        "description": "Universal cross-platform reverse-engineering & binary analysis engine.",
    }

    file_obj: dict[str, Any] = {
        "type": "file",
        "spec_version": "2.1",
        "id": file_id,
        "hashes": {"SHA-256": sha256},
        "name": sample.filename,
        "size": sample.size,
        "x_rikune_format": meta.file_format,
        "x_rikune_arch": meta.arch,
        "x_rikune_entropy": round(triage.overall_entropy, 4),
    }

    sorted_findings = _sorted_findings(triage.findings)
    indicator_types = _indicator_types_for_findings(sorted_findings)

    hash_indicator_obj: dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": hash_indicator_id,
        "created_by_ref": identity_id,
        "created": timestamp,
        "modified": timestamp,
        "name": f"SHA-256 indicator for {sample.filename}",
        "description": (
            f"Static triage file hash indicator for {sample.filename} "
            f"({meta.file_format}/{meta.arch}, {len(sorted_findings)} finding(s))."
        ),
        "indicator_types": indicator_types,
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "pattern": f"[file:hashes.'SHA-256' = '{sha256}']",
        "valid_from": timestamp,
    }

    hash_rel_obj: dict[str, Any] = {
        "type": "relationship",
        "spec_version": "2.1",
        "id": hash_rel_id,
        "created_by_ref": identity_id,
        "created": timestamp,
        "modified": timestamp,
        "relationship_type": "based-on",
        "source_ref": hash_indicator_id,
        "target_ref": file_id,
    }

    objects: list[dict[str, Any]] = [
        identity_obj,
        file_obj,
        hash_indicator_obj,
        hash_rel_obj,
    ]

    if yara_source and yara_source.strip():
        yara_indicator_id = _stix_id("indicator", f"yara:{sha256}")
        yara_rel_id = _stix_id("relationship", f"based-on:yara:{sha256}")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": yara_indicator_id,
                "created_by_ref": identity_id,
                "created": timestamp,
                "modified": timestamp,
                "name": f"YARA detection rule for {sample.filename}",
                "description": f"Defensive YARA rule generated for {sample.filename} ({sha256[:12]}).",
                "indicator_types": indicator_types,
                "pattern_type": "yara",
                "pattern": yara_source,
                "valid_from": timestamp,
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": yara_rel_id,
                "created_by_ref": identity_id,
                "created": timestamp,
                "modified": timestamp,
                "relationship_type": "based-on",
                "source_ref": yara_indicator_id,
                "target_ref": file_id,
            }
        )

    note_lines: list[str] = [
        f"Sample: {sample.filename} (SHA-256: {sha256})",
        f"Format: {meta.file_format} | Arch: {meta.arch} ({meta.bits}-bit) | "
        f"Size: {sample.size} bytes | Entropy: {triage.overall_entropy:.4f}",
        "",
        "Findings (severity-sorted):",
    ]
    if sorted_findings:
        for finding in sorted_findings:
            note_lines.append(
                f"- [{finding.severity.upper()}] ({finding.kind}) {finding.summary}"
            )
    else:
        note_lines.append("- None")

    verified_anns = [a for a in (annotations or []) if a.verified]
    if verified_anns:
        note_lines.append("")
        note_lines.append("Verified Annotations:")
        for ann in sorted(verified_anns, key=lambda a: (a.address, a.kind, a.id)):
            note_lines.append(
                f"- [VERIFIED] {hex(ann.address)} ({ann.kind}, source={ann.source}): {ann.value}"
            )

    if lineage is not None:
        lineage_files, lineage_rels = _collect_lineage_objects(
            lineage,
            primary_sha256=sha256,
            primary_file_id=file_id,
            identity_id=identity_id,
            timestamp=timestamp,
        )
        objects.extend(lineage_files)
        objects.extend(lineage_rels)
        note_lines.append("")
        note_lines.append("Sample Lineage:")
        note_lines.extend(_format_lineage_summary(lineage))

    note_obj: dict[str, Any] = {
        "type": "note",
        "spec_version": "2.1",
        "id": note_id,
        "created_by_ref": identity_id,
        "created": timestamp,
        "modified": timestamp,
        "abstract": f"Rikune triage summary for {sample.filename}",
        "content": "\n".join(note_lines),
        "object_refs": [file_id],
    }
    objects.append(note_obj)

    bundle: dict[str, Any] = {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }
    return json.dumps(bundle, indent=2, ensure_ascii=False)


__all__ = [
    "DEFAULT_TOOL_VERSION",
    "RIKUNE_INFO_URI",
    "SARIF_SCHEMA_URL",
    "SARIF_VERSION",
    "export_sarif",
    "export_stix",
]
