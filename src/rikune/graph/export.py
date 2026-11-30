"""Dependency-free exporters for verified reverse-engineering knowledge.

Supports IDAPython, Ghidra Python/Jython, Rizin command scripts, Markdown reports,
and structured JSON reports.
All identifiers and string payloads are strictly sanitized so adversarial binary
strings or comments can never cause code/command injection or syntax errors.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Literal

from rikune.core.models import (
    AnnotationRecord,
    SampleLineageNode,
    SampleRecord,
    StaticTriageReport,
)

ExportFormat = Literal["ida", "ghidra", "rizin", "markdown", "json"]

_NON_IDENT_RE = re.compile(r"[^A-Za-z0-9_]+")
_LINE_BREAK_RE = re.compile(r"[\r\n\x00-\x1f\x7f\x85\u2028\u2029]+")
_TYPE_DECL_RE = re.compile(r"^(?:struct|typedef|enum|union)\s+")
_MAX_IDENT_LEN = 128


def _is_type_decl(value: str) -> bool:
    """Return True if a type annotation is a C struct/typedef/enum/union declaration."""
    return _TYPE_DECL_RE.match(value.lstrip()) is not None


def _format_addr(address: int) -> str:
    """Format an address as an unsigned hexadecimal literal."""
    if address < 0:
        return f"0x{address & 0xFFFFFFFFFFFFFFFF:x}"
    return f"0x{address:x}"


def _sanitize_comment_line(text: str) -> str:
    """Flatten arbitrary text into a single safe comment line with no line breaks or NULs."""
    return _LINE_BREAK_RE.sub(" ", text).strip()


def _sanitize_identifier(name: str, address: int) -> str:
    """Sanitize a symbol/function name into a safe ASCII identifier [A-Za-z_][A-Za-z0-9_]*."""
    stripped = name.strip()
    preserve_leading_underscore = stripped.startswith("_")
    cleaned = _NON_IDENT_RE.sub("_", stripped).strip("_")
    if not cleaned:
        return f"sub_{address & 0xFFFFFFFFFFFFFFFF:x}" if address < 0 else f"sub_{address:x}"
    if preserve_leading_underscore or cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    return cleaned[:_MAX_IDENT_LEN]


def _py_str_literal(text: str) -> str:
    """Encode arbitrary text as an ASCII-safe double-quoted Python string literal."""
    if all(ord(ch) < 0x10000 for ch in text):
        return json.dumps(text, ensure_ascii=True)
    parts: list[str] = ['"']
    for ch in text:
        code = ord(ch)
        if code >= 0x10000:
            parts.append(f"\\U{code:08x}")
        else:
            parts.append(json.dumps(ch, ensure_ascii=True)[1:-1])
    parts.append('"')
    return "".join(parts)


def _format_type_note(ann: AnnotationRecord) -> str:
    """Format a type annotation into a [TYPE]-prefixed comment line."""
    badge = " [VERIFIED]" if ann.verified else ""
    source = _sanitize_comment_line(ann.source) or "analyst"
    return f"[TYPE]{badge} ({source}): {ann.value}"


def _format_annotation_note(ann: AnnotationRecord) -> str:
    """Format a non-rename annotation into a structured comment line."""
    if ann.kind == "type":
        return _format_type_note(ann)
    badge = "[VERIFIED] " if ann.verified else ""
    source = _sanitize_comment_line(ann.source) or "analyst"
    if ann.kind == "decoded_value":
        return f"{badge}DECODED ({source}): {ann.value}"
    if ann.kind == "tag":
        return f"{badge}TAG: {ann.value}"
    return f"{badge}NOTE ({source}): {ann.value}"


def _group_annotations_by_address(
    annotations: list[AnnotationRecord],
) -> list[tuple[int, AnnotationRecord | None, list[AnnotationRecord], list[str]]]:
    """Group annotations by ascending address into (address, latest_rename, types, comment_lines)."""
    renames: dict[int, AnnotationRecord] = {}
    type_anns: dict[int, list[AnnotationRecord]] = {}
    comments: dict[int, list[str]] = {}
    addresses: set[int] = set()

    for ann in annotations:
        addresses.add(ann.address)
        if ann.kind == "rename":
            renames[ann.address] = ann
        elif ann.kind == "type":
            type_anns.setdefault(ann.address, []).append(ann)
        else:
            comments.setdefault(ann.address, []).append(_format_annotation_note(ann))

    grouped: list[tuple[int, AnnotationRecord | None, list[AnnotationRecord], list[str]]] = []
    for addr in sorted(addresses):
        grouped.append((addr, renames.get(addr), type_anns.get(addr, []), comments.get(addr, [])))
    return grouped


def _script_header_lines(tool_name: str, sample: SampleRecord) -> list[str]:
    filename = _sanitize_comment_line(sample.filename)
    sha256 = _sanitize_comment_line(sample.sha256)
    file_format = _sanitize_comment_line(sample.file_format)
    arch = _sanitize_comment_line(sample.arch)
    endianness = _sanitize_comment_line(sample.endianness)
    return [
        f"# Rikune verified reverse-engineering export ({tool_name})",
        f"# Sample: {filename}",
        f"# SHA256: {sha256}",
        f"# Format: {file_format} ({arch}, {sample.bits}-bit, {endianness}-endian)",
    ]


def export_ida_python(
    sample: SampleRecord,
    annotations: list[AnnotationRecord],
) -> str:
    """Generate a self-contained IDAPython script applying renames, types, and comments."""
    lines = _script_header_lines("IDAPython", sample)
    lines.extend(
        [
            "",
            "import ida_name, ida_bytes, idc",
            "",
            "",
            "def apply_rikune_annotations():",
        ]
    )

    grouped = _group_annotations_by_address(annotations)
    if not grouped:
        lines.append("    pass")
    else:
        for addr, rename_ann, type_anns, comment_lines in grouped:
            addr_lit = _format_addr(addr)
            lines.append(f"    # {addr_lit}")
            if rename_ann is not None:
                safe_name = _sanitize_identifier(rename_ann.value, addr)
                verified_suffix = "  # [VERIFIED]" if rename_ann.verified else ""
                lines.append(
                    f"    ida_name.set_name({addr_lit}, {_py_str_literal(safe_name)}, ida_name.SN_NOWARN){verified_suffix}"
                )
            if type_anns:
                decls = [t for t in type_anns if _is_type_decl(t.value)]
                protos = [t for t in type_anns if not _is_type_decl(t.value)]
                for t_ann in decls:
                    verified_suffix = "  # [VERIFIED]" if t_ann.verified else ""
                    lines.append(
                        f"    idc.parse_decls({_py_str_literal(t_ann.value)}, 0){verified_suffix}"
                    )
                for t_ann in protos:
                    verified_suffix = "  # [VERIFIED]" if t_ann.verified else ""
                    lines.append(
                        f"    idc.SetType({addr_lit}, {_py_str_literal(t_ann.value)}){verified_suffix}"
                    )
            if comment_lines:
                combined = "\n".join(comment_lines)
                lines.append(f"    idc.set_cmt({addr_lit}, {_py_str_literal(combined)}, 1)")

    lines.extend(
        [
            "",
            "",
            'if __name__ == "__main__":',
            "    apply_rikune_annotations()",
            "",
        ]
    )
    return "\n".join(lines)


def export_ghidra_script(
    sample: SampleRecord,
    annotations: list[AnnotationRecord],
) -> str:
    """Generate a self-contained Ghidra Python/Jython script applying renames, types, and comments."""
    lines = _script_header_lines("Ghidra", sample)
    lines.insert(1, "# @category Rikune")
    lines.extend(
        [
            "",
            "from ghidra.program.model.symbol import SourceType",
            "",
            "",
            "def _rename_symbol(addr, name):",
            "    fn = getFunctionAt(addr)",
            "    if fn is not None:",
            "        fn.setName(name, SourceType.USER_DEFINED)",
            "    else:",
            "        createLabel(addr, name, True, SourceType.USER_DEFINED)",
            "",
            "",
            "def _set_comment(addr, text):",
            "    if getFunctionAt(addr) is not None:",
            "        setPlateComment(addr, text)",
            "    else:",
            "        setEOLComment(addr, text)",
            "",
            "",
            "def apply_rikune_annotations():",
        ]
    )

    grouped = _group_annotations_by_address(annotations)
    if not grouped:
        lines.append("    pass")
    else:
        for addr, rename_ann, type_anns, comment_lines in grouped:
            addr_lit = _format_addr(addr)
            lines.append(f"    # {addr_lit}")
            if rename_ann is not None:
                safe_name = _sanitize_identifier(rename_ann.value, addr)
                verified_suffix = "  # [VERIFIED]" if rename_ann.verified else ""
                lines.append(
                    f"    _rename_symbol(toAddr({addr_lit}), {_py_str_literal(safe_name)}){verified_suffix}"
                )
            if type_anns:
                combined = "\n".join([*(_format_type_note(t) for t in type_anns), *comment_lines])
                lines.append(
                    f"    setPlateComment(toAddr({addr_lit}), {_py_str_literal(combined)})"
                )
            elif comment_lines:
                combined = "\n".join(comment_lines)
                lines.append(
                    f"    _set_comment(toAddr({addr_lit}), {_py_str_literal(combined)})"
                )

    lines.extend(
        [
            "",
            "",
            'if __name__ == "__main__":',
            "    apply_rikune_annotations()",
            "",
        ]
    )
    return "\n".join(lines)


def export_rizin_script(
    sample: SampleRecord,
    annotations: list[AnnotationRecord],
) -> str:
    """Generate a safe Rizin (.rz) command script using sanitized names and base64 comments."""
    lines = _script_header_lines("Rizin", sample)
    lines.append("")

    grouped = _group_annotations_by_address(annotations)
    if not grouped:
        lines.append("# No annotations to apply.")
    else:
        for addr, rename_ann, type_anns, comment_lines in grouped:
            addr_lit = _format_addr(addr)
            if rename_ann is not None:
                safe_name = _sanitize_identifier(rename_ann.value, addr)
                lines.append(f"afn {safe_name} {addr_lit}")
            all_comments = [*(_format_type_note(t) for t in type_anns), *comment_lines]
            if all_comments:
                combined = "\n".join(all_comments)
                encoded = base64.b64encode(combined.encode("utf-8")).decode("ascii")
                lines.append(f"CCu base64:{encoded} @ {addr_lit}")

    lines.append("")
    return "\n".join(lines)


def _escape_md_cell(text: str) -> str:
    """Escape text for safe inclusion inside a Markdown table cell."""
    escaped = text.replace("|", "\\|")
    escaped = escaped.replace("\r\n", "<br>").replace("\r", "<br>").replace("\n", "<br>")
    return escaped


def _escape_md_inline(text: str) -> str:
    """Flatten text for safe inline Markdown usage."""
    return _LINE_BREAK_RE.sub(" ", text).strip()


def _escape_md_code(text: str) -> str:
    """Wrap text in an inline Markdown code span, handling embedded backticks safely."""
    flat = _escape_md_inline(text)
    max_run = 0
    current = 0
    for ch in flat:
        if ch == "`":
            current += 1
            if current > max_run:
                max_run = current
        else:
            current = 0
    fence = "`" * (max_run + 1)
    if flat.startswith("`") or flat.endswith("`"):
        return f"{fence} {flat} {fence}"
    return f"{fence}{flat}{fence}"


def _render_lineage_tree(node: SampleLineageNode, depth: int = 0) -> list[str]:
    indent = "  " * depth
    short_sha = _escape_md_inline(node.sha256)[:12]
    entry = (
        f"{indent}- {_escape_md_code(node.filename)} "
        f"({_escape_md_inline(node.file_format)}, {node.size} bytes, {_escape_md_code(short_sha)})"
    )
    if node.derivation_note:
        entry += f" — {_escape_md_inline(node.derivation_note)}"
    lines = [entry]
    for child in node.children:
        lines.extend(_render_lineage_tree(child, depth + 1))
    return lines


def export_markdown_report(
    sample: SampleRecord,
    annotations: list[AnnotationRecord],
    *,
    lineage: SampleLineageNode | None = None,
    triage: StaticTriageReport | None = None,
) -> str:
    """Generate a structured Markdown reverse-engineering report."""
    lines: list[str] = [
        f"# Reverse Engineering Report: {_escape_md_inline(sample.filename)}",
        "",
        "## Sample Metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Filename | {_escape_md_cell(_escape_md_code(sample.filename))} |",
        f"| SHA256 | {_escape_md_cell(_escape_md_code(sample.sha256))} |",
        f"| Format | {_escape_md_cell(_escape_md_inline(sample.file_format))} |",
        f"| Architecture | {_escape_md_cell(f'{_escape_md_inline(sample.arch)} ({sample.bits}-bit, {_escape_md_inline(sample.endianness)}-endian)')} |",
        f"| Size | {sample.size} bytes |",
    ]
    if sample.parent_sha256:
        lines.append(
            f"| Parent SHA256 | {_escape_md_cell(_escape_md_code(sample.parent_sha256))} |"
        )
    if sample.derivation_note:
        lines.append(
            f"| Derivation | {_escape_md_cell(_escape_md_inline(sample.derivation_note))} |"
        )

    if triage is not None:
        meta = triage.metadata
        lines.extend(
            [
                "",
                "## Static Triage Summary",
                "",
                f"- **Overall Entropy:** `{triage.overall_entropy:.2f}`",
                (
                    f"- **Entry Point:** `{_format_addr(meta.entry_point)}` | "
                    f"**Image Base:** `{_format_addr(meta.image_base)}`"
                ),
                (
                    f"- **Hardening:** PIE={'yes' if meta.is_pie else 'no'}, "
                    f"NX={'yes' if meta.is_nx else 'no'}, "
                    f"Canary={'yes' if meta.has_canary else 'no'}, "
                    f"Stripped={'yes' if meta.is_stripped else 'no'}"
                ),
            ]
        )
        if meta.compiler_hints:
            hints = ", ".join(_escape_md_inline(h) for h in meta.compiler_hints)
            lines.append(f"- **Compiler Hints:** {hints}")

        if triage.suspicious_imports:
            lines.extend(["", "### Suspicious Imports", ""])
            for category in sorted(triage.suspicious_imports):
                apis = ", ".join(
                    _escape_md_code(api) for api in triage.suspicious_imports[category]
                )
                lines.append(f"- **{_escape_md_inline(category)}:** {apis}")

        if triage.findings:
            lines.extend(
                [
                    "",
                    "### Heuristic Findings",
                    "",
                    "| Severity | Kind | Summary |",
                    "| --- | --- | --- |",
                ]
            )
            for finding in triage.findings:
                lines.append(
                    f"| `{finding.severity.upper()}` "
                    f"| {_escape_md_cell(_escape_md_inline(finding.kind))} "
                    f"| {_escape_md_cell(finding.summary)} |"
                )

    if lineage is not None:
        lines.extend(["", "## Sample Lineage", ""])
        lines.extend(_render_lineage_tree(lineage))

    symbol_anns = sorted(
        (ann for ann in annotations if ann.kind in ("rename", "decoded_value")),
        key=lambda a: (a.address, a.kind, a.id),
    )
    type_anns = sorted(
        (ann for ann in annotations if ann.kind == "type"),
        key=lambda a: (a.address, a.id),
    )
    tag_anns = sorted(
        (ann for ann in annotations if ann.kind == "tag"),
        key=lambda a: (a.address, a.value, a.id),
    )
    note_anns = sorted(
        (ann for ann in annotations if ann.kind == "comment"),
        key=lambda a: (a.address, a.id),
    )

    lines.extend(["", "## Verified Renames & Decoded Values", ""])
    if not symbol_anns:
        lines.append("_No renames or decoded values recorded._")
    else:
        lines.extend(
            [
                "| Address | Kind | Value | Status | Source |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for ann in symbol_anns:
            status = "`[VERIFIED]`" if ann.verified else "unverified"
            lines.append(
                f"| `{_format_addr(ann.address)}` "
                f"| `{ann.kind}` "
                f"| {_escape_md_cell(ann.value)} "
                f"| {status} "
                f"| {_escape_md_cell(_escape_md_inline(ann.source))} |"
            )

    if type_anns:
        lines.extend(
            [
                "",
                "### Types & Function Signatures",
                "",
                "| Address | Definition | Status | Source |",
                "| --- | --- | --- | --- |",
            ]
        )
        for ann in type_anns:
            status = "`[VERIFIED]`" if ann.verified else "unverified"
            lines.append(
                f"| `{_format_addr(ann.address)}` "
                f"| {_escape_md_cell(_escape_md_code(ann.value))} "
                f"| {status} "
                f"| {_escape_md_cell(_escape_md_inline(ann.source))} |"
            )

    if tag_anns:
        lines.extend(["", "## Tags", ""])
        tags_by_addr: dict[int, list[str]] = {}
        for ann in tag_anns:
            label = _escape_md_code(ann.value)
            if ann.verified:
                label += " `[VERIFIED]`"
            tags_by_addr.setdefault(ann.address, []).append(label)
        for addr in sorted(tags_by_addr):
            lines.append(f"- `{_format_addr(addr)}`: {', '.join(tags_by_addr[addr])}")

    lines.extend(["", "## Analyst Notes", ""])
    if not note_anns:
        lines.append("_No analyst notes recorded._")
    else:
        for ann in note_anns:
            badge = "`[VERIFIED]` " if ann.verified else ""
            source = _escape_md_inline(ann.source) or "analyst"
            body = _escape_md_cell(ann.value)
            lines.append(f"- **`{_format_addr(ann.address)}`** {badge}({source}): {body}")

    lines.append("")
    return "\n".join(lines)


def export_json_report(
    sample: SampleRecord,
    annotations: list[AnnotationRecord],
    *,
    lineage: SampleLineageNode | None = None,
    triage: StaticTriageReport | None = None,
) -> str:
    """Generate a structured JSON reverse-engineering report."""
    ordered_anns = sorted(annotations, key=lambda a: (a.address, a.kind, a.id))
    payload: dict[str, Any] = {
        "schema_version": 1,
        "sample": sample.model_dump(mode="json"),
        "annotations": [
            {
                **ann.model_dump(mode="json"),
                "address_hex": _format_addr(ann.address),
            }
            for ann in ordered_anns
        ],
        "lineage": lineage.model_dump(mode="json") if lineage is not None else None,
        "triage": triage.model_dump(mode="json") if triage is not None else None,
    }
    return json.dumps(payload, indent=2) + "\n"


def export_annotations(
    fmt: ExportFormat,
    sample: SampleRecord,
    annotations: list[AnnotationRecord],
    *,
    lineage: SampleLineageNode | None = None,
    triage: StaticTriageReport | None = None,
) -> str:
    """Dispatch annotation export to IDA, Ghidra, Rizin, Markdown, or JSON format."""
    if fmt == "ida":
        return export_ida_python(sample, annotations)
    if fmt == "ghidra":
        return export_ghidra_script(sample, annotations)
    if fmt == "rizin":
        return export_rizin_script(sample, annotations)
    if fmt == "markdown":
        return export_markdown_report(sample, annotations, lineage=lineage, triage=triage)
    if fmt == "json":
        return export_json_report(sample, annotations, lineage=lineage, triage=triage)
    raise ValueError(f"Unsupported export format: {fmt!r}")
