"""Live symbol & verified-value overlay applied onto function listings and decompiled code."""

from __future__ import annotations

import re

from rikune.core.models import AnnotationRecord, DecompileResult, FunctionInfo


def _alias_variants(addr: int, raw_name: str | None = None) -> list[str]:
    hex_plain = f"{addr:x}"
    variants = [
        f"sub_{hex_plain}",
        f"FUN_{hex_plain}",
        f"FUN_{addr:08x}",
        f"fcn.{hex_plain}",
        f"fcn.{addr:08x}",
    ]
    if raw_name:
        variants.append(raw_name)
        for prefix in ("sym._", "sym.", "fcn."):
            if raw_name.startswith(prefix):
                variants.append(raw_name[len(prefix) :])
    return list(dict.fromkeys(v for v in variants if v))


def apply_overlay_to_functions(
    functions: list[FunctionInfo],
    annotations: list[AnnotationRecord],
) -> list[FunctionInfo]:
    """Attach display_name and tags from persisted annotations onto a function list."""
    by_addr: dict[int, list[AnnotationRecord]] = {}
    for ann in annotations:
        by_addr.setdefault(ann.address, []).append(ann)

    enriched: list[FunctionInfo] = []
    for fn in functions:
        anns = by_addr.get(fn.address, [])
        if not anns:
            enriched.append(fn)
            continue

        display_name = fn.display_name
        tags = list(fn.tags)
        for ann in anns:
            if ann.kind == "rename":
                display_name = ann.value
            elif ann.kind == "tag" and ann.value not in tags:
                tags.append(ann.value)
        enriched.append(fn.model_copy(update={"display_name": display_name, "tags": tags}))
    return enriched


def apply_overlay_to_decompile(
    result: DecompileResult,
    annotations: list[AnnotationRecord],
    *,
    known_functions: list[FunctionInfo] | None = None,
) -> DecompileResult:
    """Inject renames, comments, tags, and verified decoded values into decompiled output."""
    if not annotations:
        return result

    addr_to_raw_name: dict[int, str] = {}
    if known_functions:
        for f in known_functions:
            addr_to_raw_name[f.address] = f.name
    addr_to_raw_name.setdefault(result.address, result.name)

    renames: dict[int, AnnotationRecord] = {}
    for ann in annotations:
        if ann.kind == "rename":
            renames[ann.address] = ann

    code = result.pseudocode
    applied: list[AnnotationRecord] = []

    # 1. Replace renamed symbol references inside pseudocode using word-boundary safe matching.
    for addr, ann in renames.items():
        raw_name = addr_to_raw_name.get(addr)
        replaced = False
        for variant in _alias_variants(addr, raw_name):
            if variant == ann.value:
                continue
            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(variant)}(?![A-Za-z0-9_])")
            new_code, count = pattern.subn(f"{ann.value} /* 0x{addr:x} */", code)
            if count > 0:
                code = new_code
                replaced = True
        if replaced or addr == result.address:
            applied.append(ann)

    # 2. Prepend structured header banner for annotations directly targeting this function.
    direct = [ann for ann in annotations if ann.address == result.address]
    header_lines: list[str] = []
    display_name = renames[result.address].value if result.address in renames else result.display_name

    for ann in direct:
        badge = "[VERIFIED] " if ann.verified else ""
        if ann.kind == "comment":
            header_lines.append(f"// {badge}NOTE ({ann.source}): {ann.value}")
            applied.append(ann)
        elif ann.kind == "decoded_value":
            header_lines.append(f"// {badge}DECODED ({ann.source}): {ann.value}")
            applied.append(ann)
        elif ann.kind == "tag":
            header_lines.append(f"// {badge}TAG: {ann.value}")
            applied.append(ann)
        elif ann.kind == "type":
            type_lines = ann.value.splitlines() or [""]
            header_lines.append(f"// {badge}TYPE ({ann.source}): {type_lines[0]}")
            for cont in type_lines[1:]:
                header_lines.append(f"//   {cont}")
            applied.append(ann)

    if header_lines:
        code = "\n".join(header_lines) + "\n" + code

    # Deduplicate applied records by ID.
    unique_applied = list({a.id: a for a in applied}.values())
    return result.model_copy(
        update={
            "display_name": display_name,
            "pseudocode": code,
            "applied_annotations": unique_applied,
        }
    )
