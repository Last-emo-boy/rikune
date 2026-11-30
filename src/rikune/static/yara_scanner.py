"""YARA-X rule scanning with built-in and custom rule support."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yara_x

from rikune.core.models import YaraMatchHit


def _compile_rules(
    *,
    rule_source: str | None = None,
    rules_path: Path | None = None,
) -> yara_x.Rules:
    compiler = yara_x.Compiler()
    added = 0

    if rule_source:
        compiler.new_namespace("inline")
        compiler.add_source(rule_source)
        added += 1
    elif rules_path is not None:
        if rules_path.is_file():
            compiler.new_namespace(rules_path.stem)
            compiler.add_source(rules_path.read_text(encoding="utf-8", errors="replace"))
            added += 1
        elif rules_path.is_dir():
            for yar in sorted(rules_path.glob("*.yar")):
                src = yar.read_text(encoding="utf-8", errors="replace")
                try:
                    compiler.new_namespace(yar.stem)
                    compiler.add_source(src)
                    added += 1
                except yara_x.CompileError:
                    # Skip legacy rules incompatible with YARA-X strict syntax without breaking other rules.
                    continue

    if added == 0:
        raise ValueError("No valid YARA rules were loaded.")
    return compiler.build()


def scan_yara(
    sample_path: Path,
    *,
    rule_source: str | None = None,
    rules_path: Path | None = None,
) -> list[YaraMatchHit]:
    rules = _compile_rules(rule_source=rule_source, rules_path=rules_path)
    results = rules.scan(sample_path.read_bytes())

    hits: list[YaraMatchHit] = []
    for match in results.matching_rules:
        meta: dict[str, Any] = dict(match.metadata) if match.metadata else {}
        matched_strings: list[dict[str, Any]] = []
        for pat in match.patterns:
            for item in pat.matches[:16]:
                matched_strings.append(
                    {
                        "identifier": pat.identifier,
                        "offset": int(item.offset),
                        "length": int(item.length),
                    }
                )
        hits.append(
            YaraMatchHit(
                rule=match.identifier,
                namespace=match.namespace,
                tags=list(match.tags),
                metadata=meta,
                matched_strings=matched_strings,
            )
        )
    return hits
