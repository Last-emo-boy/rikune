"""Fast ASCII and UTF-16LE string extraction with section mapping and filtering."""

from __future__ import annotations

import re
from pathlib import Path

from rikune.core.models import BinaryMetadata, StringHit


def _section_for_offset(offset: int, metadata: BinaryMetadata | None) -> str | None:
    if metadata is None:
        return None
    for sec in metadata.sections:
        if sec.raw_offset <= offset < sec.raw_offset + sec.raw_size:
            return sec.name
    return None


def extract_strings(
    path: Path,
    *,
    metadata: BinaryMetadata | None = None,
    min_length: int = 4,
    query: str | None = None,
    regex: bool = False,
    offset: int = 0,
    limit: int = 100,
) -> list[StringHit]:
    data = path.read_bytes()
    min_len = max(2, min_length)

    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)

    matcher: re.Pattern[str] | None = None
    needle_lower = query.lower() if query and not regex else None
    if query and regex:
        matcher = re.compile(query, re.IGNORECASE)

    def _matches(text: str) -> bool:
        if matcher is not None:
            return bool(matcher.search(text))
        if needle_lower is not None:
            return needle_lower in text.lower()
        return True

    hits: list[StringHit] = []
    for m in ascii_re.finditer(data):
        val = m.group().decode("ascii", errors="ignore")
        if _matches(val):
            hits.append(
                StringHit(
                    offset=m.start(),
                    encoding="ascii",
                    value=val,
                    section=_section_for_offset(m.start(), metadata),
                )
            )

    for m in utf16_re.finditer(data):
        val = m.group().decode("utf-16le", errors="ignore")
        if _matches(val):
            hits.append(
                StringHit(
                    offset=m.start(),
                    encoding="utf-16le",
                    value=val,
                    section=_section_for_offset(m.start(), metadata),
                )
            )

    hits.sort(key=lambda h: h.offset)
    start = max(0, offset)
    return hits[start : start + max(1, limit)]
