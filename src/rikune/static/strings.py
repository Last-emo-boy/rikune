"""Fast ASCII and UTF-16LE string extraction with section mapping and filtering."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from rikune.core.models import BinaryMetadata, SectionInfo, StringHit


def _section_for_offset(offset: int, sections: list[SectionInfo]) -> SectionInfo | None:
    for sec in sections:
        if sec.raw_offset <= offset < sec.raw_offset + sec.raw_size:
            return sec
    return None


def extract_strings(
    path: Path,
    *,
    metadata: BinaryMetadata | None = None,
    min_length: int = 4,
    query: str | None = None,
    regex: bool = False,
    section: str | None = None,
    exclude_executable: bool = False,
    offset: int = 0,
    limit: int = 100,
    max_string_length: int = 512,
) -> list[StringHit]:
    data = path.read_bytes()
    min_len = max(2, min_length)

    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)

    matcher: re.Pattern[str] | None = None
    needle_lower = query.lower() if query and not regex else None
    if query and regex:
        matcher = re.compile(query, re.IGNORECASE)

    section_filter = section.lower().strip() if section else None
    sections = [s for s in metadata.sections if s.raw_size > 0] if metadata is not None else []

    def _matches(text: str) -> bool:
        if matcher is not None:
            return bool(matcher.search(text))
        if needle_lower is not None:
            return needle_lower in text.lower()
        return True

    def _truncate(text: str) -> str:
        if max_string_length > 0 and len(text) > max_string_length:
            return f"{text[:max_string_length]}... [truncated {len(text) - max_string_length} chars]"
        return text

    def _matches_section(sec: SectionInfo | None) -> bool:
        if section_filter is None:
            return True
        if sec is None:
            return False
        sec_lower = sec.name.lower()
        if sec_lower == section_filter:
            return True
        # Allow matching Mach-O short section suffix (e.g., "__cstring" matches "__TEXT.__cstring").
        return "." in sec_lower and sec_lower.rsplit(".", 1)[-1] == section_filter

    def _build_hit(
        file_offset: int,
        encoding: Literal["ascii", "utf-16le"],
        val: str,
    ) -> StringHit | None:
        sec = _section_for_offset(file_offset, sections) if sections else None
        if not _matches_section(sec):
            return None
        if exclude_executable and sec is not None and "x" in sec.permissions.lower():
            return None
        vaddr = (
            sec.virtual_address + (file_offset - sec.raw_offset)
            if sec is not None and sec.virtual_address
            else None
        )
        return StringHit(
            offset=file_offset,
            virtual_address=vaddr,
            encoding=encoding,
            value=_truncate(val),
            section=sec.name if sec is not None else None,
        )

    hits: list[StringHit] = []
    for m in ascii_re.finditer(data):
        val = m.group().decode("ascii", errors="ignore")
        if _matches(val):
            hit = _build_hit(m.start(), "ascii", val)
            if hit is not None:
                hits.append(hit)

    for m in utf16_re.finditer(data):
        val = m.group().decode("utf-16le", errors="ignore")
        if _matches(val):
            hit = _build_hit(m.start(), "utf-16le", val)
            if hit is not None:
                hits.append(hit)

    exec_section_names = {
        s.name for s in sections if "x" in s.permissions.lower()
    }
    if section_filter is None and not exclude_executable and exec_section_names:
        hits.sort(key=lambda h: (1 if h.section in exec_section_names else 0, h.offset))
    else:
        hits.sort(key=lambda h: h.offset)
    start = max(0, offset)
    return hits[start : start + max(1, limit)]
