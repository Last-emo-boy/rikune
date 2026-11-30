"""Unit tests for static format parsing, heuristics, strings, Capstone, and YARA-X."""

from __future__ import annotations

from pathlib import Path

from rikune.engine import RikuneEngine
from rikune.static.disasm import disassemble_bytes
from rikune.static.heuristics import shannon_entropy


def test_static_triage_on_compiled_crackme(engine: RikuneEngine, compiled_crackme: Path) -> None:
    report = engine.static_triage(str(compiled_crackme))
    assert report.metadata.file_format in ("macho", "elf", "pe")
    assert report.metadata.arch in ("arm64", "x86_64")
    assert report.metadata.bits == 64
    assert len(report.metadata.sections) > 0
    assert 0.0 < report.overall_entropy < 8.0


def test_strings_and_yara_scan(engine: RikuneEngine, tmp_path: Path) -> None:
    blob = tmp_path / "payload.bin"
    blob.write_bytes(
        b"MZ"
        + b"\x00" * 16
        + b"This program cannot be run in DOS mode\x00"
        + "SecretEndpoint=https://c2.example.invalid/beacon".encode("utf-16le")
    )
    sample = engine.open_sample(blob)

    ascii_hits = engine.search_strings(sample.sha256, query="DOS mode")
    assert any("DOS mode" in h.value and h.encoding == "ascii" for h in ascii_hits)

    utf16_hits = engine.search_strings(sample.sha256, query="c2.example")
    assert any("c2.example" in h.value and h.encoding == "utf-16le" for h in utf16_hits)

    # Inline YARA-X scan
    matches = engine.scan_yara(
        sample.sha256,
        rule_source='rule FindBeacon { strings: $s = "DOS mode" condition: $s }',
    )
    assert len(matches) == 1
    assert matches[0].rule == "FindBeacon"

    # Built-in rules directory scan
    default_matches = engine.scan_yara(sample.sha256)
    assert any(m.rule == "PE_File" for m in default_matches)


def test_capstone_disasm_and_entropy() -> None:
    # x86_64: mov eax, 0x1337; ret
    code = bytes.fromhex("b837130000c3")
    insns = disassemble_bytes(code, arch="x86_64", base_address=0x401000)
    assert [i.mnemonic for i in insns] == ["mov", "ret"]
    assert insns[0].address == 0x401000

    assert shannon_entropy(b"\x00" * 1024) == 0.0
    assert shannon_entropy(bytes(range(256)) * 4) == 8.0
