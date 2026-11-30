"""Tests for IDAPython, Ghidra, Rizin, and Markdown annotation exporters."""

from __future__ import annotations

import base64
import re
import sys
import types
from typing import Any

import pytest

from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    HeuristicFinding,
    SampleLineageNode,
    SampleRecord,
    StaticTriageReport,
)
from rikune.graph import (
    export_annotations,
    export_ghidra_script,
    export_ida_python,
    export_markdown_report,
    export_rizin_script,
)


def _make_sample(**overrides: Any) -> SampleRecord:
    data: dict[str, Any] = {
        "sha256": "a" * 64,
        "filename": "crackme.elf",
        "size": 16384,
        "file_format": "elf",
        "arch": "x86_64",
        "bits": 64,
        "endianness": "little",
        "stored_path": "/samples/crackme.elf",
    }
    data.update(overrides)
    return SampleRecord(**data)


def _sample_annotations() -> list[AnnotationRecord]:
    return [
        AnnotationRecord(
            id="a1",
            sample_sha256="a" * 64,
            address=0x401000,
            kind="rename",
            value="decrypt_stage2",
            verified=True,
            source="analyst",
        ),
        AnnotationRecord(
            id="a2",
            sample_sha256="a" * 64,
            address=0x401000,
            kind="decoded_value",
            value="ret=0x1 | key='s3cr3t'",
            verified=True,
            source="unicorn",
        ),
        AnnotationRecord(
            id="a3",
            sample_sha256="a" * 64,
            address=0x401000,
            kind="tag",
            value="crypto",
            verified=True,
            source="analyst",
        ),
        AnnotationRecord(
            id="a4",
            sample_sha256="a" * 64,
            address=0x401200,
            kind="rename",
            value="xor_helper",
            verified=False,
            source="analyst",
        ),
        AnnotationRecord(
            id="a5",
            sample_sha256="a" * 64,
            address=0x401200,
            kind="comment",
            value="Loops over 32-byte key buffer",
            verified=False,
            source="analyst",
        ),
    ]


def test_export_ida_python_compiles_and_executes(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = _make_sample()
    script = export_ida_python(sample, _sample_annotations())

    assert "import ida_name, ida_bytes, idc" in script
    assert "ida_name.SN_NOWARN" in script
    assert "[VERIFIED] DECODED (unicorn): ret=0x1 | key='s3cr3t'" in script

    code = compile(script, "<ida>", "exec")

    applied_names: dict[int, tuple[str, int]] = {}
    applied_cmts: dict[int, tuple[str, int]] = {}

    ida_name_mod = types.ModuleType("ida_name")
    ida_name_mod.SN_NOWARN = 0x100  # type: ignore[attr-defined]
    ida_name_mod.set_name = lambda ea, name, flags: applied_names.__setitem__(ea, (name, flags))  # type: ignore[attr-defined]

    ida_bytes_mod = types.ModuleType("ida_bytes")

    idc_mod = types.ModuleType("idc")
    idc_mod.set_cmt = lambda ea, text, rpt: applied_cmts.__setitem__(ea, (text, rpt))  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "ida_name", ida_name_mod)
    monkeypatch.setitem(sys.modules, "ida_bytes", ida_bytes_mod)
    monkeypatch.setitem(sys.modules, "idc", idc_mod)

    exec(code, {"__name__": "__main__"})

    assert applied_names[0x401000] == ("decrypt_stage2", 0x100)
    assert applied_names[0x401200] == ("xor_helper", 0x100)
    assert applied_cmts[0x401000][1] == 1
    assert "[VERIFIED] DECODED (unicorn): ret=0x1 | key='s3cr3t'" in applied_cmts[0x401000][0]
    assert "[VERIFIED] TAG: crypto" in applied_cmts[0x401000][0]
    assert applied_cmts[0x401200] == ("NOTE (analyst): Loops over 32-byte key buffer", 1)


def test_export_ghidra_script_compiles_and_executes(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = _make_sample()
    script = export_ghidra_script(sample, _sample_annotations())

    assert "from ghidra.program.model.symbol import SourceType" in script
    assert "toAddr(0x401000)" in script
    assert "toAddr(0x401200)" in script

    code = compile(script, "<ghidra>", "exec")

    ghidra_pkg = types.ModuleType("ghidra")
    program_pkg = types.ModuleType("ghidra.program")
    model_pkg = types.ModuleType("ghidra.program.model")
    symbol_mod = types.ModuleType("ghidra.program.model.symbol")

    class _SourceType:
        USER_DEFINED = "USER_DEFINED"

    symbol_mod.SourceType = _SourceType  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ghidra", ghidra_pkg)
    monkeypatch.setitem(sys.modules, "ghidra.program", program_pkg)
    monkeypatch.setitem(sys.modules, "ghidra.program.model", model_pkg)
    monkeypatch.setitem(sys.modules, "ghidra.program.model.symbol", symbol_mod)

    fn_renames: dict[int, tuple[str, str]] = {}
    labels: dict[int, tuple[str, bool, str]] = {}
    plate_cmts: dict[int, str] = {}
    eol_cmts: dict[int, str] = {}

    class _FakeFunction:
        def __init__(self, addr: int) -> None:
            self._addr = addr

        def setName(self, name: str, source: str) -> None:
            fn_renames[self._addr] = (name, source)

    def _get_function_at(addr: int) -> _FakeFunction | None:
        return _FakeFunction(addr) if addr == 0x401000 else None

    env: dict[str, Any] = {
        "__name__": "__main__",
        "toAddr": lambda x: x,
        "getFunctionAt": _get_function_at,
        "createLabel": lambda addr, name, primary, src: labels.__setitem__(
            addr, (name, primary, src)
        ),
        "setPlateComment": lambda addr, text: plate_cmts.__setitem__(addr, text),
        "setEOLComment": lambda addr, text: eol_cmts.__setitem__(addr, text),
    }

    exec(code, env)

    assert fn_renames[0x401000] == ("decrypt_stage2", "USER_DEFINED")
    assert labels[0x401200] == ("xor_helper", True, "USER_DEFINED")
    assert "[VERIFIED] DECODED (unicorn): ret=0x1 | key='s3cr3t'" in plate_cmts[0x401000]
    assert "[VERIFIED] TAG: crypto" in plate_cmts[0x401000]
    assert eol_cmts[0x401200] == "NOTE (analyst): Loops over 32-byte key buffer"


def test_export_rizin_script_uses_safe_names_and_base64_comments() -> None:
    sample = _make_sample()
    script = export_rizin_script(sample, _sample_annotations())

    lines = [line for line in script.splitlines() if line and not line.startswith("#")]
    assert "afn decrypt_stage2 0x401000" in lines
    assert "afn xor_helper 0x401200" in lines

    ccu_lines = [line for line in lines if line.startswith("CCu ")]
    assert len(ccu_lines) == 2

    decoded_by_addr: dict[str, str] = {}
    for line in ccu_lines:
        match = re.fullmatch(r"CCu base64:([A-Za-z0-9+/=]+) @ (0x[0-9a-f]+)", line)
        assert match is not None, f"Unexpected Rizin comment line: {line!r}"
        b64_payload, addr = match.group(1), match.group(2)
        decoded_by_addr[addr] = base64.b64decode(b64_payload).decode("utf-8")

    assert "[VERIFIED] DECODED (unicorn): ret=0x1 | key='s3cr3t'" in decoded_by_addr["0x401000"]
    assert "[VERIFIED] TAG: crypto" in decoded_by_addr["0x401000"]
    assert decoded_by_addr["0x401200"] == "NOTE (analyst): Loops over 32-byte key buffer"


def test_adversarial_inputs_cannot_inject_or_break_syntax(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evil_sample = _make_sample(
        filename="evil.exe\nimport os; os.system('pwn')\n!rm -rf /",
        sha256="b" * 64,
    )
    evil_comment = (
        'quote " \' """ \'\'\' \\ \n'
        "; __import__('os').system('id')\n"
        "!sh -c 'whoami' | cat `ls` $(id)\r\n"
        "astral=\U0001f525 null=\x00"
    )
    evil_anns = [
        AnnotationRecord(
            id="e1",
            sample_sha256="b" * 64,
            address=0x402000,
            kind="rename",
            value='foo", 0); __import__("os").system("id"); # !sh\n!id',
            verified=True,
            source="analyst",
        ),
        AnnotationRecord(
            id="e2",
            sample_sha256="b" * 64,
            address=0x402000,
            kind="decoded_value",
            value=evil_comment,
            verified=True,
            source="unicorn\nimport sys",
        ),
        AnnotationRecord(
            id="e3",
            sample_sha256="b" * 64,
            address=0x402100,
            kind="rename",
            value="123_leading_digit",
            verified=False,
            source="analyst",
        ),
        AnnotationRecord(
            id="e4",
            sample_sha256="b" * 64,
            address=0x402200,
            kind="rename",
            value="!!!@@@###",
            verified=False,
            source="analyst",
        ),
        AnnotationRecord(
            id="e5",
            sample_sha256="b" * 64,
            address=0x402300,
            kind="rename",
            value="_valid_leading_underscore",
            verified=False,
            source="analyst",
        ),
    ]

    # 1. IDA script must compile cleanly and round-trip the adversarial comment without injection.
    ida_script = export_ida_python(evil_sample, evil_anns)
    ida_code = compile(ida_script, "<ida>", "exec")
    assert "\nimport os;" not in ida_script

    applied_names: dict[int, str] = {}
    applied_cmts: dict[int, str] = {}
    ida_name_mod = types.ModuleType("ida_name")
    ida_name_mod.SN_NOWARN = 0x100  # type: ignore[attr-defined]
    ida_name_mod.set_name = lambda ea, name, _flags: applied_names.__setitem__(ea, name)  # type: ignore[attr-defined]
    idc_mod = types.ModuleType("idc")
    idc_mod.set_cmt = lambda ea, text, _rpt: applied_cmts.__setitem__(ea, text)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ida_name", ida_name_mod)
    monkeypatch.setitem(sys.modules, "ida_bytes", types.ModuleType("ida_bytes"))
    monkeypatch.setitem(sys.modules, "idc", idc_mod)
    exec(ida_code, {"__name__": "__main__"})

    for name in applied_names.values():
        assert re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name), f"Unsafe name: {name!r}"
    assert applied_names[0x402100] == "_123_leading_digit"
    assert applied_names[0x402200] == "sub_402200"
    assert applied_names[0x402300] == "_valid_leading_underscore"
    assert applied_cmts[0x402000] == f"[VERIFIED] DECODED (unicorn import sys): {evil_comment}"

    # 2. Ghidra script must compile cleanly with no injected statements.
    ghidra_script = export_ghidra_script(evil_sample, evil_anns)
    compile(ghidra_script, "<ghidra>", "exec")
    assert "\nimport os;" not in ghidra_script

    # 3. Rizin script must only contain header comments, safe `afn`, and strict base64 `CCu`.
    rizin_script = export_rizin_script(evil_sample, evil_anns)
    for line in rizin_script.splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("afn "):
            assert re.fullmatch(r"afn [A-Za-z_][A-Za-z0-9_]* 0x[0-9a-f]+", line), line
        else:
            match = re.fullmatch(r"CCu base64:([A-Za-z0-9+/=]+) @ 0x[0-9a-f]+", line)
            assert match is not None, f"Unsafe Rizin line: {line!r}"
            decoded = base64.b64decode(match.group(1)).decode("utf-8")
            assert decoded == f"[VERIFIED] DECODED (unicorn import sys): {evil_comment}"


def test_export_markdown_report_with_triage_and_lineage() -> None:
    sample = _make_sample(
        parent_sha256="f" * 64,
        derivation_note="Unpacked stage2 payload from .rsrc",
    )
    triage = StaticTriageReport(
        sample=sample,
        metadata=BinaryMetadata(
            file_format="elf",
            arch="x86_64",
            bits=64,
            endianness="little",
            entry_point=0x401000,
            image_base=0x400000,
            is_pie=False,
            is_nx=True,
            has_canary=True,
            is_stripped=True,
            compiler_hints=["GCC 13.2"],
        ),
        overall_entropy=7.48,
        suspicious_imports={
            "injection": ["VirtualAllocEx", "WriteProcessMemory"],
            "crypto": ["CryptDecrypt"],
        },
        findings=[
            HeuristicFinding(
                kind="packed_section",
                severity="high",
                summary="Section .text has high entropy (7.91)",
            ),
            HeuristicFinding(
                kind="anti_debug",
                severity="medium",
                summary="References ptrace|IsDebuggerPresent",
            ),
        ],
    )
    lineage = SampleLineageNode(
        sha256="f" * 64,
        filename="dropper.exe",
        file_format="pe",
        size=98304,
        children=[
            SampleLineageNode(
                sha256=sample.sha256,
                filename=sample.filename,
                file_format=sample.file_format,
                size=sample.size,
                derivation_note="Unpacked stage2 payload from .rsrc",
            )
        ],
    )
    anns = _sample_annotations() + [
        AnnotationRecord(
            id="a6",
            sample_sha256=sample.sha256,
            address=0x401400,
            kind="comment",
            value="Line 1\nLine 2 | pipe",
            verified=True,
            source="angr",
        )
    ]

    md = export_markdown_report(sample, anns, lineage=lineage, triage=triage)

    assert "# Reverse Engineering Report: crackme.elf" in md
    assert "## Sample Metadata" in md
    assert "Unpacked stage2 payload from .rsrc" in md
    assert "## Static Triage Summary" in md
    assert "7.48" in md
    assert "`0x401000`" in md
    assert "GCC 13.2" in md
    assert "**injection:** `VirtualAllocEx`, `WriteProcessMemory`" in md
    assert "| `HIGH` | packed_section | Section .text has high entropy (7.91) |" in md
    assert r"References ptrace\|IsDebuggerPresent" in md
    assert "## Sample Lineage" in md
    assert "- `dropper.exe` (pe, 98304 bytes, `ffffffffffff`)" in md
    assert "  - `crackme.elf` (elf, 16384 bytes, `aaaaaaaaaaaa`)" in md
    assert "## Verified Renames & Decoded Values" in md
    assert r"| `0x401000` | `decoded_value` | ret=0x1 \| key='s3cr3t' | `[VERIFIED]` | unicorn |" in md
    assert "| `0x401000` | `rename` | decrypt_stage2 | `[VERIFIED]` | analyst |" in md
    assert "## Tags" in md
    assert "`crypto` `[VERIFIED]`" in md
    assert "## Analyst Notes" in md
    assert r"Line 1<br>Line 2 \| pipe" in md


def test_export_annotations_dispatcher_and_empty_case() -> None:
    sample = _make_sample()

    ida_empty = export_annotations("ida", sample, [])
    compile(ida_empty, "<ida-empty>", "exec")
    assert "    pass" in ida_empty

    ghidra_empty = export_annotations("ghidra", sample, [])
    compile(ghidra_empty, "<ghidra-empty>", "exec")
    assert "    pass" in ghidra_empty

    rizin_empty = export_annotations("rizin", sample, [])
    assert "# No annotations to apply." in rizin_empty

    md_empty = export_annotations("markdown", sample, [])
    assert "_No renames or decoded values recorded._" in md_empty
    assert "_No analyst notes recorded._" in md_empty

    with pytest.raises(ValueError, match="Unsupported export format"):
        export_annotations("invalid", sample, [])  # type: ignore[arg-type]


def test_multiple_renames_same_address_uses_latest() -> None:
    sample = _make_sample()
    anns = [
        AnnotationRecord(
            id="r1",
            sample_sha256=sample.sha256,
            address=0x401000,
            kind="rename",
            value="first_name",
        ),
        AnnotationRecord(
            id="r2",
            sample_sha256=sample.sha256,
            address=0x401000,
            kind="rename",
            value="final_name",
            verified=True,
        ),
    ]

    rz = export_rizin_script(sample, anns)
    assert "afn final_name 0x401000" in rz
    assert "first_name" not in rz
