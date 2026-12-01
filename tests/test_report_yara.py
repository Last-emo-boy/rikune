"""Unit tests for next-action router, defensive YARA-X synthesizer, and audit report generator."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yara_x

from rikune.core.models import (
    AnnotationRecord,
    BinaryMetadata,
    ExportEntry,
    HeuristicFinding,
    SampleLineageNode,
    SampleRecord,
    SectionInfo,
    StaticTriageReport,
)
from rikune.static.report_yara import (
    AuditReportResult,
    GeneratedYaraRule,
    build_audit_report,
    generate_yara_rule,
    recommend_next_actions,
)


def _make_sample(path: Path, *, file_format: str = "elf", arch: str = "x86_64", bits: int = 64) -> SampleRecord:
    raw = path.read_bytes()
    return SampleRecord(
        sha256=hashlib.sha256(raw).hexdigest(),
        filename=path.name,
        size=len(raw),
        file_format=file_format,
        arch=arch,
        bits=bits,
        stored_path=str(path),
    )


# ---------------------------------------------------------------------------
# 1. recommend_next_actions
# ---------------------------------------------------------------------------


def test_recommend_pe_evasion_and_api_hashing() -> None:
    meta = BinaryMetadata(file_format="pe", arch="x86_64", bits=64, entry_point=0x140001000)
    findings = [
        HeuristicFinding(
            kind="win_api_hashing",
            severity="high",
            summary="Detected Win32 API hashes",
            evidence={"algorithms": ["ror13_ascii"], "apis": ["VirtualAlloc"]},
        ),
        HeuristicFinding(
            kind="win_evasion",
            severity="high",
            summary="Detected direct_nt_syscall",
            evidence={"hits": [{"kind": "direct_nt_syscall", "address": 0x140001040}]},
        ),
        HeuristicFinding(
            kind="pe_overlay",
            severity="medium",
            summary="PE has high-entropy overlay",
            evidence={"offset": 0x8000, "size": 4096},
        ),
    ]
    actions = recommend_next_actions(meta, findings, sample_ref="deadbeef1234", max_actions=4)
    assert 2 <= len(actions) <= 4
    assert actions[0].tool == "win_inspect"
    assert actions[0].priority == 1
    assert "rikune win-inspect deadbeef1234" in actions[0].cli_hint
    tools = [a.tool for a in actions]
    assert "resolve_api_hashes" in tools
    assert len(tools) == len(set(tools))


def test_recommend_macho_entitlements() -> None:
    meta = BinaryMetadata(file_format="macho", arch="arm64", bits=64)
    findings = [
        HeuristicFinding(
            kind="macho_objc_swift_meta",
            severity="info",
            summary="Recovered ObjC classes",
            evidence={"objc_classes": ["KeychainStealer"]},
        ),
        HeuristicFinding(
            kind="macho_notable_entitlements",
            severity="medium",
            summary="Notable entitlements detected",
            evidence={"entitlements": ["com.apple.security.cs.allow-jit"]},
        ),
    ]
    actions = recommend_next_actions(meta, findings, sample_ref="macho01")
    assert actions[0].tool == "macho_inspect"
    assert "rikune macho-meta macho01" in actions[0].cli_hint
    assert len(actions) >= 2


def test_recommend_elf_inline_syscall() -> None:
    meta = BinaryMetadata(file_format="elf", arch="x86_64", bits=64, is_stripped=True)
    findings = [
        HeuristicFinding(
            kind="inline_raw_syscall",
            severity="high",
            summary="Detected raw inline syscall",
            evidence={"syscalls": [{"address": 0x401234, "address_hex": "0x401234", "syscall_name": "execve"}]},
        )
    ]
    actions = recommend_next_actions(meta, findings, sample_ref="elf01")
    assert actions[0].tool == "function_decompile"
    assert actions[0].cli_hint == "rikune decompile elf01 0x401234 --lift"
    assert any(a.tool == "functions_list" and "--exclude-stdlib" in a.cli_hint for a in actions)


def test_recommend_electron_asar_bundle() -> None:
    meta = BinaryMetadata(
        file_format="raw",
        arch="unknown",
        extra={"app_bundle": {"bundle_type": "electron_asar"}},
    )
    findings = [
        HeuristicFinding(
            kind="app_bundle_detected",
            severity="info",
            summary="Detected electron_asar bundle",
            evidence={"bundle_type": "electron_asar"},
        )
    ]
    actions = recommend_next_actions(meta, findings, sample_ref="app.asar")
    assert actions[0].tool == "bundle_inspect"
    assert actions[0].cli_hint == "rikune bundle app.asar --derive"
    assert any(a.tool == "js_deobfuscate" for a in actions)


def test_recommend_wasm_module() -> None:
    meta = BinaryMetadata(
        file_format="wasm",
        arch="wasm32",
        bits=32,
        exports=[ExportEntry(name="decrypt_payload", address=0)],
    )
    actions = recommend_next_actions(meta, [], sample_ref="mod.wasm")
    assert actions[0].tool == "wasm_inspect"
    assert actions[0].cli_hint == "rikune wasm mod.wasm decrypt_payload --action disasm"
    assert len(actions) >= 2


def test_recommend_crypto_constants() -> None:
    meta = BinaryMetadata(file_format="elf", arch="x86_64", bits=64)
    findings = [
        HeuristicFinding(
            kind="crypto_constant",
            severity="medium",
            summary="Detected AES S-Box",
            evidence={"algorithm": "AES", "category": "symmetric_cipher", "file_offsets": ["0x2000"]},
        )
    ]
    actions = recommend_next_actions(meta, findings, sample_ref="cryptobin")
    tools = [a.tool for a in actions]
    assert "call_graph_slice" in tools
    assert "crypto_transform" in tools
    slice_action = next(a for a in actions if a.tool == "call_graph_slice")
    assert "--crypto-anchors" in slice_action.cli_hint


def test_recommend_packer_managed_firmware_and_dedup_cap() -> None:
    # UPX packer
    upx_meta = BinaryMetadata(file_format="pe", arch="x86", bits=32, entry_point=0x401000, compiler_hints=["upx"])
    upx_actions = recommend_next_actions(
        upx_meta,
        [HeuristicFinding(kind="packer_upx", severity="medium", summary="UPX detected")],
        sample_ref="packed.exe",
        max_actions=3,
    )
    assert len(upx_actions) == 3
    assert upx_actions[0].tool == "unpack_sample"
    assert upx_actions[1].tool == "emulate_function"
    assert [a.priority for a in upx_actions] == [1, 2, 3]

    # Managed APK
    apk_actions = recommend_next_actions(
        BinaryMetadata(file_format="raw"),
        [HeuristicFinding(kind="managed_apk", severity="info", summary="Android APK")],
        sample_ref="app.apk",
    )
    assert apk_actions[0].tool == "managed_inspect"
    assert apk_actions[0].cli_hint == "rikune managed app.apk --action classes"

    # Firmware
    fw_actions = recommend_next_actions(
        BinaryMetadata(file_format="raw"),
        [HeuristicFinding(kind="firmware_image", severity="info", summary="SquashFS firmware")],
        sample_ref="fw.bin",
    )
    assert fw_actions[0].tool == "carve_payloads"
    assert fw_actions[0].cli_hint == "rikune carve fw.bin --derive"

    # Go binary
    go_meta = BinaryMetadata(file_format="elf", arch="x86_64", bits=64, compiler_hints=["go"])
    go_actions = recommend_next_actions(go_meta, [], sample_ref="gobin", max_actions=2)
    assert len(go_actions) == 2
    assert go_actions[0].tool == "functions_list"
    assert "--backend fast --exclude-stdlib" in go_actions[0].cli_hint


# ---------------------------------------------------------------------------
# 2. generate_yara_rule
# ---------------------------------------------------------------------------


def test_generate_yara_rule_synthetic_elf_filters_boilerplate_and_self_matches(tmp_path: Path) -> None:
    # Synthetic ELF with .text containing an inline syscall sequence and distinctive + boilerplate strings
    text_offset = 0x100
    text_va = 0x401000
    # 16 bytes of x86_64 code ending with `mov eax, 59; syscall; ret`
    code_bytes = bytes.fromhex("4831d24831f6b83b0000000f05c39090")
    syscall_va = text_va + 11  # points to 0f 05

    rodata_strings = (
        b"GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\x00"
        b"GLIBC_2.34\x00"
        b"/lib64/ld-linux-x86-64.so.2\x00"
        b"libc.so.6\x00"
        b"__libc_start_main\x00"
        b"https://c2.rikune-test.invalid/beacon/v2\x00"
        b"/dev/shm/.rikune_stage2_lock\x00"
        b"X-Beacon-Auth: RikuneSentinel99\x00"
        b"RikuneTelemetryWorker\x00"
    )
    buf = bytearray(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * (text_offset - 7))
    buf.extend(code_bytes)
    rodata_offset = len(buf)
    buf.extend(rodata_strings)

    elf_path = tmp_path / "implant.elf"
    elf_path.write_bytes(bytes(buf))

    sample = _make_sample(elf_path, file_format="elf", arch="x86_64", bits=64)
    meta = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        entry_point=text_va,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=text_va,
                virtual_size=len(code_bytes),
                raw_offset=text_offset,
                raw_size=len(code_bytes),
                entropy=4.1,
                permissions="rx",
            ),
            SectionInfo(
                name=".rodata",
                virtual_address=0x402000,
                virtual_size=len(rodata_strings),
                raw_offset=rodata_offset,
                raw_size=len(rodata_strings),
                entropy=4.3,
                permissions="r",
            ),
        ],
        extra={
            "inline_syscalls": [
                {
                    "address": syscall_va,
                    "address_hex": hex(syscall_va),
                    "section": ".text",
                    "syscall_nr": 59,
                    "syscall_name": "execve",
                }
            ]
        },
    )
    triage = StaticTriageReport(
        sample=sample,
        metadata=meta,
        overall_entropy=4.2,
        findings=[
            HeuristicFinding(
                kind="inline_raw_syscall",
                severity="high",
                summary="Detected inline syscall execve",
                evidence={"syscalls": meta.extra["inline_syscalls"]},
            )
        ],
        top_strings=[
            "GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0",
            "GLIBC_2.34",
            "/lib64/ld-linux-x86-64.so.2",
            "libc.so.6",
            "__libc_start_main",
            "https://c2.rikune-test.invalid/beacon/v2",
            "/dev/shm/.rikune_stage2_lock",
            "X-Beacon-Auth: RikuneSentinel99",
            "RikuneTelemetryWorker",
        ],
    )

    annotations = [
        AnnotationRecord(
            id="ann-1",
            sample_sha256=sample.sha256,
            address=0x402040,
            kind="decoded_value",
            value="https://c2.rikune-test.invalid/beacon/v2",
            verified=True,
            source="emulate",
        ),
        AnnotationRecord(
            id="ann-2",
            sample_sha256=sample.sha256,
            address=0x402080,
            kind="decoded_value",
            value="runtime_only_decrypted_secret_not_in_disk_bytes",
            verified=True,
            source="emulate",
        ),
    ]

    rule = generate_yara_rule(triage, elf_path, annotations=annotations)
    assert isinstance(rule, GeneratedYaraRule)
    assert rule.validated is True
    assert rule.validation_error is None
    assert rule.self_matches is True
    assert rule.string_count >= 3
    assert rule.hex_pattern_count >= 1
    assert "uint32(0) == 0x464C457F" in rule.yara_source
    assert 'author = "rikune"' in rule.yara_source
    # Generic boilerplate must be excluded
    assert "GCC:" not in rule.yara_source
    assert "GLIBC_" not in rule.yara_source
    assert "/lib64/" not in rule.yara_source
    assert "__libc_start_main" not in rule.yara_source
    # High-signal IOC string and hex sequence must be included
    assert "https://c2.rikune-test.invalid/beacon/v2" in rule.yara_source
    assert "0F 05" in rule.yara_source
    # Runtime-only decrypted annotation should be noted rather than breaking self_matches
    assert any("Omitted annotation string" in n for n in rule.notes)

    # Double-check independently with yara_x.compile
    compiled = yara_x.compile(rule.yara_source)
    assert any(m.identifier == rule.rule_name for m in compiled.scan(elf_path.read_bytes()).matching_rules)


def test_generate_yara_rule_synthetic_pe_with_wide_strings_and_crypto(tmp_path: Path) -> None:
    text_offset = 0x80
    text_va = 0x140001000
    evasion_stub = bytes.fromhex("65488b0425600000004c8bd1b8180000000f05c3")
    crypto_sbox = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")

    buf = bytearray(b"MZ" + b"\x90\x00" + b"\x00" * (text_offset - 4))
    buf.extend(evasion_stub)
    crypto_off = len(buf)
    buf.extend(crypto_sbox)
    buf.extend(b"\x00Microsoft Visual C++ Runtime Library\x00")
    buf.extend(b"!This program cannot be run in DOS mode.\x00")
    buf.extend(b"Software\\RikuneLab\\PersistenceAgent\x00")
    buf.extend("Global\\RikuneMutex_4419".encode("utf-16le") + b"\x00\x00")

    pe_path = tmp_path / "123-loader.exe"
    pe_path.write_bytes(bytes(buf))

    sample = _make_sample(pe_path, file_format="pe", arch="x86_64", bits=64)
    meta = BinaryMetadata(
        file_format="pe",
        arch="x86_64",
        bits=64,
        entry_point=text_va,
        sections=[
            SectionInfo(
                name=".text",
                virtual_address=text_va,
                virtual_size=len(evasion_stub),
                raw_offset=text_offset,
                raw_size=len(evasion_stub),
                entropy=4.5,
                permissions="rx",
            )
        ],
        extra={
            "win_malware": {
                "evasion_hits": [
                    {
                        "kind": "peb_walk",
                        "address": text_va,
                        "address_hex": hex(text_va),
                        "section": ".text",
                        "detail": "gs:[0x60]",
                    }
                ]
            },
            "crypto_constants": [
                {
                    "algorithm": "AES",
                    "signature": "AES_SBOX",
                    "category": "symmetric_cipher",
                    "file_offset": crypto_off,
                    "byte_length": 16,
                    "confidence": "high",
                }
            ],
        },
    )
    triage = StaticTriageReport(
        sample=sample,
        metadata=meta,
        overall_entropy=4.4,
        findings=[
            HeuristicFinding(kind="win_evasion", severity="high", summary="PEB walk detected"),
            HeuristicFinding(
                kind="crypto_constant",
                severity="medium",
                summary="AES S-Box detected",
                evidence={"algorithm": "AES", "file_offsets": [hex(crypto_off)]},
            ),
        ],
        top_strings=[
            "Microsoft Visual C++ Runtime Library",
            "!This program cannot be run in DOS mode.",
            "Software\\RikuneLab\\PersistenceAgent",
            "Global\\RikuneMutex_4419",
        ],
    )

    # Also test rule_name sanitization with a YARA keyword / digit prefix
    rule = generate_yara_rule(triage, pe_path, rule_name="rule")
    assert rule.rule_name == "rikune_rule"
    assert rule.validated is True
    assert rule.self_matches is True
    assert "uint16(0) == 0x5A4D" in rule.yara_source
    assert "Microsoft Visual" not in rule.yara_source
    assert "DOS mode" not in rule.yara_source
    assert "Global\\\\RikuneMutex_4419" in rule.yara_source
    assert "wide" in rule.yara_source
    assert rule.hex_pattern_count >= 2


def test_generate_yara_rule_fallback_anchor_for_stringless_binary(tmp_path: Path) -> None:
    raw = b"\x00asm\x01\x00\x00\x00" + bytes(range(1, 33))
    wasm_path = tmp_path / "opaque.wasm"
    wasm_path.write_bytes(raw)

    sample = _make_sample(wasm_path, file_format="wasm", arch="wasm32", bits=32)
    triage = StaticTriageReport(
        sample=sample,
        metadata=BinaryMetadata(file_format="wasm", arch="wasm32", bits=32),
        overall_entropy=5.0,
    )
    rule = generate_yara_rule(triage, wasm_path)
    assert rule.validated is True
    assert rule.self_matches is True
    assert rule.hex_pattern_count == 1
    assert "uint32(0) == 0x6D736100" in rule.yara_source


# ---------------------------------------------------------------------------
# 3. build_audit_report
# ---------------------------------------------------------------------------


def test_build_audit_report_markdown_and_xss_safe_html(tmp_path: Path) -> None:
    payload = b"\x7fELF" + b"\x02\x01\x01\x00" + b"unique_c2_endpoint_token_9911\x00" + b"<script>alert(1)</script>\x00"
    sample_path = tmp_path / "weird<script>name.elf"
    sample_path.write_bytes(payload)

    sample = _make_sample(sample_path, file_format="elf", arch="x86_64", bits=64)
    meta = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        entry_point=0x401000,
        image_base=0x400000,
        is_pie=True,
        is_nx=True,
        has_canary=False,
        is_stripped=True,
        compiler_hints=["gcc"],
    )
    findings = [
        HeuristicFinding(kind="stripped_symbols", severity="info", summary="Symbols stripped"),
        HeuristicFinding(
            kind="inline_raw_syscall",
            severity="high",
            summary="Inline syscall near <script>alert('finding')</script>",
            evidence={"syscalls": [{"address_hex": "0x401050", "syscall_name": "execve"}]},
        ),
        HeuristicFinding(kind="high_overall_entropy", severity="medium", summary="Elevated entropy"),
    ]
    triage = StaticTriageReport(
        sample=sample,
        metadata=meta,
        overall_entropy=7.42,
        suspicious_imports={"execution": ["execve"]},
        findings=findings,
        top_strings=[
            "unique_c2_endpoint_token_9911",
            "<script>alert('xss')</script>",
        ],
    )
    annotations = [
        AnnotationRecord(
            id="v1",
            sample_sha256=sample.sha256,
            address=0x401050,
            kind="decoded_value",
            value="https://verified.example/cmd?x=<script>bad()</script>",
            verified=True,
            source="emulate",
        ),
        AnnotationRecord(
            id="h1",
            sample_sha256=sample.sha256,
            address=0x401080,
            kind="comment",
            value="Possible persistence handler",
            verified=False,
            source="analyst",
        ),
    ]
    lineage = SampleLineageNode(
        sha256="0" * 64,
        filename="dropper.zip",
        file_format="raw",
        size=1024,
        children=[
            SampleLineageNode(
                sha256=sample.sha256,
                filename=sample.filename,
                file_format="elf",
                size=sample.size,
                derivation_note="carved from <script>payload</script>",
            )
        ],
    )
    yara_rule = generate_yara_rule(triage, sample_path, annotations=annotations)

    # Markdown report
    md_report = build_audit_report(
        triage,
        annotations=annotations,
        lineage=lineage,
        yara_rule=yara_rule,
        fmt="markdown",
    )
    assert isinstance(md_report, AuditReportResult)
    assert md_report.format == "markdown"
    assert md_report.sample_sha256 == sample.sha256
    assert md_report.summary["finding_counts"] == {"high": 1, "medium": 1, "low": 0, "info": 1, "total": 3}
    assert md_report.summary["verified_annotation_count"] == 1
    assert md_report.summary["hypothesis_annotation_count"] == 1
    assert md_report.summary["yara_validated"] is True
    assert md_report.summary["yara_self_matches"] is True
    # Severity sorting: HIGH must appear before MEDIUM, which must appear before INFO
    idx_high = md_report.content.index("[HIGH]")
    idx_med = md_report.content.index("[MEDIUM]")
    idx_info = md_report.content.index("[INFO]")
    assert idx_high < idx_med < idx_info
    assert "[VERIFIED]" in md_report.content
    assert "[HYPOTHESIS]" in md_report.content
    assert "[CURRENT]" in md_report.content
    assert yara_rule.rule_name in md_report.content
    assert "rikune triage" in md_report.content

    # HTML report with strict XSS escaping verification
    html_report = build_audit_report(
        triage,
        annotations=annotations,
        lineage=lineage,
        yara_rule=yara_rule,
        fmt="html",
    )
    assert html_report.format == "html"
    assert html_report.content.startswith("<!DOCTYPE html>")
    assert "<style>" in html_report.content
    # Untrusted <script> tags MUST be escaped and never appear raw in HTML output
    assert "<script>" not in html_report.content
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_report.content
    assert "&lt;script&gt;bad()&lt;/script&gt;" in html_report.content
    assert "&lt;script&gt;payload&lt;/script&gt;" in html_report.content
    assert "[VERIFIED]" in html_report.content
    assert "[HYPOTHESIS]" in html_report.content
    assert yara_rule.rule_name in html_report.content
