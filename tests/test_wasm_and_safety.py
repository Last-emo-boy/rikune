"""Tests for WebAssembly static parsing, WASM NOP patching, string capping, and Capstone safety fixes."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from rikune.config import RikuneConfig
from rikune.core.models import SampleRecord
from rikune.core.store import SQLiteStore
from rikune.core.workspace import SampleWorkspace
from rikune.static.disasm import disassemble_bytes, disassemble_sample
from rikune.static.formats import parse_binary_metadata
from rikune.static.heuristics import build_static_triage
from rikune.static.patcher import PatchOp, apply_binary_patches
from rikune.static.strings import extract_strings
from rikune.static.wasm_parser import parse_wasm_bytes


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _wasm_name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _uleb128(len(raw)) + raw


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _uleb128(len(payload)) + payload


def _build_synthetic_wasm() -> tuple[bytes, dict[str, tuple[int, bytes]]]:
    """Construct a valid WASM 1.0 module with imports, exports, code, and custom attestation section."""
    # Type section (id=1):
    #   type 0: (i32, i32) -> (i32)
    #   type 1: () -> (i32)
    #   type 2: (i32) -> ()
    type_payload = (
        _uleb128(3)
        + b"\x60\x02\x7f\x7f\x01\x7f"
        + b"\x60\x00\x01\x7f"
        + b"\x60\x01\x7f\x00"
    )

    # Import section (id=2):
    #   import 0: func env.log_event (type 2) -> consumes function index 0
    #   import 1: memory env.mem (limits: min=1)
    import_payload = (
        _uleb128(2)
        + _wasm_name("env") + _wasm_name("log_event") + b"\x00" + _uleb128(2)
        + _wasm_name("env") + _wasm_name("mem") + b"\x02\x00" + _uleb128(1)
    )

    # Function section (id=3):
    #   defined func 0 (global index 1) -> type 0: (i32, i32) -> (i32)
    #   defined func 1 (global index 2) -> type 1: () -> (i32)
    #   defined func 2 (global index 3) -> type 0: (i32, i32) -> (i32) (unexported helper)
    func_payload = _uleb128(3) + _uleb128(0) + _uleb128(1) + _uleb128(0)

    # Export section (id=7):
    #   verify_beta -> func index 1
    #   s_m0 -> func index 2
    export_payload = (
        _uleb128(2)
        + _wasm_name("verify_beta") + b"\x00" + _uleb128(1)
        + _wasm_name("s_m0") + b"\x00" + _uleb128(2)
    )

    # Code section (id=10):
    #   body 0 (verify_beta): 0 locals, local.get 0, local.get 1, i32.add, end
    body_verify_beta = b"\x00\x20\x00\x20\x01\x6a\x0b"
    #   body 1 (s_m0): 0 locals, i32.const 42, end
    body_s_m0 = b"\x00\x41\x2a\x0b"
    #   body 2 (func_3): 0 locals, i32.const 0, end
    body_helper = b"\x00\x41\x00\x0b"

    code_payload = (
        _uleb128(3)
        + _uleb128(len(body_verify_beta)) + body_verify_beta
        + _uleb128(len(body_s_m0)) + body_s_m0
        + _uleb128(len(body_helper)) + body_helper
    )

    # Custom section (id=0): .syferit.attestation
    custom_payload = _wasm_name(".syferit.attestation") + b'{"issuer":"syferit","sig":"deadbeef"}'

    prefix = (
        b"\x00asm\x01\x00\x00\x00"
        + _wasm_section(1, type_payload)
        + _wasm_section(2, import_payload)
        + _wasm_section(3, func_payload)
        + _wasm_section(7, export_payload)
    )

    # Compute exact expected file offsets of each function body inside code section.
    code_sec_header = b"\x0a" + _uleb128(len(code_payload))
    code_payload_start = len(prefix) + len(code_sec_header)
    off0 = code_payload_start + len(_uleb128(3)) + len(_uleb128(len(body_verify_beta)))
    off1 = off0 + len(body_verify_beta) + len(_uleb128(len(body_s_m0)))
    off2 = off1 + len(body_s_m0) + len(_uleb128(len(body_helper)))

    wasm_bytes = prefix + _wasm_section(10, code_payload) + _wasm_section(0, custom_payload)
    # Code addresses align with the first executable opcode (past the 1-byte 0x00 locals header).
    expected_bodies = {
        "verify_beta": (off0 + 1, body_verify_beta[1:]),
        "s_m0": (off1 + 1, body_s_m0[1:]),
        "func_3": (off2 + 1, body_helper[1:]),
    }
    return wasm_bytes, expected_bodies


# ---------------------------------------------------------------------------
# WebAssembly Static Parser & WASM Patcher Tests
# ---------------------------------------------------------------------------


def test_parse_wasm_metadata_sections_imports_exports_and_custom(tmp_path: Path) -> None:
    wasm_bytes, expected_bodies = _build_synthetic_wasm()
    wasm_path = tmp_path / "module.wasm"
    wasm_path.write_bytes(wasm_bytes)

    meta = parse_binary_metadata(wasm_path)
    assert meta.file_format == "wasm"
    assert meta.arch == "wasm32"
    assert meta.bits == 32
    assert meta.endianness == "little"
    assert meta.entry_point == expected_bodies["verify_beta"][0]

    sec_names = [s.name for s in meta.sections]
    assert sec_names == [
        "type",
        "import",
        "function",
        "export",
        "code",
        "custom:.syferit.attestation",
    ]
    assert all(0.0 <= s.entropy <= 8.0 for s in meta.sections)
    code_sec = next(s for s in meta.sections if s.name == "code")
    assert code_sec.permissions == "r-x"

    # Imports & libraries
    assert meta.libraries == ["env"]
    assert len(meta.imports) == 1
    assert meta.imports[0].library == "env"
    assert meta.imports[0].name == "log_event"

    # Exports point to exact code body file offsets (accounting for imported_func_count=1)
    exports_by_name = {e.name: e for e in meta.exports}
    assert set(exports_by_name) == {"verify_beta", "s_m0"}
    for name in ("verify_beta", "s_m0"):
        exp_off, exp_body = expected_bodies[name]
        assert exports_by_name[name].address == exp_off
        assert wasm_bytes[exp_off : exp_off + len(exp_body)] == exp_body

    # Extra metadata: version, custom_sections, wasm_functions with signatures
    assert meta.extra["wasm_version"] == 1
    assert meta.extra["custom_sections"] == [".syferit.attestation"]
    funcs = meta.extra["wasm_functions"]
    assert funcs == [
        {
            "index": 1,
            "name": "verify_beta",
            "address": expected_bodies["verify_beta"][0],
            "size": len(expected_bodies["verify_beta"][1]),
            "signature": "(i32, i32) -> (i32)",
        },
        {
            "index": 2,
            "name": "s_m0",
            "address": expected_bodies["s_m0"][0],
            "size": len(expected_bodies["s_m0"][1]),
            "signature": "() -> (i32)",
        },
        {
            "index": 3,
            "name": "func_3",
            "address": expected_bodies["func_3"][0],
            "size": len(expected_bodies["func_3"][1]),
            "signature": "(i32, i32) -> (i32)",
        },
    ]


def test_parse_wasm_invalid_header_and_fallback(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="magic"):
        parse_wasm_bytes(b"notwasm!")
    with pytest.raises(ValueError, match="version"):
        parse_wasm_bytes(b"\x00asm\x02\x00\x00\x00")

    bad_wasm = tmp_path / "bad.wasm"
    bad_wasm.write_bytes(b"\x00asm\x09\x00\x00\x00")
    fallback = parse_binary_metadata(bad_wasm)
    assert fallback.file_format == "raw"


def test_wasm_patcher_nop_writes_0x01(tmp_path: Path) -> None:
    wasm_bytes, expected_bodies = _build_synthetic_wasm()
    wasm_path = tmp_path / "target.wasm"
    wasm_path.write_bytes(wasm_bytes)

    cfg = RikuneConfig(home=tmp_path / "rikune_home")
    store = SQLiteStore(cfg.db_path)
    try:
        ws = SampleWorkspace(cfg, store)
        sample = ws.open_file(wasm_path)
        meta = parse_binary_metadata(ws.sample_path(sample))
        sample = store.upsert_sample(
            sample.model_copy(
                update={
                    "file_format": meta.file_format,
                    "arch": meta.arch,
                    "bits": meta.bits,
                    "endianness": meta.endianness,
                }
            )
        )

        # Patch inside verify_beta via virtual address (mapped through WASM code section)
        verify_off, verify_body = expected_bodies["verify_beta"]
        patch_addr = verify_off + 1
        res = apply_binary_patches(
            ws,
            sample,
            meta,
            [PatchOp(address=patch_addr, kind="nop", length=4)],
        )
        assert res.ok is True
        assert res.applied[0].file_offset == patch_addr
        assert res.applied[0].patched_hex == "01010101"
        assert res.applied[0].original_hex == verify_body[1:5].hex()

        patched_bytes = ws.sample_path(res.derived_sample).read_bytes()
        assert patched_bytes[patch_addr : patch_addr + 4] == b"\x01\x01\x01\x01"
        assert res.derived_sample.file_format == "wasm"
        assert res.derived_sample.arch == "wasm32"

        # Also verify explicit arch_override="wasm" works
        res_override = apply_binary_patches(
            ws,
            sample,
            meta,
            [PatchOp(file_offset=patch_addr, kind="nop", length=2)],
            arch_override="wasm",
        )
        assert res_override.applied[0].patched_hex == "0101"
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Minified-JS String Truncation & Compact Triage Tests
# ---------------------------------------------------------------------------


def test_minified_js_string_truncation_and_compact_triage(tmp_path: Path) -> None:
    chunk = "var _0xabc=function(a,b){return a^b;};"
    marker = "NEEDLE_AT_END_OF_MINIFIED_JS"
    minified_js = (chunk * 4200 + marker).encode("ascii")
    assert len(minified_js) > 150_000

    js_path = tmp_path / "bundle.min.js"
    js_path.write_bytes(minified_js)

    # Default extract_strings caps at 512 chars + suffix
    default_hits = extract_strings(js_path, limit=10)
    assert len(default_hits) == 1
    assert default_hits[0].value.startswith(chunk)
    assert "... [truncated " in default_hits[0].value
    assert len(default_hits[0].value) < 600

    # Query matching still checks full string before truncation
    query_hits = extract_strings(js_path, query=marker, max_string_length=200)
    assert len(query_hits) == 1
    assert len(query_hits[0].value) <= 240
    assert "... [truncated " in query_hits[0].value

    # max_string_length=0 disables truncation
    full_hits = extract_strings(js_path, max_string_length=0)
    assert len(full_hits) == 1
    assert len(full_hits[0].value) == len(minified_js)

    # Static triage report stays compact (< 10 KB) and caps top_strings items (<= 240 chars)
    meta = parse_binary_metadata(js_path)
    sample = SampleRecord(
        sha256="c" * 64,
        filename=js_path.name,
        size=len(minified_js),
        file_format=meta.file_format,
        arch=meta.arch,
        bits=meta.bits,
        endianness=meta.endianness,
        stored_path=str(js_path),
    )
    report = build_static_triage(sample, js_path, meta)
    assert len(report.top_strings) == 1
    assert all(len(s) <= 240 for s in report.top_strings)
    assert "... [truncated " in report.top_strings[0]

    serialized = report.model_dump_json()
    assert len(serialized) < 10_000


# ---------------------------------------------------------------------------
# Capstone Disassembly Safety Bugfix Tests
# ---------------------------------------------------------------------------


def test_disassemble_rejects_unknown_and_wasm_architectures() -> None:
    for bad_arch in ("unknown", "wasm32", "wasm", "dalvik", ""):
        with pytest.raises(ValueError, match="Unsupported Capstone architecture"):
            disassemble_bytes(b"\x90\xc3", arch=bad_arch)


def test_disassemble_negative_rip_displacement_masks_to_unsigned_hex() -> None:
    # lea rax, [rip - 0x3906bce0] at base_address=0x10 (size=7)
    # Signed sum: 0x10 + 7 - 0x3906bce0 = -0x3906bcc9 -> masked 64-bit: 0xffffffffc6f94337
    disp = -0x3906BCE0
    code = b"\x48\x8d\x05" + struct.pack("<i", disp)
    insns = disassemble_bytes(code, arch="x86_64", bits=64, base_address=0x10)
    assert len(insns) == 1
    expected_target = (0x10 + 7 + disp) & ((1 << 64) - 1)
    assert insns[0].target_address == expected_target
    assert insns[0].comment == f"0x{expected_target:x}"
    assert "0x-" not in (insns[0].comment or "")

    # 32-bit x86 negative relative jump target masks to 32-bit unsigned
    # jmp rel8 (-0x20) at base_address=0x04 -> 0x04 + 2 - 0x20 = -0x1a -> 0xffffffe6
    jmp32 = bytes([0xEB, 0xE0])
    insns32 = disassemble_bytes(jmp32, arch="x86", bits=32, base_address=0x04)
    assert len(insns32) == 1
    assert insns32[0].target_address == 0xFFFFFFE6
    assert insns32[0].target_address <= 0xFFFFFFFF


def test_disassemble_resyncs_past_anti_disassembly_junk_bytes(tmp_path: Path) -> None:
    # x86_64:
    #   0x401000: 90                nop
    #   0x401001: 06                invalid in x86_64 long mode (push es)
    #   0x401002: 07                invalid in x86_64 long mode (pop es)
    #   0x401003: b8 37 13 00 00    mov eax, 0x1337
    #   0x401008: c3                ret
    code = bytes.fromhex("900607b837130000c3")

    insns = disassemble_bytes(code, arch="x86_64", base_address=0x401000)
    assert [i.mnemonic for i in insns] == ["nop", ".byte", ".byte", "mov", "ret"]

    assert insns[1].address == 0x401001
    assert insns[1].op_str == "0x06"
    assert insns[1].bytes_hex == "06"
    assert insns[1].size == 1
    assert insns[1].comment == "invalid/unrecognized opcode"

    assert insns[2].address == 0x401002
    assert insns[2].op_str == "0x07"
    assert insns[2].size == 1

    assert insns[3].address == 0x401003
    assert insns[3].mnemonic == "mov"
    assert "0x1337" in insns[3].op_str
    assert insns[4].address == 0x401008
    assert insns[4].mnemonic == "ret"

    # Opt-out resync_on_invalid=False stops before junk bytes
    stopped = disassemble_bytes(code, arch="x86_64", base_address=0x401000, resync_on_invalid=False)
    assert [i.mnemonic for i in stopped] == ["nop"]

    # Also verify disassemble_sample forwards resync_on_invalid cleanly
    sample_path = tmp_path / "obf.bin"
    sample_path.write_bytes(code)
    meta = parse_binary_metadata(sample_path)
    sample_insns = disassemble_sample(
        sample_path,
        meta,
        file_offset=0,
        address=0x401000,
        byte_length=len(code),
        arch_override="x86_64",
    )
    assert [i.mnemonic for i in sample_insns] == ["nop", ".byte", ".byte", "mov", "ret"]
