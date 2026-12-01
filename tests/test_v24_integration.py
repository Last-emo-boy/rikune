"""End-to-end Wave 5 integration tests for v2.4.0 CLI/Engine/MCP primitives."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from rikune.cli import app


def _uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def _sec(sec_id: int, body: bytes) -> bytes:
    return bytes([sec_id]) + _uleb(len(body)) + body


def _build_minimal_wasm() -> bytes:
    # Exported `xor_add(a: i32, b: i32) -> i32`: (a ^ b) + 1
    # Type section: 1 type (i32, i32) -> (i32)
    t_sec = _sec(1, b"\x01\x60\x02\x7f\x7f\x01\x7f")
    # Function section: 1 func using type 0
    f_sec = _sec(3, b"\x01\x00")
    # Memory section: 1 page
    m_sec = _sec(5, b"\x01\x00\x01")
    # Export section: "xor_add" -> func 0
    exp_name = b"xor_add"
    e_sec = _sec(7, b"\x01" + _uleb(len(exp_name)) + exp_name + b"\x00\x00")
    # Code section: 0 locals, local.get 0, local.get 1, i32.xor, i32.const 1, i32.add, end
    body = b"\x00\x20\x00\x20\x01\x73\x41\x01\x6a\x0b"
    c_sec = _sec(10, b"\x01" + _uleb(len(body)) + body)
    return b"\x00asm\x01\x00\x00\x00" + t_sec + f_sec + m_sec + e_sec + c_sec


def test_cli_wasm_disasm_and_emulate(tmp_path: Path, monkeypatch: object) -> None:
    runner = CliRunner()
    monkeypatch.setenv("RIKUNE_HOME", str(tmp_path / "home"))  # type: ignore[attr-defined]
    wasm_path = tmp_path / "mod.wasm"
    wasm_path.write_bytes(_build_minimal_wasm())

    r_dis = runner.invoke(app, ["wasm", str(wasm_path), "xor_add", "--action", "disasm", "--json"])
    assert r_dis.exit_code == 0, r_dis.output
    dis_data = json.loads(r_dis.output)
    assert dis_data["kind"] == "wasm_disasm"
    assert any(i["mnemonic"] == "i32.xor" for i in dis_data["instructions"])

    r_emu = runner.invoke(
        app,
        [
            "wasm",
            str(wasm_path),
            "xor_add",
            "--action",
            "emulate",
            "--arg",
            "0x10",
            "--arg",
            "0x05",
            "--json",
        ],
    )
    assert r_emu.exit_code == 0, r_emu.output
    emu_data = json.loads(r_emu.output)
    assert emu_data["ok"] is True
    assert emu_data["return_values"] == [0x16]


def test_cli_fuzz_and_semantic_diff_and_jni_scan(
    compiled_crackme: Path, tmp_path: Path, monkeypatch: object
) -> None:
    runner = CliRunner()
    monkeypatch.setenv("RIKUNE_HOME", str(tmp_path / "home"))  # type: ignore[attr-defined]

    r_fuzz = runner.invoke(
        app,
        ["fuzz", str(compiled_crackme), "validate_candidate", "--iters", "25", "--printable", "--json"],
    )
    assert r_fuzz.exit_code == 0, r_fuzz.output
    fz = json.loads(r_fuzz.output)
    assert fz["ok"] is True
    assert fz["unique_pcs"] >= 1

    r_diff = runner.invoke(
        app,
        [
            "diff",
            str(compiled_crackme),
            str(compiled_crackme),
            "--backend",
            "fast",
            "--semantic",
            "validate_candidate",
            "--json",
        ],
    )
    assert r_diff.exit_code == 0, r_diff.output
    sem = json.loads(r_diff.output)
    assert sem["added_calls"] == []
    assert sem["removed_calls"] == []

    r_jni = runner.invoke(app, ["jni", str(compiled_crackme), "--mode", "scan_exports", "--json"])
    assert r_jni.exit_code == 0, r_jni.output
    jni = json.loads(r_jni.output)
    assert jni["kind"] == "jni_exports"
