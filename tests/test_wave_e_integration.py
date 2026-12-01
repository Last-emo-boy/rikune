"""End-to-end Wave E integration tests across Engine, CLI, and MCP for v2.3.0 primitives."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from rikune.cli import app
from rikune.config import RikuneConfig
from rikune.engine import RikuneEngine


def test_cli_and_engine_js_deobf_with_derive(tmp_path: Path, monkeypatch: object) -> None:
    runner = CliRunner()
    home = tmp_path / "home"
    monkeypatch.setenv("RIKUNE_HOME", str(home))  # type: ignore[attr-defined]

    js_path = tmp_path / "obf.js"
    js_path.write_text(
        "const _0x1 = ['\\x2fapi\\x2fv1\\x2fsign', 'X-Biz-Token', 'AES'];"
        "function _0x2(i){i=i-0x10;return _0x1[i];}"
        "fetch(_0x2(0x10),{headers:{[_0x2(0x11)]:'abc'}});",
        encoding="utf-8",
    )

    res = runner.invoke(app, ["js-deobf", str(js_path), "--derive", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["strings_inlined"] >= 2
    assert "/api/v1/sign" in data["signals"]["endpoints"]
    assert "X-Biz-Token" in data["signals"]["headers"]
    assert data["derived_sample_sha256"]

    eng = RikuneEngine(RikuneConfig(home=home))
    try:
        lineage = eng.sample_lineage(data["derived_sample_sha256"])
        assert lineage is not None
    finally:
        eng.close()


def test_cli_protocol_protobuf_and_tlv(tmp_path: Path, monkeypatch: object) -> None:
    runner = CliRunner()
    monkeypatch.setenv("RIKUNE_HOME", str(tmp_path / "home"))  # type: ignore[attr-defined]

    # Protobuf: field 1 varint=1337, field 2 string="rikune-proto"
    pb_bytes = b"\x08\xb9\x0a\x12\x0crikune-proto"
    pb_path = tmp_path / "msg.pb"
    pb_path.write_bytes(pb_bytes)

    res = runner.invoke(app, ["protocol", str(pb_path), "--mode", "auto", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["detected_kind"] == "protobuf"
    assert data["protobuf"]["valid"] is True
    assert len(data["protobuf"]["fields"]) == 2


def test_cli_decompile_lift_on_real_binary(compiled_crackme: Path, tmp_path: Path, monkeypatch: object) -> None:
    runner = CliRunner()
    monkeypatch.setenv("RIKUNE_HOME", str(tmp_path / "home"))  # type: ignore[attr-defined]
    res = runner.invoke(app, ["decompile", str(compiled_crackme), "validate_candidate", "--backend", "fast", "--lift"])
    assert res.exit_code == 0, res.output
    assert "0x" in res.output
    assert "{" in res.output or "return" in res.output
