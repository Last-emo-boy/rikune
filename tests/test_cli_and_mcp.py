"""Tests for the Typer CLI and thin FastMCP/MCPServer tool surface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rikune.cli import app
from rikune.engine import RikuneEngine
from rikune.mcp_server import create_mcp_server

runner = CliRunner()


def test_cli_status_and_triage_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    compiled_crackme: Path,
) -> None:
    monkeypatch.setenv("RIKUNE_HOME", str(tmp_path / "cli_home"))

    res_status = runner.invoke(app, ["status", "--json"])
    assert res_status.exit_code == 0, res_status.output
    status_data = json.loads(res_status.output)
    assert status_data["verification"]["unicorn"] is True

    res_triage = runner.invoke(app, ["triage", str(compiled_crackme), "--json"])
    assert res_triage.exit_code == 0, res_triage.output
    triage_data = json.loads(res_triage.output)
    assert triage_data["metadata"]["bits"] == 64


@pytest.mark.asyncio
async def test_mcp_server_tool_surface_and_calls(
    engine: RikuneEngine,
    compiled_crackme: Path,
) -> None:
    server = create_mcp_server(engine)
    tools = await server.list_tools()
    tool_names = {t.name for t in tools}

    expected = {
        "engine_status",
        "sample_open",
        "sample_list",
        "sample_lineage",
        "sample_derive",
        "static_triage",
        "strings_search",
        "memory_read",
        "bytes_search",
        "data_xrefs",
        "carve_payloads",
        "binary_patch",
        "yara_scan",
        "disassemble_bytes",
        "managed_inspect",
        "js_deobfuscate",
        "protocol_inspect",
        "wasm_inspect",
        "functions_list",
        "call_graph_slice",
        "function_decompile",
        "function_xrefs",
        "function_cfg",
        "binary_diff",
        "annotate_symbol",
        "export_annotations",
        "unpack_sample",
        "emulate_function",
        "emulate_trace",
        "emulate_batch_decrypt",
        "resolve_api_hashes",
        "solve_symbolic",
        "solve_z3",
        "crypto_transform",
        "emulate_jni",
        "microfuzz_function",
        "win_inspect",
        "macho_inspect",
        "bundle_inspect",
        "deobf_cfg",
        "recover_types",
        "link_project",
        "taint_audit",
        "slice_trace",
        "audit_report",
        "ai_inspect",
        "kernel_ir_inspect",
        "plugin_manage",
        "job_manage",
        "artifact_read",
        "tool_search",
    }
    assert expected == tool_names
    assert len(tool_names) == 51

    # Invoke tool_search + sample_open + memory_read + static_triage + resolve_api_hashes
    search_res = await server.call_tool("tool_search", {"query": "hexdump u64 table"})
    assert not search_res.is_error
    assert search_res.structured_content is not None
    assert search_res.structured_content["matches"][0]["name"] == "memory_read"

    open_res = await server.call_tool("sample_open", {"path": str(compiled_crackme)})
    assert not open_res.is_error
    payload = open_res.structured_content
    assert payload is not None
    sha = payload["sha256"]

    mem_res = await server.call_tool(
        "memory_read", {"sample": sha, "file_offset": 0, "length": 16, "fmt": "hex"}
    )
    assert not mem_res.is_error
    assert mem_res.structured_content is not None
    assert mem_res.structured_content["actual_length"] == 16

    triage_res = await server.call_tool("static_triage", {"sample": sha})
    assert not triage_res.is_error
    assert triage_res.structured_content is not None
    assert triage_res.structured_content["sample"]["sha256"] == sha

    from rikune.verify.api_hash import compute_api_hash

    va_hash = hex(compute_api_hash("VirtualAlloc", "ror13"))
    hash_res = await server.call_tool(
        "resolve_api_hashes",
        {"sample": sha, "hashes": [va_hash], "algorithms": ["ror13"]},
    )
    assert not hash_res.is_error
    assert hash_res.structured_content is not None
    assert any(m["api_name"] == "VirtualAlloc" for m in hash_res.structured_content["matches"])

    if engine.backends.status().get("rizin"):
        batch_res = await server.call_tool(
            "emulate_batch_decrypt", {"sample": sha, "target": "emit_encoded"}
        )
        assert not batch_res.is_error
        assert batch_res.structured_content is not None
        assert batch_res.structured_content["succeeded"] == 3

        exp_res = await server.call_tool(
            "export_annotations", {"sample": sha, "fmt": "markdown"}
        )
        assert not exp_res.is_error
        assert exp_res.structured_content is not None
        assert "VERIFIED" in exp_res.structured_content["content"]
