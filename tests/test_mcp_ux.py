"""Tests for externalized API hash dictionary data and native MCP prompts & resources."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

import pytest
from mcp.types import GetPromptResult, TextContent

from rikune.engine import RikuneEngine
from rikune.mcp_server import create_mcp_server
from rikune.verify.api_hash import _API_NAMES_PATH, COMMON_API_NAMES


def test_common_api_names_loaded_from_data_file() -> None:
    assert _API_NAMES_PATH.is_file()
    assert _API_NAMES_PATH.name == "api_names.txt"

    # Also verify package resource lookup works for wheel distributions.
    resource_text = (
        resources.files("rikune.verify")
        .joinpath("data", "api_names.txt")
        .read_text(encoding="utf-8")
    )
    assert resource_text == _API_NAMES_PATH.read_text(encoding="utf-8")
    assert any(line.strip().startswith("#") for line in resource_text.splitlines())

    assert isinstance(COMMON_API_NAMES, tuple)
    assert len(COMMON_API_NAMES) >= 300
    assert len(COMMON_API_NAMES) == len(set(COMMON_API_NAMES))
    assert all(name and name == name.strip() and not name.startswith("#") for name in COMMON_API_NAMES)
    assert "VirtualAlloc" in COMMON_API_NAMES
    assert "LoadLibraryA" in COMMON_API_NAMES
    assert "dlopen" in COMMON_API_NAMES


@pytest.mark.asyncio
async def test_mcp_tool_catalog_matches_registered_tools(engine: RikuneEngine) -> None:
    server = create_mcp_server(engine)
    tools = await server.list_tools()
    assert len(tools) == 51

    res = await server.call_tool("tool_search", {"query": "", "limit": 100})
    assert not res.is_error
    assert res.structured_content is not None
    catalog_names = {m["name"] for m in res.structured_content["matches"]}
    assert catalog_names == {t.name for t in tools}


@pytest.mark.asyncio
async def test_mcp_native_prompts_list_and_render(engine: RikuneEngine) -> None:
    server = create_mcp_server(engine)
    prompts = await server.list_prompts()
    by_name = {p.name: p for p in prompts}

    assert set(by_name.keys()) == {
        "triage-binary",
        "decrypt-and-verify",
        "diff-security-patch",
    }

    assert [a.name for a in (by_name["triage-binary"].arguments or [])] == ["path"]
    assert [a.name for a in (by_name["decrypt-and-verify"].arguments or [])] == ["sample", "target"]
    assert [a.name for a in (by_name["diff-security-patch"].arguments or [])] == [
        "sample_a",
        "sample_b",
    ]

    triage_res = await server.get_prompt("triage-binary", {"path": "/samples/suspect.exe"})
    assert isinstance(triage_res, GetPromptResult)
    assert len(triage_res.messages) == 1
    assert isinstance(triage_res.messages[0].content, TextContent)
    triage_text = triage_res.messages[0].content.text
    assert "/samples/suspect.exe" in triage_text
    assert "sample_open" in triage_text
    assert "static_triage" in triage_text
    assert "yara_scan" in triage_text
    assert "call_graph_slice" in triage_text
    assert '"suspicious", "crypto"' in triage_text

    decrypt_res = await server.get_prompt(
        "decrypt-and-verify", {"sample": "deadbeef1234", "target": "sub_401200"}
    )
    assert isinstance(decrypt_res, GetPromptResult)
    assert len(decrypt_res.messages) == 1
    assert isinstance(decrypt_res.messages[0].content, TextContent)
    decrypt_text = decrypt_res.messages[0].content.text
    assert "deadbeef1234" in decrypt_text
    assert "sub_401200" in decrypt_text
    assert "function_decompile" in decrypt_text
    assert "emulate_batch_decrypt" in decrypt_text
    assert "emulate_function" in decrypt_text
    assert "[VERIFIED]" in decrypt_text
    assert "export_annotations" in decrypt_text

    diff_res = await server.get_prompt(
        "diff-security-patch", {"sample_a": "aaa111", "sample_b": "bbb222"}
    )
    assert isinstance(diff_res, GetPromptResult)
    assert len(diff_res.messages) == 1
    assert isinstance(diff_res.messages[0].content, TextContent)
    diff_text = diff_res.messages[0].content.text
    assert "aaa111" in diff_text
    assert "bbb222" in diff_text
    assert "binary_diff" in diff_text
    assert "function_decompile" in diff_text


@pytest.mark.asyncio
async def test_mcp_read_only_resources_and_live_report(
    engine: RikuneEngine,
    compiled_crackme: Path,
) -> None:
    server = create_mcp_server(engine)

    resources_list = await server.list_resources()
    templates_list = await server.list_resource_templates()

    static_uris = {str(r.uri) for r in resources_list}
    template_uris = {t.uri_template for t in templates_list}
    assert static_uris == {"rikune://status", "rikune://samples"}
    assert template_uris == {"rikune://sample/{sha256}/report.md"}

    # 1. Live engine status resource
    status_items = list(await server.read_resource("rikune://status"))
    assert len(status_items) == 1
    assert status_items[0].mime_type == "application/json"
    assert isinstance(status_items[0].content, str)
    status_payload = json.loads(status_items[0].content)
    assert status_payload["verification"]["unicorn"] is True
    assert status_payload["sample_count"] == 0

    # 2. Workspace samples resource before and after opening a sample
    samples_before = list(await server.read_resource("rikune://samples"))
    assert len(samples_before) == 1
    assert samples_before[0].mime_type == "application/json"
    assert isinstance(samples_before[0].content, str)
    assert json.loads(samples_before[0].content) == []

    sample = engine.open_sample(compiled_crackme)
    samples_after = list(await server.read_resource("rikune://samples"))
    assert len(samples_after) == 1
    assert isinstance(samples_after[0].content, str)
    sample_list_payload = json.loads(samples_after[0].content)
    assert isinstance(sample_list_payload, list)
    assert len(sample_list_payload) == 1
    assert sample_list_payload[0]["sha256"] == sample.sha256

    # 3. Live Markdown report resource template reflects new verified annotations immediately
    engine.annotate(
        sample.sha256,
        address=0x401000,
        kind="decoded_value",
        value="secret_c2_endpoint",
        verified=True,
        source="unicorn",
    )

    report_uri = f"rikune://sample/{sample.sha256}/report.md"
    report_items = list(await server.read_resource(report_uri))
    assert len(report_items) == 1
    assert report_items[0].mime_type == "text/markdown"
    assert isinstance(report_items[0].content, str)
    report_md = report_items[0].content
    assert sample.sha256 in report_md
    assert "VERIFIED" in report_md
    assert "secret_c2_endpoint" in report_md
