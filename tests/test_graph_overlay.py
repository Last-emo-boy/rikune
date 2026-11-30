"""Tests for live symbol overlay and call-graph ranking/slicing."""

from __future__ import annotations

from rikune.core.models import AnnotationRecord, DecompileResult, FunctionInfo
from rikune.graph.overlay import apply_overlay_to_decompile, apply_overlay_to_functions
from rikune.graph.slicer import rank_functions


def test_live_overlay_injects_renames_and_verified_values() -> None:
    fns = [
        FunctionInfo(address=0x401000, name="sub_401000", size=120, callees_count=2),
        FunctionInfo(address=0x401200, name="sub_401200", size=90, callers_count=1),
    ]
    anns = [
        AnnotationRecord(
            id="a1",
            sample_sha256="abc",
            address=0x401000,
            kind="rename",
            value="decrypt_stage2",
            verified=True,
            source="analyst",
        ),
        AnnotationRecord(
            id="a2",
            sample_sha256="abc",
            address=0x401000,
            kind="decoded_value",
            value="ret=0x1 | arg0='FLAG{OK}'",
            verified=True,
            source="unicorn",
        ),
        AnnotationRecord(
            id="a3",
            sample_sha256="abc",
            address=0x401200,
            kind="rename",
            value="xor_helper",
            verified=False,
            source="analyst",
        ),
        AnnotationRecord(
            id="a4",
            sample_sha256="abc",
            address=0x401000,
            kind="tag",
            value="crypto",
            verified=True,
            source="analyst",
        ),
    ]

    overlaid_fns = apply_overlay_to_functions(fns, anns)
    assert overlaid_fns[0].display_name == "decrypt_stage2"
    assert "crypto" in overlaid_fns[0].tags

    dec = DecompileResult(
        backend="rizin",
        address=0x401000,
        name="sub_401000",
        pseudocode="int sub_401000(char *buf) {\n  return sub_401200(buf);\n}",
    )
    overlaid = apply_overlay_to_decompile(dec, anns, known_functions=fns)
    assert overlaid.display_name == "decrypt_stage2"
    assert "xor_helper /* 0x401200 */" in overlaid.pseudocode
    assert "[VERIFIED] DECODED (unicorn): ret=0x1 | arg0='FLAG{OK}'" in overlaid.pseudocode
    assert len(overlaid.applied_annotations) >= 3


def test_rank_functions_prioritizes_real_logic_over_imports() -> None:
    fns = [
        FunctionInfo(address=0x1000, name="sym.imp.printf", size=12, is_import=True),
        FunctionInfo(address=0x2000, name="validate_license", size=240, callers_count=1, callees_count=3),
        FunctionInfo(address=0x3000, name="tiny_stub", size=8, is_thunk=True),
    ]
    ranked = rank_functions(fns)
    assert ranked[0].name == "validate_license"
    assert ranked[-1].is_import is True
