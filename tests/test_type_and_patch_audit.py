"""Unit tests for Lane 1 (v2.6.0): Cross-function C struct recovery and whole-binary patch audit."""

from __future__ import annotations

from rikune.core.models import BasicBlock, BinaryDiffEntry, BinaryDiffResult, CfgResult
from rikune.graph.patch_diff import (
    RankedPatchFunction,
    WholeBinaryPatchAudit,
    audit_binary_patches,
)
from rikune.graph.type_recovery import (
    RecoveredField,
    RecoveredStruct,
    TypeRecoveryReport,
    recover_struct_types,
)

# ---------------------------------------------------------------------------
# Cross-Function Struct & Type Recovery Tests
# ---------------------------------------------------------------------------


def test_type_recovery_x86_64_cross_function_semantics_and_padding() -> None:
    """Recover a single clustered x86_64 struct across 3 functions with API hints & gap padding."""
    cfg_init = CfgResult(
        backend="fast_native",
        address=0x401000,
        name="init_session",
        blocks=[
            BasicBlock(
                address=0x401000,
                size=0x50,
                instructions=[
                    "0x401000: push rbp",
                    "0x401001: mov rbp, rsp",
                    "0x401004: mov rbx, rdi",
                    "0x401007: mov [rbp - 0x8], rdi",
                    "0x40100b: mov byte ptr [rbx + 0x0], al",
                    "0x40100e: mov word ptr [rbx + 0x2], cx",
                    "0x401012: mov dword ptr [rbx + 0x4], edx",
                    "0x401015: mov rdi, [rbx + 0x8]",
                    "0x401019: call strlen",
                    # Reload base pointer from stack spill [rbp - 0x8]
                    "0x40101e: mov rax, [rbp - 0x8]",
                    "0x401022: lea rdi, [rax + 0x20]",
                    "0x401026: call strlen",
                    "0x40102b: mov qword ptr [rbx + 0x60], r13",
                    "0x40102f: ret",
                ],
            )
        ],
    )

    cfg_copy = CfgResult(
        backend="fast_native",
        address=0x402000,
        name="copy_payload",
        blocks=[
            BasicBlock(
                address=0x402000,
                size=0x30,
                instructions=[
                    "0x402000: mov r12, rdi",
                    "0x402003: mov rdi, [r12 + 0x8]",
                    "0x402007: call puts",
                    "0x40200c: mov rdi, [r12 + 0x60]",
                    "0x402010: mov rdx, [r12 + 0x68]",
                    "0x402014: call memcpy",
                    "0x402019: ret",
                ],
            )
        ],
    )

    cfg_validate = CfgResult(
        backend="fast_native",
        address=0x403000,
        name="validate_and_check",
        blocks=[
            BasicBlock(
                address=0x403000,
                size=0x28,
                instructions=[
                    # Same struct passed as arg2 (rsi)
                    "0x403000: mov r14, rsi",
                    "0x403003: mov rdx, [r14 + 0x68]",
                    "0x403007: mov rax, [r14 + 0x70]",
                    "0x40300b: test rax, rax",
                    "0x40300e: je 0x403030",
                ],
                jump_target=0x403030,
                fail_target=0x403018,
            ),
            BasicBlock(
                address=0x403018,
                size=0x18,
                instructions=[
                    "0x403018: mov ecx, [rax + 0x0]",
                    "0x40301b: mov eax, dword ptr [r14 + 0x78]",
                    "0x40301f: cmp eax, 0",
                    "0x403022: jl 0x403030",
                ],
                jump_target=0x403030,
                fail_target=0x403028,
            ),
            BasicBlock(
                address=0x403028,
                size=0x8,
                instructions=["0x403028: xor eax, eax", "0x40302a: ret"],
            ),
            BasicBlock(
                address=0x403030,
                size=0x8,
                instructions=["0x403030: mov eax, -1", "0x403035: ret"],
            ),
        ],
    )

    report = recover_struct_types(
        [cfg_init, cfg_copy, cfg_validate],
        base_name="session_ctx",
    )
    assert isinstance(report, TypeRecoveryReport)
    assert report.functions_analyzed == 3
    assert len(report.structs) == 1

    st = report.structs[0]
    assert isinstance(st, RecoveredStruct)
    assert st.name == "session_ctx"
    assert set(st.functions) == {"init_session", "copy_payload", "validate_and_check"}

    by_off = {f.offset: f for f in st.fields}
    assert all(isinstance(f, RecoveredField) for f in st.fields)

    assert by_off[0x0].size == 1
    assert by_off[0x0].inferred_type == "uint8_t"
    assert "write" in by_off[0x0].access_modes

    assert by_off[0x2].size == 2
    assert by_off[0x2].inferred_type == "uint16_t"

    assert by_off[0x4].size == 4
    assert by_off[0x4].inferred_type == "uint32_t"

    assert by_off[0x8].offset_hex == "0x8"
    assert by_off[0x8].size == 8
    assert by_off[0x8].inferred_type == "char *"
    assert by_off[0x8].access_count >= 2
    assert any("strlen" in ev for ev in by_off[0x8].evidence)

    # Inline buffer via LEA at 0x20 with next field at 0x60 -> char[64]
    assert by_off[0x20].inferred_type == "char[64]"
    assert by_off[0x20].size == 64

    # Passed as arg1 to memcpy -> void *
    assert by_off[0x60].inferred_type == "void *"
    assert by_off[0x60].access_modes == ["read", "write"]

    # Passed as arg3 to memcpy -> size_t
    assert by_off[0x68].inferred_type == "size_t"
    assert any("memcpy" in ev for ev in by_off[0x68].evidence)

    # Compared against 0 and dereferenced -> void *
    assert by_off[0x70].inferred_type == "void *"
    assert any("dereferenced" in ev for ev in by_off[0x70].evidence)

    # Signed comparison on 4-byte field -> int32_t
    assert by_off[0x78].inferred_type == "int32_t"
    assert by_off[0x78].size == 4

    assert st.total_size == 0x7C

    # Explicit gap padding for 0x1..0x2 (1B) and 0x10..0x20 (16B)
    assert "_pad_0x1[1]" in st.c_definition
    assert "_pad_0x10[16]" in st.c_definition
    assert "typedef struct session_ctx {" in st.c_definition
    assert "char buf_0x20[64];" in st.c_definition
    assert "#include <stdint.h>" in report.combined_c_header
    assert "#include <stddef.h>" in report.combined_c_header
    assert st.c_definition in report.combined_c_header

    # IDA Python snippet
    assert 'idc.add_struc(-1, "session_ctx", 0)' in st.ida_python_snippet
    assert "idc.add_struc_member(" in st.ida_python_snippet
    assert len(report.summary) >= 2


def test_type_recovery_arm64_cross_function_and_inline_buffer() -> None:
    """Recover an ARM64 struct across two functions using x19/x20 copies, ldrb/ldrh/ldr, strlen/memcpy/strncpy."""
    cfg_a = CfgResult(
        backend="fast_native",
        address=0x8000,
        name="arm_inspect",
        blocks=[
            BasicBlock(
                address=0x8000,
                size=0x30,
                instructions=[
                    "0x8000: mov x19, x0",
                    "0x8004: ldr x0, [x19, #0x0]",
                    "0x8008: bl strlen",
                    "0x800c: ldrb w1, [x19, #0x8]",
                    "0x8010: ldrh w2, [x19, #0xa]",
                    "0x8014: ldr w3, [x19, #0x10]",
                    "0x8018: ret",
                ],
            )
        ],
    )

    cfg_b = CfgResult(
        backend="fast_native",
        address=0x9000,
        name="arm_copy_and_free",
        blocks=[
            BasicBlock(
                address=0x9000,
                size=0x38,
                instructions=[
                    "0x9000: mov x20, x0",
                    "0x9004: ldr x0, [x20, #0x0]",
                    "0x9008: bl puts",
                    "0x900c: ldr x0, [x20, #0x18]",
                    "0x9010: ldr x2, [x20, #0x20]",
                    "0x9014: bl memcpy",
                    "0x9018: mov w2, #0x20",
                    "0x901c: add x0, x20, #0x28",
                    "0x9020: bl strncpy",
                    "0x9024: ldr x0, [x20, #0x18]",
                    "0x9028: bl free",
                    "0x902c: ret",
                ],
            )
        ],
    )

    report = recover_struct_types([cfg_a, cfg_b], base_name="arm_packet")
    assert report.functions_analyzed == 2
    assert len(report.structs) == 1

    st = report.structs[0]
    assert st.name == "arm_packet"
    assert set(st.functions) == {"arm_inspect", "arm_copy_and_free"}

    by_off = {f.offset: f for f in st.fields}
    assert by_off[0x0].inferred_type == "char *"
    assert by_off[0x8].inferred_type == "uint8_t"
    assert by_off[0xA].inferred_type == "uint16_t"
    assert by_off[0x10].inferred_type == "uint32_t"
    assert by_off[0x18].inferred_type == "void *"
    assert by_off[0x20].inferred_type == "size_t"
    assert by_off[0x28].inferred_type == "char[32]"
    assert by_off[0x28].size == 32

    # Gap between 0xc and 0x10 (4B) and between 0x14 and 0x18 (4B)
    assert "_pad_0xc[4]" in st.c_definition
    assert "_pad_0x14[4]" in st.c_definition
    assert "char buf_0x28[32];" in st.c_definition
    assert "idc.add_struc" in st.ida_python_snippet
    assert "idc.add_struc_member" in st.ida_python_snippet


def test_type_recovery_distinct_incompatible_structs_and_empty() -> None:
    """Incompatible (offset, size) layouts stay in distinct structs; pure arithmetic yields empty."""
    cfg_small = CfgResult(
        backend="fast_native",
        address=0x1000,
        name="read_u32_pair",
        blocks=[
            BasicBlock(
                address=0x1000,
                size=0x10,
                instructions=[
                    "0x1000: mov eax, dword ptr [rdi + 0x0]",
                    "0x1003: add eax, dword ptr [rdi + 0x4]",
                    "0x1006: ret",
                ],
            )
        ],
    )
    cfg_ptr = CfgResult(
        backend="fast_native",
        address=0x2000,
        name="read_ptr_struct",
        blocks=[
            BasicBlock(
                address=0x2000,
                size=0x10,
                instructions=[
                    "0x2000: mov rax, qword ptr [rdi + 0x0]",
                    "0x2004: mov rdx, qword ptr [rdi + 0x8]",
                    "0x2008: cmp rdx, 0x400",
                    "0x200f: ja 0x2020",
                ],
                jump_target=0x2020,
                fail_target=0x2018,
            ),
            BasicBlock(address=0x2018, size=0x4, instructions=["0x2018: ret"]),
            BasicBlock(address=0x2020, size=0x4, instructions=["0x2020: xor eax, eax", "0x2022: ret"]),
        ],
    )
    cfg_pure = CfgResult(
        backend="fast_native",
        address=0x3000,
        name="pure_math",
        blocks=[
            BasicBlock(
                address=0x3000,
                size=0x8,
                instructions=["0x3000: lea eax, [rdi + rsi]", "0x3003: ret"],
            )
        ],
    )

    rep = recover_struct_types([cfg_small, cfg_ptr, cfg_pure], base_name="rec")
    assert rep.functions_analyzed == 3
    assert len(rep.structs) == 2
    assert {s.name for s in rep.structs} == {"rec_0", "rec_1"}
    # Unsigned 64-bit bounds check infers size_t at offset 0x8
    ptr_struct = next(s for s in rep.structs if "read_ptr_struct" in s.functions)
    by_off = {f.offset: f for f in ptr_struct.fields}
    assert by_off[0x8].inferred_type == "size_t"

    empty_rep = recover_struct_types([cfg_pure])
    assert empty_rep.functions_analyzed == 1
    assert empty_rep.structs == []
    assert "No struct" in empty_rep.combined_c_header


# ---------------------------------------------------------------------------
# Whole-Binary Semantic Patch Audit Tests
# ---------------------------------------------------------------------------


def test_audit_binary_patches_ranks_cve_fix_above_logging_edit() -> None:
    """Real strcpy->strncpy + bounds-check patch and auth bypass decisively outrank harmless logging."""
    # 1. High-risk CVE patch: strcpy -> strncpy + added bounds check + error return branch
    cfg_copy_old = CfgResult(
        backend="fast_native",
        address=0x401000,
        name="handle_username",
        blocks=[
            BasicBlock(
                address=0x401000,
                size=0x18,
                instructions=[
                    "0x401000: lea rdi, [rbp - 0x40]",
                    "0x401004: call strcpy",
                    "0x401009: xor eax, eax",
                    "0x40100b: ret",
                ],
            )
        ],
    )
    cfg_copy_new = CfgResult(
        backend="fast_native",
        address=0x401000,
        name="handle_username",
        blocks=[
            BasicBlock(
                address=0x401000,
                size=0x10,
                instructions=[
                    "0x401000: cmp rdx, 0x40",
                    "0x401004: ja 0x401030",
                ],
                jump_target=0x401030,
                fail_target=0x401010,
            ),
            BasicBlock(
                address=0x401010,
                size=0x18,
                instructions=[
                    "0x401010: lea rdi, [rbp - 0x40]",
                    "0x401014: call strncpy",
                    "0x401019: xor eax, eax",
                    "0x40101b: ret",
                ],
            ),
            BasicBlock(
                address=0x401030,
                size=0x10,
                instructions=[
                    "0x401030: call err_exit",
                    "0x401035: mov eax, -1",
                    "0x40103a: ret",
                ],
            ),
        ],
    )

    # 2. High-risk auth bypass: send_msg_userauth_failure -> send_msg_userauth_success
    cfg_auth_old = CfgResult(
        backend="fast_native",
        address=0x402000,
        name="svr_auth_pubkey",
        blocks=[
            BasicBlock(
                address=0x402000,
                size=0x10,
                instructions=[
                    "0x402000: call verify_pubkey_sig",
                    "0x402005: test eax, eax",
                    "0x402007: je 0x402030",
                ],
                jump_target=0x402030,
                fail_target=0x402010,
            ),
            BasicBlock(
                address=0x402010,
                size=0x14,
                instructions=[
                    "0x402010: call send_msg_userauth_failure",
                    "0x402015: mov eax, 1",
                    "0x40201a: ret",
                ],
            ),
            BasicBlock(
                address=0x402030,
                size=0x10,
                instructions=[
                    "0x402030: call send_msg_userauth_success",
                    "0x402035: xor eax, eax",
                    "0x402037: ret",
                ],
            ),
        ],
    )
    cfg_auth_new = CfgResult(
        backend="fast_native",
        address=0x402000,
        name="svr_auth_pubkey",
        blocks=[
            BasicBlock(
                address=0x402000,
                size=0x10,
                instructions=[
                    "0x402000: call verify_pubkey_sig",
                    "0x402005: test eax, eax",
                    "0x402007: je 0x402030",
                ],
                jump_target=0x402030,
                fail_target=0x402010,
            ),
            BasicBlock(
                address=0x402010,
                size=0x14,
                instructions=[
                    "0x402010: call send_msg_userauth_success",
                    "0x402015: xor eax, eax",
                    "0x402017: ret",
                ],
            ),
            BasicBlock(
                address=0x402030,
                size=0x10,
                instructions=[
                    "0x402030: call send_msg_userauth_success",
                    "0x402035: xor eax, eax",
                    "0x402037: ret",
                ],
            ),
        ],
    )

    # 3. Medium/Low constant limit edit: 0x200 -> 0x100
    cfg_const_old = CfgResult(
        backend="fast_native",
        address=0x403000,
        name="check_buf_cap",
        blocks=[
            BasicBlock(
                address=0x403000,
                size=0x10,
                instructions=["0x403000: cmp rdi, 0x200", "0x403007: ja 0x403020"],
                jump_target=0x403020,
                fail_target=0x403010,
            ),
            BasicBlock(address=0x403010, size=0x8, instructions=["0x403010: xor eax, eax", "0x403012: ret"]),
            BasicBlock(address=0x403020, size=0x8, instructions=["0x403020: mov eax, -1", "0x403025: ret"]),
        ],
    )
    cfg_const_new = CfgResult(
        backend="fast_native",
        address=0x403000,
        name="check_buf_cap",
        blocks=[
            BasicBlock(
                address=0x403000,
                size=0x10,
                instructions=["0x403000: cmp rdi, 0x100", "0x403007: ja 0x403020"],
                jump_target=0x403020,
                fail_target=0x403010,
            ),
            BasicBlock(address=0x403010, size=0x8, instructions=["0x403010: xor eax, eax", "0x403012: ret"]),
            BasicBlock(address=0x403020, size=0x8, instructions=["0x403020: mov eax, -1", "0x403025: ret"]),
        ],
    )

    # 4. Harmless logging edit: added log_info call only
    cfg_log_old = CfgResult(
        backend="fast_native",
        address=0x404000,
        name="print_banner",
        blocks=[
            BasicBlock(
                address=0x404000,
                size=0x10,
                instructions=[
                    '0x404000: lea rdi, [rip + 0x100] ; "v1.0"',
                    "0x404007: call puts",
                    "0x40400c: ret",
                ],
            )
        ],
    )
    cfg_log_new = CfgResult(
        backend="fast_native",
        address=0x404000,
        name="print_banner",
        blocks=[
            BasicBlock(
                address=0x404000,
                size=0x18,
                instructions=[
                    '0x404000: lea rdi, [rip + 0x100] ; "v1.1"',
                    "0x404007: call log_info",
                    "0x40400c: call puts",
                    "0x404011: ret",
                ],
            )
        ],
    )

    entries = [
        BinaryDiffEntry(status="modified", name_a="print_banner", addr_a=0x404000, name_b="print_banner", addr_b=0x404000, similarity=0.92),
        BinaryDiffEntry(status="modified", name_a="check_buf_cap", addr_a=0x403000, name_b="check_buf_cap", addr_b=0x403000, similarity=0.95),
        BinaryDiffEntry(status="modified", name_a="svr_auth_pubkey", addr_a=0x402000, name_b="svr_auth_pubkey", addr_b=0x402000, similarity=0.88),
        BinaryDiffEntry(status="modified", name_a="handle_username", addr_a=0x401000, name_b="handle_username", addr_b=0x401000, similarity=0.65),
        BinaryDiffEntry(status="matched", name_a="unchanged_fn", addr_a=0x405000, name_b="unchanged_fn", addr_b=0x405000, similarity=1.0),
    ]
    diff_result = BinaryDiffResult(
        sample_a="app_v1.elf",
        sample_b="app_v2.elf",
        backend="fast_native",
        summary={"matched": 1, "modified": 4},
        entries=entries,
    )

    # Deliberately pass harmless logging first to ensure ranking sorts by risk_score descending
    cfg_pairs = [
        (entries[0], cfg_log_old, cfg_log_new),
        (entries[1], cfg_const_old, cfg_const_new),
        (entries[2], cfg_auth_old, cfg_auth_new),
        (entries[3], cfg_copy_old, cfg_copy_new),
    ]

    audit = audit_binary_patches(diff_result, cfg_pairs, top_k=15)
    assert isinstance(audit, WholeBinaryPatchAudit)
    assert audit.sample_a == "app_v1.elf"
    assert audit.sample_b == "app_v2.elf"
    assert audit.total_modified_functions == 4
    assert audit.audited_functions == 4
    assert audit.high_risk_count == 2  # handle_username and svr_auth_pubkey
    assert len(audit.ranked_functions) == 4
    assert all(isinstance(r, RankedPatchFunction) for r in audit.ranked_functions)

    # Strict descending order: handle_username > svr_auth_pubkey > check_buf_cap > print_banner
    assert [r.name_b for r in audit.ranked_functions] == [
        "handle_username",
        "svr_auth_pubkey",
        "check_buf_cap",
        "print_banner",
    ]

    # #1 must be handle_username (strcpy->strncpy + bounds check + error branch = 90)
    top = audit.ranked_functions[0]
    assert top.name_b == "handle_username"
    assert top.risk_level == "high"
    assert top.risk_score >= 90.0
    assert "bounds_check_added" in top.categories
    assert "dangerous_api_replaced" in top.categories
    assert "error_branch_added" in top.categories
    assert top.diff_summary is not None

    # Harmless logging edit must rank dead last with info level and 0 score
    bottom = audit.ranked_functions[-1]
    assert bottom.name_b == "print_banner"
    assert bottom.risk_level == "info"
    assert bottom.risk_score == 0.0
    assert top.risk_score > bottom.risk_score

    # Auth bypass must be high risk with auth_logic_changed
    auth_item = next(r for r in audit.ranked_functions if r.name_b == "svr_auth_pubkey")
    assert auth_item.risk_level == "high"
    assert "auth_logic_changed" in auth_item.categories

    # Constant edit must record constant_changed
    const_item = next(r for r in audit.ranked_functions if r.name_b == "check_buf_cap")
    assert "constant_changed" in const_item.categories

    # Summary is concise and informative
    assert len(audit.summary) >= 2
    assert "app_v1.elf" in audit.summary[0]

    # Verify top_k limiting
    audit_top2 = audit_binary_patches(diff_result, cfg_pairs, top_k=2)
    assert len(audit_top2.ranked_functions) == 2
    assert audit_top2.ranked_functions[0].name_b == "handle_username"


def test_audit_binary_patches_null_check_and_fortified_api_replacements() -> None:
    """Verify null_check_added, sprintf->snprintf, and memcpy->__memcpy_chk detection."""
    cfg_null_old = CfgResult(
        backend="fast_native",
        address=0x5000,
        name="deref_node",
        blocks=[
            BasicBlock(
                address=0x5000,
                size=0x10,
                instructions=[
                    "0x5000: mov rax, [rdi + 0x8]",
                    "0x5004: ret",
                ],
            )
        ],
    )
    cfg_null_new = CfgResult(
        backend="fast_native",
        address=0x5000,
        name="deref_node",
        blocks=[
            BasicBlock(
                address=0x5000,
                size=0x10,
                instructions=[
                    "0x5000: test rdi, rdi",
                    "0x5003: je 0x5020",
                ],
                jump_target=0x5020,
                fail_target=0x5010,
            ),
            BasicBlock(
                address=0x5010,
                size=0x8,
                instructions=["0x5010: mov rax, [rdi + 0x8]", "0x5014: ret"],
            ),
            BasicBlock(
                address=0x5020,
                size=0x8,
                instructions=["0x5020: xor eax, eax", "0x5022: ret"],
            ),
        ],
    )

    cfg_fmt_old = CfgResult(
        backend="fast_native",
        address=0x6000,
        name="build_msg",
        blocks=[
            BasicBlock(
                address=0x6000,
                size=0x10,
                instructions=[
                    "0x6000: call sprintf",
                    "0x6005: call memcpy",
                    "0x600a: ret",
                ],
            )
        ],
    )
    cfg_fmt_new = CfgResult(
        backend="fast_native",
        address=0x6000,
        name="build_msg",
        blocks=[
            BasicBlock(
                address=0x6000,
                size=0x10,
                instructions=[
                    "0x6000: call snprintf",
                    "0x6005: call __memcpy_chk",
                    "0x600a: ret",
                ],
            )
        ],
    )

    e1 = BinaryDiffEntry(status="modified", name_a="deref_node", addr_a=0x5000, name_b="deref_node", addr_b=0x5000, similarity=0.7)
    e2 = BinaryDiffEntry(status="modified", name_a="build_msg", addr_a=0x6000, name_b="build_msg", addr_b=0x6000, similarity=0.8)
    diff_res = BinaryDiffResult(
        sample_a="lib_old.so",
        sample_b="lib_new.so",
        backend="fast_native",
        summary={"modified": 2},
        entries=[e1, e2],
    )

    audit = audit_binary_patches(diff_res, [(e1, cfg_null_old, cfg_null_new), (e2, cfg_fmt_old, cfg_fmt_new)])
    by_name = {r.name_b: r for r in audit.ranked_functions}

    assert "null_check_added" in by_name["deref_node"].categories
    assert by_name["deref_node"].risk_level == "high"  # 40 (null check) + 15 (early return block)

    assert "dangerous_api_replaced" in by_name["build_msg"].categories
    assert by_name["build_msg"].risk_score >= 35.0
    assert by_name["build_msg"].risk_level == "medium"
