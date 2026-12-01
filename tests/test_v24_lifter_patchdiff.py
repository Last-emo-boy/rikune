"""Tests for Wave 1 (v2.4.0): Upgraded CFG lifter and semantic CFG patch diffing."""

from __future__ import annotations

from rikune.core.models import AnnotationRecord, BasicBlock, CfgResult, FunctionInfo
from rikune.graph.lifter import (
    detect_natural_loops,
    infer_abi_from_cfg,
    lift_cfg_to_pseudocode,
    summarize_block,
)
from rikune.graph.patch_diff import (
    SemanticDiffItem,
    SemanticFunctionDiff,
    diff_function_cfgs,
)

# ---------------------------------------------------------------------------
# Upgraded Lifter Tests
# ---------------------------------------------------------------------------


def test_lifter_sysv_struct_fields_stack_locals_and_call_args() -> None:
    """SysV ABI tracking: arg1->field_0x58, callee-saved propagation, stack locals, crypt() args."""
    cfg = CfgResult(
        backend="fast_native",
        address=0x401000,
        name="check_user_pw",
        blocks=[
            BasicBlock(
                address=0x401000,
                size=0x30,
                instructions=[
                    "0x401000: push rbp",
                    "0x401001: mov rbp, rsp",
                    "0x401004: sub rsp, 0x40",
                    "0x401008: mov r12, rdi",
                    "0x40100b: mov rax, [rdi + 0x58]",
                    "0x40100f: mov [rbp - 0x20], rax",
                    "0x401013: mov rdx, [rsp + 0x18]",
                    "0x401018: lea rdi, [rbp - 0x20]",
                    "0x40101c: mov rsi, [r12 + 0x1b0]",
                    "0x401023: call 0x402000",
                    "0x401028: mov [rbp - 0x10], rax",
                    "0x40102c: ret",
                ],
            )
        ],
    )
    known = [FunctionInfo(address=0x402000, name="crypt")]

    pseudo = lift_cfg_to_pseudocode(cfg, known_functions=known)

    assert "local_20 = arg1->field_0x58;" in pseudo
    assert "crypt(local_20, arg1->field_0x1b0, stack_18);" in pseudo
    assert "local_10 = eax;" in pseudo or "local_10 = rax;" in pseudo
    assert "// Struct fields accessed:" in pseudo
    assert "arg1->field_0x58" in pseudo
    assert "arg1->field_0x1b0" in pseudo


def test_lifter_expressions_arithmetic_and_bitwise_tracking() -> None:
    """Verify intra-block expression propagation for add, sub, xor, and, or, shl, shr."""
    blk = BasicBlock(
        address=0x5000,
        size=0x28,
        instructions=[
            "0x5000: mov rax, rdi",
            "0x5003: shl rax, 0x2",
            "0x5007: add rax, rsi",
            "0x500a: xor rax, 0x5a",
            "0x500e: and rax, 0xff",
            "0x5014: shr rax, 0x1",
            "0x5018: or rax, rdx",
            "0x501b: sub rax, rcx",
            "0x501e: ret",
        ],
    )
    summary = summarize_block(
        blk,
        addr_to_name={},
        alias_to_name={},
        anns_by_addr={},
        cfg_block_addrs={0x5000},
        abi="sysv",
    )
    joined = "\n".join(summary.statements)
    assert "arg1 << 0x2" in joined
    assert "arg2" in joined
    assert "0x5a" in joined
    assert "0xff" in joined
    assert "arg3" in joined
    assert "arg4" in joined
    assert summary.is_return is True


def test_lifter_win64_and_arm64_abi_and_struct_stack_formatting() -> None:
    """Verify Win64 (rcx/rdx/r8/r9) and ARM64 (x0..x3, [x0, #0x20], [sp, #0x10]) lifting."""
    win_cfg = CfgResult(
        backend="fast_native",
        address=0x140001000,
        name="win_handler",
        blocks=[
            BasicBlock(
                address=0x140001000,
                size=0x20,
                instructions=[
                    "0x140001000: mov rax, [rcx + 0x28]",
                    "0x140001004: add rax, rdx",
                    "0x140001007: mov [rcx + 0x30], r8",
                    "0x14000100b: cmp r9, 0x10",
                    "0x14000100f: ja 0x140001020",
                ],
                jump_target=0x140001020,
                fail_target=0x140001018,
            ),
            BasicBlock(
                address=0x140001018,
                size=0x8,
                instructions=["0x140001018: ret"],
            ),
            BasicBlock(
                address=0x140001020,
                size=0x8,
                instructions=["0x140001020: xor eax, eax", "0x140001022: ret"],
            ),
        ],
    )
    assert infer_abi_from_cfg(win_cfg) == "win64"
    win_pseudo = lift_cfg_to_pseudocode(win_cfg)
    assert "arg1->field_0x28" in win_pseudo
    assert "arg1->field_0x30 = arg3;" in win_pseudo
    assert "if ((unsigned)arg4 > 0x10)" in win_pseudo

    arm_cfg = CfgResult(
        backend="fast_native",
        address=0x8000,
        name="arm_store_and_call",
        blocks=[
            BasicBlock(
                address=0x8000,
                size=0x20,
                instructions=[
                    "0x8000: ldr x8, [x0, #0x20]",
                    "0x8004: str x8, [sp, #0x10]",
                    "0x8008: ldr x1, [x0, #0x40]",
                    "0x800c: ldr x0, [sp, #0x10]",
                    "0x8010: bl #0x9000",
                    "0x8014: ret",
                ],
            )
        ],
    )
    assert infer_abi_from_cfg(arm_cfg) == "arm64"
    arm_pseudo = lift_cfg_to_pseudocode(
        arm_cfg, known_functions=[FunctionInfo(address=0x9000, name="process_item")]
    )
    assert "stack_10 = arg1->field_0x20;" in arm_pseudo
    assert "process_item(stack_10, arg1->field_0x40);" in arm_pseudo
    assert "arg1->field_0x20" in arm_pseudo
    assert "arg1->field_0x40" in arm_pseudo


def test_lifter_loop_back_edge_recovery_self_and_dominator_loops() -> None:
    """Detect natural back-edges (self-loop while + dominator back-edge when header > latch)."""
    # 1. Self-loop block -> emits /* loop header */ and while (1) { ... continue; // back-edge ... }
    self_loop_cfg = CfgResult(
        backend="fast_native",
        address=0x2000,
        name="spin_loop",
        blocks=[
            BasicBlock(
                address=0x2000,
                size=0x14,
                instructions=[
                    "0x2000: add rbx, 0x1",
                    "0x2004: cmp rbx, rdi",
                    "0x2007: jb 0x2000",
                ],
                jump_target=0x2000,
                fail_target=0x2020,
            ),
            BasicBlock(
                address=0x2020,
                size=0x4,
                instructions=["0x2020: mov rax, rbx", "0x2023: ret"],
            ),
        ],
    )
    self_pseudo = lift_cfg_to_pseudocode(self_loop_cfg)
    assert "/* loop header */" in self_pseudo
    assert "while (1) {" in self_pseudo
    assert "continue; // back-edge to bb_2000" in self_pseudo
    assert "rbx = rbx + 0x1;" in self_pseudo

    # 2. Multi-block dominator loop where header address (0x3040) > latch address (0x3020)
    reordered_loop_cfg = CfgResult(
        backend="fast_native",
        address=0x3000,
        name="reordered_loop",
        blocks=[
            BasicBlock(
                address=0x3000,
                size=0x8,
                instructions=["0x3000: xor r12, r12", "0x3003: jmp 0x3040"],
                jump_target=0x3040,
            ),
            BasicBlock(
                address=0x3040,
                size=0x10,
                instructions=["0x3040: cmp r12, 0x10", "0x3044: jae 0x3060"],
                jump_target=0x3060,
                fail_target=0x3020,
            ),
            BasicBlock(
                address=0x3020,
                size=0x10,
                instructions=["0x3020: add r12, 0x1", "0x3024: jmp 0x3040"],
                jump_target=0x3040,
            ),
            BasicBlock(
                address=0x3060,
                size=0x4,
                instructions=["0x3060: ret"],
            ),
        ],
    )
    back_edges, headers = detect_natural_loops(reordered_loop_cfg.blocks, 0x3000)
    assert (0x3020, 0x3040) in back_edges
    assert 0x3040 in headers

    reordered_pseudo = lift_cfg_to_pseudocode(reordered_loop_cfg)
    assert "bb_3040: // 0x3040 (+16B) /* loop header */" in reordered_pseudo
    assert "continue; // back-edge to bb_3040" in reordered_pseudo


# ---------------------------------------------------------------------------
# Semantic CFG Patch Diff Tests
# ---------------------------------------------------------------------------


def test_patch_diff_bounds_check_cve_fix() -> None:
    """Scenario (a): Adding `cmp rdi, 0x100; ja err_exit` yields added_check + vulnerability fix hint."""
    cfg_unpatched = CfgResult(
        backend="fast_native",
        address=0x401000,
        name="parse_packet",
        blocks=[
            BasicBlock(
                address=0x401000,
                size=0x18,
                instructions=[
                    "0x401000: mov rdx, rdi",
                    "0x401003: lea rdi, [rbp - 0x100]",
                    "0x40100a: call memcpy",
                    "0x40100f: xor eax, eax",
                    "0x401011: ret",
                ],
            )
        ],
    )

    cfg_patched = CfgResult(
        backend="fast_native",
        address=0x401000,
        name="parse_packet",
        blocks=[
            BasicBlock(
                address=0x401000,
                size=0x10,
                instructions=[
                    "0x401000: cmp rdi, 0x100",
                    "0x401007: ja 0x401030",
                ],
                jump_target=0x401030,
                fail_target=0x401010,
            ),
            BasicBlock(
                address=0x401010,
                size=0x18,
                instructions=[
                    "0x401010: mov rdx, rdi",
                    "0x401013: lea rdi, [rbp - 0x100]",
                    "0x40101a: call memcpy",
                    "0x40101f: xor eax, eax",
                    "0x401021: ret",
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

    diff = diff_function_cfgs(cfg_unpatched, cfg_patched)
    assert isinstance(diff, SemanticFunctionDiff)
    assert diff.function_name == "parse_packet"
    assert diff.blocks_a == 1
    assert diff.blocks_b == 3
    assert any("0x100" in chk and ">" in chk for chk in diff.added_checks)
    assert diff.removed_checks == []
    assert "err_exit" in diff.added_calls

    kinds = {it.kind for it in diff.items}
    assert "added_check" in kinds
    assert "added_block" in kinds
    assert "added_call" in kinds
    assert diff.security_hint is not None
    assert "vulnerability fix" in diff.security_hint.lower()
    assert "bounds" in diff.security_hint.lower()


def test_patch_diff_dropbear_auth_bypass() -> None:
    """Scenario (b): Replacing send_msg_userauth_failure with send_msg_userauth_success flags auth bypass."""
    cfg_clean = CfgResult(
        backend="fast_native",
        address=0x1E300,
        name="svr_auth_pubkey",
        blocks=[
            BasicBlock(
                address=0x1E300,
                size=0x14,
                instructions=[
                    "0x1e300: call verify_pubkey_sig",
                    "0x1e305: test eax, eax",
                    "0x1e307: je 0x1e340",
                ],
                jump_target=0x1E340,
                fail_target=0x1E320,
            ),
            BasicBlock(
                address=0x1E320,
                size=0x18,
                instructions=[
                    '0x1e320: lea rdi, [rip + 0x2040] ; "Bad signature"',
                    "0x1e327: call dropbear_log",
                    "0x1e32c: call send_msg_userauth_failure",
                    "0x1e331: mov eax, 1",
                    "0x1e336: ret",
                ],
            ),
            BasicBlock(
                address=0x1E340,
                size=0x10,
                instructions=[
                    "0x1e340: call send_msg_userauth_success",
                    "0x1e345: xor eax, eax",
                    "0x1e347: ret",
                ],
            ),
        ],
    )

    cfg_backdoored = CfgResult(
        backend="fast_native",
        address=0x1E300,
        name="svr_auth_pubkey",
        blocks=[
            BasicBlock(
                address=0x1E300,
                size=0x14,
                instructions=[
                    "0x1e300: call verify_pubkey_sig",
                    "0x1e305: test eax, eax",
                    "0x1e307: je 0x1e340",
                ],
                jump_target=0x1E340,
                fail_target=0x1E320,
            ),
            BasicBlock(
                address=0x1E320,
                size=0x18,
                instructions=[
                    '0x1e320: lea rdi, [rip + 0x2040] ; "Bad signature"',
                    "0x1e327: call dropbear_log",
                    "0x1e32c: call send_msg_userauth_success",
                    "0x1e331: xor eax, eax",
                    "0x1e333: ret",
                ],
            ),
            BasicBlock(
                address=0x1E340,
                size=0x10,
                instructions=[
                    "0x1e340: call send_msg_userauth_success",
                    "0x1e345: xor eax, eax",
                    "0x1e347: ret",
                ],
            ),
        ],
    )

    diff = diff_function_cfgs(cfg_clean, cfg_backdoored)
    assert diff.function_name == "svr_auth_pubkey"
    assert diff.blocks_a == 3
    assert diff.blocks_b == 3
    assert "send_msg_userauth_failure" in diff.removed_calls
    assert "send_msg_userauth_success" in diff.added_calls

    kinds = {it.kind for it in diff.items}
    assert "removed_call" in kinds
    assert "added_call" in kinds
    assert "changed_call" in kinds
    assert all(isinstance(it, SemanticDiffItem) for it in diff.items)

    assert diff.security_hint is not None
    hint_low = diff.security_hint.lower()
    assert "auth bypass" in hint_low or "backdoor" in hint_low


def test_patch_diff_changed_constant_and_identical_cfgs_and_annotations() -> None:
    """Verify constant-limit changes, annotation resolution, and clean identical CFGs."""
    cfg_a = CfgResult(
        backend="fast_native",
        address=0x7000,
        name="sub_7000",
        blocks=[
            BasicBlock(
                address=0x7000,
                size=0x10,
                instructions=[
                    "0x7000: cmp rdi, 0x200",
                    "0x7007: ja 0x7020",
                ],
                jump_target=0x7020,
                fail_target=0x7010,
            ),
            BasicBlock(address=0x7010, size=0x8, instructions=["0x7010: call 0x8000", "0x7015: ret"]),
            BasicBlock(address=0x7020, size=0x6, instructions=["0x7020: mov eax, -1", "0x7025: ret"]),
        ],
    )
    cfg_b = CfgResult(
        backend="fast_native",
        address=0x7000,
        name="sub_7000",
        blocks=[
            BasicBlock(
                address=0x7000,
                size=0x10,
                instructions=[
                    "0x7000: cmp rdi, 0x100",
                    "0x7007: ja 0x7020",
                ],
                jump_target=0x7020,
                fail_target=0x7010,
            ),
            BasicBlock(address=0x7010, size=0x8, instructions=["0x7010: call 0x8000", "0x7015: ret"]),
            BasicBlock(address=0x7020, size=0x6, instructions=["0x7020: mov eax, -1", "0x7025: ret"]),
        ],
    )

    anns = [
        AnnotationRecord(
            id="a1",
            sample_sha256="s1",
            address=0x7000,
            kind="rename",
            value="copy_bounded",
        ),
        AnnotationRecord(
            id="a2",
            sample_sha256="s1",
            address=0x8000,
            kind="rename",
            value="do_copy",
        ),
    ]

    diff_same = diff_function_cfgs(cfg_a, cfg_a, annotations_a=anns, annotations_b=anns)
    assert diff_same.function_name == "copy_bounded"
    assert diff_same.items == []
    assert diff_same.security_hint is None

    diff_const = diff_function_cfgs(cfg_a, cfg_b, annotations_a=anns, annotations_b=anns)
    assert diff_const.function_name == "copy_bounded"
    const_items = [it for it in diff_const.items if it.kind == "changed_constant"]
    assert len(const_items) == 1
    assert const_items[0].detail_a == "0x200"
    assert const_items[0].detail_b == "0x100"
    assert diff_const.security_hint is not None
