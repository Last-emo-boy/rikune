"""Unit tests for native OLLVM CFG deobfuscator (CFF, opaque predicates, MBA)."""

from __future__ import annotations

from rikune.core.models import BasicBlock, CfgResult
from rikune.graph.deobf_cfg import (
    DeobfCfgResult,
    deobfuscate_cfg,
    simplify_mba_pseudocode,
)


def _block_map(cfg: CfgResult) -> dict[int, BasicBlock]:
    return {b.address: b for b in cfg.blocks}


# ---------------------------------------------------------------------------
# Test 1: Realistic x86_64 OLLVM Control-Flow Flattening (4 states + cmove)
# ---------------------------------------------------------------------------


def test_x86_64_ollvm_cff_unflattening() -> None:
    """Unflatten a 4-state x86_64 OLLVM CFF function with cmove conditional dispatch."""
    cfg = CfgResult(
        backend="test",
        address=0x1000,
        name="check_license_cff",
        blocks=[
            # Prologue sets initial state = 0x1a2b3c4d and jumps to dispatcher 0x1020
            BasicBlock(
                address=0x1000,
                size=16,
                instructions=[
                    "0x1000: push rbp",
                    "0x1001: mov rbp, rsp",
                    "0x1004: mov dword ptr [rbp - 0x14], 0x1a2b3c4d",
                    "0x100b: jmp 0x1020",
                ],
                jump_target=0x1020,
                fail_target=None,
            ),
            # Dispatcher spine (4 states in a cascade)
            BasicBlock(
                address=0x1020,
                size=10,
                instructions=[
                    "0x1020: mov eax, dword ptr [rbp - 0x14]",
                    "0x1023: cmp eax, 0x1a2b3c4d",
                    "0x1028: je 0x1100",
                ],
                jump_target=0x1100,
                fail_target=0x1030,
            ),
            BasicBlock(
                address=0x1030,
                size=7,
                instructions=[
                    "0x1030: cmp eax, 0x2b3c4d5e",
                    "0x1035: je 0x1200",
                ],
                jump_target=0x1200,
                fail_target=0x1040,
            ),
            BasicBlock(
                address=0x1040,
                size=7,
                instructions=[
                    "0x1040: cmp eax, 0x3c4d5e6f",
                    "0x1045: je 0x1300",
                ],
                jump_target=0x1300,
                fail_target=0x1050,
            ),
            BasicBlock(
                address=0x1050,
                size=7,
                instructions=[
                    "0x1050: cmp eax, 0x4d5e6f70",
                    "0x1055: je 0x1400",
                ],
                jump_target=0x1400,
                fail_target=0x1020,
            ),
            # Worker A: compares arg1 == 0x2a and selects B (0x2b3c4d5e) or C (0x3c4d5e6f) via cmove
            BasicBlock(
                address=0x1100,
                size=24,
                instructions=[
                    "0x1100: cmp edi, 0x2a",
                    "0x1103: mov ecx, 0x3c4d5e6f",
                    "0x1108: mov edx, 0x2b3c4d5e",
                    "0x110d: cmove ecx, edx",
                    "0x1110: mov dword ptr [rbp - 0x14], ecx",
                    "0x1113: jmp 0x1020",
                ],
                jump_target=0x1020,
                fail_target=None,
            ),
            # Worker B: sets return value 1 -> epilogue (0x4d5e6f70)
            BasicBlock(
                address=0x1200,
                size=16,
                instructions=[
                    "0x1200: mov eax, 1",
                    "0x1205: mov dword ptr [rbp - 0x14], 0x4d5e6f70",
                    "0x120c: jmp 0x1020",
                ],
                jump_target=0x1020,
                fail_target=None,
            ),
            # Worker C: sets return value 0 -> epilogue (0x4d5e6f70)
            BasicBlock(
                address=0x1300,
                size=16,
                instructions=[
                    "0x1300: mov eax, 0",
                    "0x1305: mov dword ptr [rbp - 0x14], 0x4d5e6f70",
                    "0x130c: jmp 0x1020",
                ],
                jump_target=0x1020,
                fail_target=None,
            ),
            # Epilogue
            BasicBlock(
                address=0x1400,
                size=4,
                instructions=[
                    "0x1400: pop rbp",
                    "0x1401: ret",
                ],
                jump_target=None,
                fail_target=None,
            ),
        ],
    )

    res = deobfuscate_cfg(cfg)
    assert isinstance(res, DeobfCfgResult)
    assert res.flattening_detected is True
    assert res.dispatcher is not None
    assert res.dispatcher.dispatcher_addr == 0x1020
    assert res.dispatcher.dispatcher_hex == "0x1020"
    assert res.dispatcher.state_var == "[rbp-0x14]"
    assert set(res.dispatcher.dispatch_blocks) == {0x1020, 0x1030, 0x1040, 0x1050}
    assert res.dispatcher.state_map == {
        "0x1a2b3c4d": 0x1100,
        "0x2b3c4d5e": 0x1200,
        "0x3c4d5e6f": 0x1300,
        "0x4d5e6f70": 0x1400,
    }
    assert len(res.dispatcher.recovered_edges) == 5

    # Dispatcher spine removed; 5 logical blocks remain (prologue, A, B, C, epilogue)
    assert res.original_block_count == 9
    assert res.deobfuscated_block_count == 5
    bmap = _block_map(res.deobfuscated_cfg)
    assert set(bmap.keys()) == {0x1000, 0x1100, 0x1200, 0x1300, 0x1400}

    # Verify recovered CFG edges: prologue -> A -> (B, C) -> epilogue
    assert bmap[0x1000].jump_target == 0x1100
    assert bmap[0x1000].fail_target is None
    assert bmap[0x1100].jump_target == 0x1200
    assert bmap[0x1100].fail_target == 0x1300
    assert bmap[0x1200].jump_target == 0x1400
    assert bmap[0x1200].fail_target is None
    assert bmap[0x1300].jump_target == 0x1400
    assert bmap[0x1300].fail_target is None
    assert bmap[0x1400].jump_target is None

    # Verify state-variable boilerplate was stripped and lifted pseudocode is clean
    assert all("0x1a2b3c4d" not in line for line in bmap[0x1000].instructions)
    assert all("cmove" not in line for line in bmap[0x1100].instructions)
    assert "if (arg1 == 0x2a)" in res.lifted_pseudocode
    assert "bb_1020" not in res.lifted_pseudocode


def test_x86_64_cff_bst_and_trampoline_setters() -> None:
    """Verify BST dispatch tree (ja + inherited je) and 2-trampoline state setters."""
    cfg = CfgResult(
        backend="test",
        address=0x3000,
        name="bst_cff_fn",
        blocks=[
            BasicBlock(
                address=0x3000,
                size=10,
                instructions=["mov eax, 0x10", "jmp 0x3010"],
                jump_target=0x3010,
            ),
            # BST root: cmp eax, 0x20; ja right (0x3030), fail -> eq_check (0x3020)
            BasicBlock(
                address=0x3010,
                size=8,
                instructions=["cmp eax, 0x20", "ja 0x3030"],
                jump_target=0x3030,
                fail_target=0x3020,
            ),
            # Flag-reusing BST node: je worker_2 (0x3200), fail -> left (0x3028)
            BasicBlock(
                address=0x3020,
                size=4,
                instructions=["je 0x3200"],
                jump_target=0x3200,
                fail_target=0x3028,
            ),
            BasicBlock(
                address=0x3028,
                size=6,
                instructions=["cmp eax, 0x10", "je 0x3100"],
                jump_target=0x3100,
                fail_target=0x3010,
            ),
            BasicBlock(
                address=0x3030,
                size=6,
                instructions=["cmp eax, 0x30", "je 0x3300"],
                jump_target=0x3300,
                fail_target=0x3010,
            ),
            # Worker 1 branches to two small state-setter trampolines
            BasicBlock(
                address=0x3100,
                size=8,
                instructions=["test edi, edi", "jz 0x3110"],
                jump_target=0x3110,
                fail_target=0x3120,
            ),
            BasicBlock(
                address=0x3110,
                size=8,
                instructions=["mov eax, 0x20", "jmp 0x3010"],
                jump_target=0x3010,
            ),
            BasicBlock(
                address=0x3120,
                size=8,
                instructions=["mov eax, 0x30", "jmp 0x3010"],
                jump_target=0x3010,
            ),
            BasicBlock(
                address=0x3200,
                size=10,
                instructions=["call sym.imp.puts", "mov eax, 0x30", "jmp 0x3010"],
                jump_target=0x3010,
            ),
            BasicBlock(
                address=0x3300,
                size=2,
                instructions=["ret"],
            ),
        ],
    )

    res = deobfuscate_cfg(cfg)
    assert res.flattening_detected is True
    assert res.dispatcher is not None
    assert res.dispatcher.state_map == {"0x10": 0x3100, "0x20": 0x3200, "0x30": 0x3300}
    bmap = _block_map(res.deobfuscated_cfg)
    assert set(bmap.keys()) == {0x3000, 0x3100, 0x3200, 0x3300}
    assert bmap[0x3000].jump_target == 0x3100
    assert bmap[0x3100].jump_target == 0x3200
    assert bmap[0x3100].fail_target == 0x3300
    assert bmap[0x3200].jump_target == 0x3300


# ---------------------------------------------------------------------------
# Test 2: ARM64 OLLVM Control-Flow Flattening (cmp + b.eq + csel)
# ---------------------------------------------------------------------------


def test_arm64_ollvm_cff_unflattening() -> None:
    """Unflatten an ARM64 OLLVM CFF function using cmp/b.eq and csel."""
    cfg = CfgResult(
        backend="test",
        address=0x2000,
        name="arm64_cff_func",
        blocks=[
            # Prologue: mov w8, #0x10; b 0x2020
            BasicBlock(
                address=0x2000,
                size=8,
                instructions=[
                    "0x2000: mov w8, #0x10",
                    "0x2004: b 0x2020",
                ],
                jump_target=0x2020,
            ),
            # Dispatcher cascade
            BasicBlock(
                address=0x2020,
                size=8,
                instructions=[
                    "0x2020: cmp w8, #0x10",
                    "0x2024: b.eq 0x2100",
                ],
                jump_target=0x2100,
                fail_target=0x2030,
            ),
            BasicBlock(
                address=0x2030,
                size=8,
                instructions=[
                    "0x2030: cmp w8, #0x20",
                    "0x2034: b.eq 0x2200",
                ],
                jump_target=0x2200,
                fail_target=0x2040,
            ),
            BasicBlock(
                address=0x2040,
                size=8,
                instructions=[
                    "0x2040: cmp w8, #0x30",
                    "0x2044: b.eq 0x2300",
                ],
                jump_target=0x2300,
                fail_target=0x2050,
            ),
            BasicBlock(
                address=0x2050,
                size=8,
                instructions=[
                    "0x2050: cmp w8, #0x40",
                    "0x2054: b.eq 0x2400",
                ],
                jump_target=0x2400,
                fail_target=0x2020,
            ),
            # Worker A: cmp w0, #0x5; csel w8, w9, w10, eq; b dispatcher
            BasicBlock(
                address=0x2100,
                size=20,
                instructions=[
                    "0x2100: cmp w0, #0x5",
                    "0x2104: mov w9, #0x20",
                    "0x2108: mov w10, #0x30",
                    "0x210c: csel w8, w9, w10, eq",
                    "0x2110: b 0x2020",
                ],
                jump_target=0x2020,
            ),
            # Worker B
            BasicBlock(
                address=0x2200,
                size=12,
                instructions=[
                    "0x2200: mov w0, #1",
                    "0x2204: mov w8, #0x40",
                    "0x2208: b 0x2020",
                ],
                jump_target=0x2020,
            ),
            # Worker C
            BasicBlock(
                address=0x2300,
                size=12,
                instructions=[
                    "0x2300: mov w0, #0",
                    "0x2304: mov w8, #0x40",
                    "0x2308: b 0x2020",
                ],
                jump_target=0x2020,
            ),
            # Epilogue
            BasicBlock(
                address=0x2400,
                size=4,
                instructions=["0x2400: ret"],
            ),
        ],
    )

    res = deobfuscate_cfg(cfg)
    assert res.flattening_detected is True
    assert res.dispatcher is not None
    assert res.dispatcher.dispatcher_addr == 0x2020
    assert res.dispatcher.state_var == "w8"
    assert res.dispatcher.state_map == {
        "0x10": 0x2100,
        "0x20": 0x2200,
        "0x30": 0x2300,
        "0x40": 0x2400,
    }

    bmap = _block_map(res.deobfuscated_cfg)
    assert set(bmap.keys()) == {0x2000, 0x2100, 0x2200, 0x2300, 0x2400}
    assert bmap[0x2000].jump_target == 0x2100
    assert bmap[0x2100].jump_target == 0x2200
    assert bmap[0x2100].fail_target == 0x2300
    assert bmap[0x2200].jump_target == 0x2400
    assert bmap[0x2300].jump_target == 0x2400
    assert "if (arg1 == 0x5)" in res.lifted_pseudocode


def test_arm64_32bit_movz_movk_cff() -> None:
    """Verify ARM64 32-bit state constants built with movz/movk + str/ldr stack slot."""
    cfg = CfgResult(
        backend="test",
        address=0x5000,
        name="arm64_movz_cff",
        blocks=[
            BasicBlock(
                address=0x5000,
                size=16,
                instructions=[
                    "movz w9, #0x3c4d",
                    "movk w9, #0x1a2b, lsl #16",
                    "str w9, [sp, #0x10]",
                    "b 0x5020",
                ],
                jump_target=0x5020,
            ),
            BasicBlock(
                address=0x5020,
                size=20,
                instructions=[
                    "ldr w8, [sp, #0x10]",
                    "movz w9, #0x3c4d",
                    "movk w9, #0x1a2b, lsl #16",
                    "cmp w8, w9",
                    "b.eq 0x5100",
                ],
                jump_target=0x5100,
                fail_target=0x5040,
            ),
            BasicBlock(
                address=0x5040,
                size=16,
                instructions=[
                    "movz w9, #0x5e6f",
                    "movk w9, #0x2b3c, lsl #16",
                    "cmp w8, w9",
                    "b.eq 0x5200",
                ],
                jump_target=0x5200,
                fail_target=0x5060,
            ),
            BasicBlock(
                address=0x5060,
                size=16,
                instructions=[
                    "movz w9, #0x7080",
                    "movk w9, #0x4d5e, lsl #16",
                    "cmp w8, w9",
                    "b.eq 0x5300",
                ],
                jump_target=0x5300,
                fail_target=0x5020,
            ),
            BasicBlock(
                address=0x5100,
                size=16,
                instructions=[
                    "bl helper_work",
                    "movz w9, #0x5e6f",
                    "movk w9, #0x2b3c, lsl #16",
                    "str w9, [sp, #0x10]",
                    "b 0x5020",
                ],
                jump_target=0x5020,
            ),
            BasicBlock(
                address=0x5200,
                size=16,
                instructions=[
                    "mov w0, #42",
                    "movz w9, #0x7080",
                    "movk w9, #0x4d5e, lsl #16",
                    "str w9, [sp, #0x10]",
                    "b 0x5020",
                ],
                jump_target=0x5020,
            ),
            BasicBlock(
                address=0x5300,
                size=4,
                instructions=["ret"],
            ),
        ],
    )

    res = deobfuscate_cfg(cfg)
    assert res.flattening_detected is True
    assert res.dispatcher is not None
    assert res.dispatcher.state_var == "[sp+0x10]"
    assert res.dispatcher.state_map == {
        "0x1a2b3c4d": 0x5100,
        "0x2b3c5e6f": 0x5200,
        "0x4d5e7080": 0x5300,
    }
    bmap = _block_map(res.deobfuscated_cfg)
    assert bmap[0x5000].jump_target == 0x5100
    assert bmap[0x5100].jump_target == 0x5200
    assert bmap[0x5200].jump_target == 0x5300


# ---------------------------------------------------------------------------
# Test 3: Opaque Predicates & Bogus Control-Flow Pruning
# ---------------------------------------------------------------------------


def test_opaque_predicates_and_dead_block_pruning() -> None:
    """Detect zero_reg_test, self_cmp_zero, ollvm_bogus_even_product, const_cmp and prune dead blocks."""
    cfg = CfgResult(
        backend="test",
        address=0x4000,
        name="opaque_demo",
        blocks=[
            # Opaque 1: xor eax, eax; test eax, eax; jne dead1 (never taken -> live=0x4020, dead=0x4900)
            BasicBlock(
                address=0x4000,
                size=12,
                instructions=[
                    "0x4000: xor eax, eax",
                    "0x4002: test eax, eax",
                    "0x4004: jne 0x4900",
                ],
                jump_target=0x4900,
                fail_target=0x4020,
            ),
            # Opaque 2: cmp rbx, rbx; je real2 (always taken -> live=0x4040, dead=0x4910)
            BasicBlock(
                address=0x4020,
                size=8,
                instructions=[
                    "0x4020: cmp rbx, rbx",
                    "0x4023: je 0x4040",
                ],
                jump_target=0x4040,
                fail_target=0x4910,
            ),
            # Opaque 3: OLLVM (x * (x - 1)) & 1 == 0 -> always taken (live=0x4060, dead=0x4920)
            BasicBlock(
                address=0x4040,
                size=20,
                instructions=[
                    "0x4040: lea edx, [rdi - 1]",
                    "0x4043: imul edx, edi",
                    "0x4046: and edx, 1",
                    "0x4049: cmp edx, 0",
                    "0x404c: je 0x4060",
                ],
                jump_target=0x4060,
                fail_target=0x4920,
            ),
            # Opaque 4: const_cmp (mov ecx, 5; cmp ecx, 10; jg dead -> never taken, live=0x4080, dead=0x4930)
            BasicBlock(
                address=0x4060,
                size=14,
                instructions=[
                    "0x4060: mov ecx, 5",
                    "0x4065: cmp ecx, 10",
                    "0x4068: jg 0x4930",
                ],
                jump_target=0x4930,
                fail_target=0x4080,
            ),
            # Real return block
            BasicBlock(
                address=0x4080,
                size=6,
                instructions=[
                    "0x4080: mov eax, 0x1337",
                    "0x4085: ret",
                ],
            ),
            # Dead bogus blocks (unreachable after opaque pruning)
            BasicBlock(
                address=0x4900,
                size=6,
                instructions=["0x4900: call bogus_trap_1", "0x4905: ret"],
            ),
            BasicBlock(
                address=0x4910,
                size=6,
                instructions=["0x4910: call bogus_trap_2", "0x4915: ret"],
            ),
            BasicBlock(
                address=0x4920,
                size=6,
                instructions=["0x4920: call bogus_trap_3", "0x4925: ret"],
            ),
            BasicBlock(
                address=0x4930,
                size=6,
                instructions=["0x4930: call bogus_trap_4", "0x4935: ret"],
            ),
        ],
    )

    res = deobfuscate_cfg(cfg)
    assert res.flattening_detected is False
    assert len(res.opaque_predicates) == 4

    by_addr = {h.block_addr: h for h in res.opaque_predicates}
    assert by_addr[0x4000].pattern == "zero_reg_test"
    assert by_addr[0x4000].always_taken is False
    assert by_addr[0x4000].live_target == 0x4020
    assert by_addr[0x4000].dead_target == 0x4900

    assert by_addr[0x4020].pattern == "self_cmp_zero"
    assert by_addr[0x4020].always_taken is True
    assert by_addr[0x4020].live_target == 0x4040
    assert by_addr[0x4020].dead_target == 0x4910

    assert by_addr[0x4040].pattern == "ollvm_bogus_even_product"
    assert by_addr[0x4040].always_taken is True
    assert by_addr[0x4040].live_target == 0x4060
    assert by_addr[0x4040].dead_target == 0x4920

    assert by_addr[0x4060].pattern == "const_cmp"
    assert by_addr[0x4060].always_taken is False
    assert by_addr[0x4060].live_target == 0x4080
    assert by_addr[0x4060].dead_target == 0x4930

    assert res.removed_dead_blocks == [0x4900, 0x4910, 0x4920, 0x4930]
    assert res.deobfuscated_block_count == 5
    assert "bogus_trap_" not in res.lifted_pseudocode


def test_opaque_identical_targets() -> None:
    """Simplify a block where jump_target == fail_target."""
    cfg = CfgResult(
        backend="test",
        address=0x6000,
        name="same_tgt",
        blocks=[
            BasicBlock(
                address=0x6000,
                size=6,
                instructions=["cmp edi, 1", "je 0x6010"],
                jump_target=0x6010,
                fail_target=0x6010,
            ),
            BasicBlock(
                address=0x6010,
                size=2,
                instructions=["ret"],
            ),
        ],
    )
    res = deobfuscate_cfg(cfg)
    assert len(res.opaque_predicates) == 1
    assert res.opaque_predicates[0].pattern == "identical_targets"
    assert res.opaque_predicates[0].live_target == 0x6010
    assert res.opaque_predicates[0].dead_target is None
    assert res.removed_dead_blocks == []
    bmap = _block_map(res.deobfuscated_cfg)
    assert bmap[0x6000].jump_target == 0x6010
    assert bmap[0x6000].fail_target is None


# ---------------------------------------------------------------------------
# Test 4: MBA (Mixed Boolean-Arithmetic) Simplification
# ---------------------------------------------------------------------------


def test_mba_simplification_identities() -> None:
    """Verify all required MBA rewrite rules, nesting, and comment preservation."""
    cases = [
        ("(a ^ b) + 2 * (a & b)", "(a + b)", 1),
        ("(a ^ b) + ((a & b) << 1)", "(a + b)", 1),
        ("2 * (b & a) + (a ^ b)", "(a + b)", 1),
        ("(x | y) + (x & y)", "(x + y)", 1),
        ("(x & y) + (y | x)", "(x + y)", 1),
        ("(x ^ y) - 2 * (~x & y)", "(x - y)", 1),
        ("(x ^ y) - ((~x & y) << 1)", "(x - y)", 1),
        ("(x | y) - (x & y)", "(x ^ y)", 1),
        ("~(~a | ~b)", "(a & b)", 1),
        ("~(~a & ~b)", "(a | b)", 1),
        ("(x ^ 0)", "x", 1),
        ("(x + 0)", "x", 1),
        ("(x | 0)", "x", 1),
        ("(0 + x)", "x", 1),
        ("(x ^ x)", "0", 1),
    ]
    for src, expected, expected_count in cases:
        out, count = simplify_mba_pseudocode(src)
        assert out == expected, f"failed on {src!r}: got {out!r}"
        assert count == expected_count

    # Nested multi-pass simplification + comment/if-paren safety
    snippet = (
        "// keep comment: (a ^ b) + 2 * (a & b)\n"
        "int r = ((~(~a | ~b)) + (a | b));\n"
        "if (flag ^ 0) {\n"
        "    return (r ^ 0);\n"
        "}\n"
    )
    out, count = simplify_mba_pseudocode(snippet)
    assert "// keep comment: (a ^ b) + 2 * (a & b)" in out
    assert "int r = ((a + b));" in out or "int r = (a + b);" in out
    assert "if (flag)" in out
    assert "return r;" in out
    assert count >= 4


# ---------------------------------------------------------------------------
# Test 5: Clean Non-Obfuscated CFG Preserved Intact
# ---------------------------------------------------------------------------


def test_clean_non_obfuscated_cfg_preserved() -> None:
    """Normal if/else function must not trigger false-positive CFF or dead-block pruning."""
    cfg = CfgResult(
        backend="test",
        address=0x8000,
        name="normal_max",
        blocks=[
            BasicBlock(
                address=0x8000,
                size=8,
                instructions=[
                    "0x8000: cmp edi, esi",
                    "0x8002: jg 0x8010",
                ],
                jump_target=0x8010,
                fail_target=0x8020,
            ),
            BasicBlock(
                address=0x8010,
                size=4,
                instructions=[
                    "0x8010: mov eax, edi",
                    "0x8012: jmp 0x8030",
                ],
                jump_target=0x8030,
            ),
            BasicBlock(
                address=0x8020,
                size=4,
                instructions=[
                    "0x8020: mov eax, esi",
                    "0x8022: jmp 0x8030",
                ],
                jump_target=0x8030,
            ),
            BasicBlock(
                address=0x8030,
                size=2,
                instructions=["0x8030: ret"],
            ),
        ],
    )

    res = deobfuscate_cfg(cfg)
    assert res.flattening_detected is False
    assert res.dispatcher is None
    assert res.opaque_predicates == []
    assert res.removed_dead_blocks == []
    assert res.original_block_count == 4
    assert res.deobfuscated_block_count == 4
    assert [b.address for b in res.deobfuscated_cfg.blocks] == [0x8000, 0x8010, 0x8020, 0x8030]
    assert "normal_max" in res.lifted_pseudocode
    assert "if (arg1 > arg2)" in res.lifted_pseudocode


def test_combined_mba_lifting_and_arm64_opaque_even_product() -> None:
    """Verify end-to-end MBA simplification on lifted CFG and ARM64 OLLVM bogus even-product."""
    cfg_mba = CfgResult(
        backend="test",
        address=0x9000,
        name="mba_add",
        blocks=[
            BasicBlock(
                address=0x9000,
                size=16,
                instructions=[
                    "0x9000: mov eax, edi",
                    "0x9002: or eax, esi",
                    "0x9004: mov ecx, edi",
                    "0x9006: and ecx, esi",
                    "0x9008: add eax, ecx",
                    "0x900a: ret",
                ],
            )
        ],
    )
    res_mba = deobfuscate_cfg(cfg_mba)
    assert res_mba.flattening_detected is False
    assert res_mba.mba_simplifications >= 1
    assert "(arg1 + arg2)" in res_mba.lifted_pseudocode

    cfg_arm_opaque = CfgResult(
        backend="test",
        address=0xA000,
        name="arm64_bcf",
        blocks=[
            BasicBlock(
                address=0xA000,
                size=20,
                instructions=[
                    "0xa000: sub w9, w0, #1",
                    "0xa004: mul w9, w0, w9",
                    "0xa008: and w9, w9, #1",
                    "0xa00c: cbz w9, 0xa020",
                ],
                jump_target=0xA020,
                fail_target=0xA090,
            ),
            BasicBlock(address=0xA020, size=4, instructions=["0xa020: ret"]),
            BasicBlock(address=0xA090, size=8, instructions=["0xa090: bl bogus", "0xa094: ret"]),
        ],
    )
    res_arm = deobfuscate_cfg(cfg_arm_opaque)
    assert len(res_arm.opaque_predicates) == 1
    assert res_arm.opaque_predicates[0].pattern == "ollvm_bogus_even_product"
    assert res_arm.opaque_predicates[0].always_taken is True
    assert res_arm.removed_dead_blocks == [0xA090]

