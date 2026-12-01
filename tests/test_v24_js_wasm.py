"""Wave 3 tests: commercial JS proxy folding & CFF unflattening + WASM 1.0 disasm & emulator."""

from __future__ import annotations

from rikune.static.js_deobf import deobfuscate_js_text
from rikune.static.wasm_disasm import (
    WasmDisasmInsn,
    WasmEmulationResult,
    WasmFunctionDisasm,
    disassemble_wasm_function,
    emulate_wasm_function,
)

# ---------------------------------------------------------------------------
# Pure-Python mini WASM 1.0 binary assembler helpers for test fixtures
# ---------------------------------------------------------------------------


def _uleb(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _sleb(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        done = (val == 0 and (b & 0x40) == 0) or (val == -1 and (b & 0x40) != 0)
        if done:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _section(sec_id: int, payload: bytes) -> bytes:
    return bytes((sec_id,)) + _uleb(len(payload)) + payload


def _vec(items: list[bytes]) -> bytes:
    return _uleb(len(items)) + b"".join(items)


def _name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _uleb(len(raw)) + raw


def _build_crypto_wasm(encrypted_secret: bytes, data_offset: int = 0x100) -> bytes:
    """Assemble a valid WASM 1.0 module with data segment, decrypt loop, and helper call."""
    # Type section:
    # type 0: (i32, i32) -> (i32)
    # type 1: (i32, i32, i32) -> (i32)
    type_0 = b"\x60\x02\x7f\x7f\x01\x7f"
    type_1 = b"\x60\x03\x7f\x7f\x7f\x01\x7f"
    sec_type = _section(1, _vec([type_0, type_1]))

    # Function section:
    # func 0 (internal helper): type 0 (a, b) -> i32
    # func 1 (exported decrypt): type 1 (ptr, len, key) -> i32
    # func 2 (exported check): type 0 (a, b) -> i32
    sec_func = _section(3, _vec([_uleb(0), _uleb(1), _uleb(0)]))

    # Memory section: 1 page min (64 KiB)
    sec_mem = _section(5, _vec([b"\x00" + _uleb(1)]))

    # Global section: global 0 = mut i32 = 0x55
    global_0 = b"\x7f\x01" + b"\x41" + _sleb(0x55) + b"\x0b"
    sec_global = _section(6, _vec([global_0]))

    # Export section: memory, decrypt (func 1), check (func 2)
    exp_mem = _name("memory") + b"\x02" + _uleb(0)
    exp_decrypt = _name("decrypt") + b"\x00" + _uleb(1)
    exp_check = _name("check") + b"\x00" + _uleb(2)
    sec_export = _section(7, _vec([exp_mem, exp_decrypt, exp_check]))

    # func 0 (internal helper): return ((a ^ b) + global[0])
    body_helper = (
        b"\x00"  # 0 local decls
        + b"\x20\x00"  # local.get 0 (a)
        + b"\x20\x01"  # local.get 1 (b)
        + b"\x73"  # i32.xor
        + b"\x23\x00"  # global.get 0 (0x55)
        + b"\x6a"  # i32.add
        + b"\x0b"  # end
    )

    # func 1 (decrypt(ptr=0, len=1, key=2) -> len):
    # local 3: i (i32)
    # block
    #   loop
    #     local.get 3; local.get 1; i32.ge_u; br_if 1
    #     local.get 0; local.get 3; i32.add
    #     local.get 0; local.get 3; i32.add
    #     i32.load8_u offset=0 align=0
    #     local.get 2; i32.xor
    #     i32.store8 offset=0 align=0
    #     local.get 3; i32.const 1; i32.add; local.set 3
    #     br 0
    #   end
    # end
    # local.get 1
    body_decrypt = (
        b"\x01\x01\x7f"  # 1 local decl: 1 x i32 (local 3)
        + b"\x02\x40"  # block (void)
        + b"\x03\x40"  # loop (void)
        + b"\x20\x03"  # local.get 3 (i)
        + b"\x20\x01"  # local.get 1 (len)
        + b"\x4f"  # i32.ge_u
        + b"\x0d\x01"  # br_if 1 (break out of block)
        + b"\x20\x00"  # local.get 0 (ptr)
        + b"\x20\x03"  # local.get 3 (i)
        + b"\x6a"  # i32.add
        + b"\x20\x00"  # local.get 0 (ptr)
        + b"\x20\x03"  # local.get 3 (i)
        + b"\x6a"  # i32.add
        + b"\x2d\x00\x00"  # i32.load8_u align=0 offset=0
        + b"\x20\x02"  # local.get 2 (key)
        + b"\x73"  # i32.xor
        + b"\x3a\x00\x00"  # i32.store8 align=0 offset=0
        + b"\x20\x03"  # local.get 3 (i)
        + b"\x41" + _sleb(1)  # i32.const 1
        + b"\x6a"  # i32.add
        + b"\x21\x03"  # local.set 3
        + b"\x0c\x00"  # br 0 (continue loop)
        + b"\x0b"  # end loop
        + b"\x0b"  # end block
        + b"\x20\x01"  # local.get 1 (return len)
        + b"\x0b"  # end func
    )

    # func 2 (check(a=0, b=1) -> i32):
    # calls func_0(a, b); if result == 0x100 return 1 else return result
    body_check = (
        b"\x01\x01\x7f"  # 1 local decl: 1 x i32 (local 2)
        + b"\x20\x00"  # local.get 0
        + b"\x20\x01"  # local.get 1
        + b"\x10\x00"  # call 0 (func_0)
        + b"\x22\x02"  # local.tee 2
        + b"\x41" + _sleb(0x100)  # i32.const 256
        + b"\x46"  # i32.eq
        + b"\x04\x7f"  # if (result i32)
        + b"\x41" + _sleb(1)  # i32.const 1
        + b"\x05"  # else
        + b"\x20\x02"  # local.get 2
        + b"\x0b"  # end if
        + b"\x0b"  # end func
    )

    bodies = [_uleb(len(b)) + b for b in (body_helper, body_decrypt, body_check)]
    sec_code = _section(10, _vec(bodies))

    # Active data segment 0 at data_offset holding encrypted_secret
    data_seg = (
        b"\x00"  # mode 0 (active, mem 0)
        + b"\x41" + _sleb(data_offset) + b"\x0b"  # offset expr
        + _uleb(len(encrypted_secret))
        + encrypted_secret
    )
    sec_data = _section(11, _vec([data_seg]))

    return (
        b"\x00asm\x01\x00\x00\x00"
        + sec_type
        + sec_func
        + sec_mem
        + sec_global
        + sec_export
        + sec_code
        + sec_data
    )


# ---------------------------------------------------------------------------
# JS Deobfuscation Tests (Object Proxy Folding + Control-Flow Unflattening)
# ---------------------------------------------------------------------------


def test_js_object_proxy_folding_and_cff_unflattening() -> None:
    obf_js = (
        "function buildSignedRequest(x, y, signer) {\n"
        "  const _0xabc = {\n"
        "    'ord': '2|0|1|3',\n"
        "    'host': 'https://vault.example.com',\n"
        "    'path': '/api/v4/token/verify',\n"
        "    'key': 's3cr3tAESKey2026',\n"
        "    'add': function(a, b) { return a + b; },\n"
        "    'mix': function(a, b) { return a ^ b; },\n"
        "    'invoke': function(f, a, b) { return f(a, b); }\n"
        "  };\n"
        "  const _ord = _0xabc['ord'].split('|');\n"
        "  let _idx = 0;\n"
        "  while (true) {\n"
        "    switch (_ord[_idx++]) {\n"
        "      case '0':\n"
        "        const endpoint = _0xabc['add'](_0xabc['host'], _0xabc.path);\n"
        "        continue;\n"
        "      case '1':\n"
        "        let acc = 0;\n"
        "        for (let i = 0; i < 4; i++) {\n"
        "          if (i === 2) { continue; }\n"
        "          acc += _0xabc['mix'](x, y);\n"
        "        }\n"
        "        const secretKey = _0xabc.key;\n"
        "        continue;\n"
        "      case '2':\n"
        "        const headerName = 'X-Vault-Signature';\n"
        "        continue;\n"
        "      case '3':\n"
        "        return _0xabc['invoke'](signer, endpoint, secretKey);\n"
        "    }\n"
        "    break;\n"
        "  }\n"
        "}\n"
    )

    res = deobfuscate_js_text(obf_js, beautify=True)

    assert "object_proxy_fold" in res.transforms_applied
    assert "control_flow_unflatten" in res.transforms_applied
    assert "constant_string_folding" in res.transforms_applied

    code = res.deobfuscated_code
    # Dispatcher boilerplate and dead proxy object removed
    assert "switch(" not in code and "switch (" not in code
    assert "_ord[" not in code
    assert "_0xabc" not in code

    # Linear execution order restored: case '2' -> case '0' -> case '1' -> case '3'
    pos_hdr = code.index("headerName")
    pos_ep = code.index("endpoint")
    pos_loop = code.index("for (")
    pos_ret = code.index("return signer(endpoint, secretKey)")
    assert pos_hdr < pos_ep < pos_loop < pos_ret

    # Binary op & call wrapper & string concatenation folded cleanly
    assert "(x ^ y)" in code
    assert "signer(endpoint, secretKey)" in code
    assert "'https://vault.example.com/api/v4/token/verify'" in code
    # Nested `continue;` inside the `for` loop survived intact
    assert "continue;" in code

    # Business signals recovered cleanly
    assert "https://vault.example.com/api/v4/token/verify" in res.signals.endpoints
    assert "X-Vault-Signature" in res.signals.headers
    assert "s3cr3tAESKey2026" in res.signals.key_iv_candidates


def test_js_proxy_mutation_and_nonlinear_cff_safety() -> None:
    # 1. Mutated proxy property must NOT be inlined, while immutable sibling is inlined
    js_mut = (
        "function demo() {\n"
        "  const p = { 'a': 'fixed', 'b': 'initial' };\n"
        "  p.b = 'changed';\n"
        "  return p.a + ':' + p.b;\n"
        "}\n"
    )
    res_mut = deobfuscate_js_text(js_mut, beautify=False)
    assert "object_proxy_fold" in res_mut.transforms_applied
    assert "'fixed'" in res_mut.deobfuscated_code
    assert "p.b" in res_mut.deobfuscated_code

    # 2. Non-linear CFF (conditional top-level `continue`) must NOT be blindly flattened
    js_nonlin = (
        "function tricky(flag) {\n"
        "  const _o = '0|1'.split('|');\n"
        "  let _i = 0;\n"
        "  while (true) {\n"
        "    switch (_o[_i++]) {\n"
        "      case '0':\n"
        "        if (flag) continue;\n"
        "        sideEffect();\n"
        "        continue;\n"
        "      case '1':\n"
        "        return 1;\n"
        "    }\n"
        "    break;\n"
        "  }\n"
        "}\n"
    )
    res_nl = deobfuscate_js_text(js_nonlin, beautify=False)
    assert "control_flow_unflatten" not in res_nl.transforms_applied
    assert "switch" in res_nl.deobfuscated_code


# ---------------------------------------------------------------------------
# WASM 1.0 Disassembler & Offline Micro-Interpreter Tests
# ---------------------------------------------------------------------------


def test_wasm_disassemble_and_emulate_xor_decrypt_and_helper_call() -> None:
    plaintext = b"RIKUNE_WASM_SECRET_2026"
    xor_key = 0x5A
    ciphertext = bytes(b ^ xor_key for b in plaintext)
    wasm_bytes = _build_crypto_wasm(ciphertext, data_offset=0x100)

    # 1. Disassemble `decrypt` by export name
    dis_dec = disassemble_wasm_function(wasm_bytes, "decrypt")
    assert isinstance(dis_dec, WasmFunctionDisasm)
    assert dis_dec.func_index == 1
    assert dis_dec.name == "decrypt"
    assert dis_dec.signature == "(i32, i32, i32) -> (i32)"
    assert dis_dec.locals == ["i32"]
    assert all(isinstance(insn, WasmDisasmInsn) for insn in dis_dec.instructions)

    mnemonics = [insn.mnemonic for insn in dis_dec.instructions]
    for expected in (
        "block",
        "loop",
        "i32.ge_u",
        "br_if",
        "i32.load8_u",
        "i32.xor",
        "i32.store8",
        "i32.add",
        "local.set",
        "br",
        "end",
    ):
        assert expected in mnemonics

    # 2. Disassemble `check` (verifying call target annotation) & internal `func_0` by name and index
    dis_chk = disassemble_wasm_function(wasm_bytes, "check")
    assert dis_chk.func_index == 2
    assert dis_chk.signature == "(i32, i32) -> (i32)"
    call_insns = [i for i in dis_chk.instructions if i.mnemonic == "call"]
    assert len(call_insns) == 1
    assert call_insns[0].operands == "0"
    assert call_insns[0].comment == "func_0"

    dis_helper_by_name = disassemble_wasm_function(wasm_bytes, "func_0")
    dis_helper_by_idx = disassemble_wasm_function(wasm_bytes, 0)
    assert dis_helper_by_name.func_index == 0
    assert dis_helper_by_name == dis_helper_by_idx
    assert [i.mnemonic for i in dis_helper_by_idx.instructions] == [
        "local.get",
        "local.get",
        "i32.xor",
        "global.get",
        "i32.add",
        "end",
    ]

    # 3. Emulate `decrypt` against active Data segment at 0x100
    emu_dec = emulate_wasm_function(
        wasm_bytes,
        "decrypt",
        args=[0x100, len(plaintext), xor_key],
        read_memory={"decrypted": (0x100, len(plaintext))},
    )
    assert isinstance(emu_dec, WasmEmulationResult)
    assert emu_dec.ok is True
    assert emu_dec.error is None
    assert emu_dec.func_name == "decrypt"
    assert emu_dec.func_index == 1
    assert emu_dec.return_values == [len(plaintext)]
    assert emu_dec.memory_writes_count == len(plaintext)
    assert emu_dec.steps_executed > len(plaintext) * 10
    assert emu_dec.memory_reads["decrypted"]["ascii"] == plaintext.decode("ascii")
    assert emu_dec.memory_reads["decrypted"]["hex"] == plaintext.hex()

    # 4. Seed caller buffer via `write_memory` and decrypt it in-place
    custom_plain = b"https://api.internal/v2/auth"
    custom_key = 0x33
    custom_ct = bytes(b ^ custom_key for b in custom_plain)
    emu_seeded = emulate_wasm_function(
        wasm_bytes,
        "decrypt",
        args=[0x400, len(custom_plain), custom_key],
        write_memory={0x400: custom_ct},
        read_memory={"endpoint": (0x400, len(custom_plain))},
    )
    assert emu_seeded.ok is True
    assert emu_seeded.memory_reads["endpoint"]["ascii"] == custom_plain.decode("ascii")

    # 5. Emulate `check(a, b)` calling internal helper `func_0` (both `if` and `else` paths)
    # func_0(a, b) = (a ^ b) + 0x55
    # When a=0xAB, b=0x00 -> (0xAB ^ 0) + 0x55 = 0x100 -> check returns 1
    emu_hit = emulate_wasm_function(wasm_bytes, "check", args=[0xAB, 0x00])
    assert emu_hit.ok is True
    assert emu_hit.return_values == [1]

    # When a=0x10, b=0x05 -> (0x10 ^ 0x05) + 0x55 = 0x15 + 0x55 = 0x6A (106)
    emu_miss = emulate_wasm_function(wasm_bytes, "check", args=[0x10, 0x05])
    assert emu_miss.ok is True
    assert emu_miss.return_values == [0x6A]


def test_wasm_emulation_step_budget_bounds_and_i64_ops() -> None:
    # Build a small module exercising i64 arithmetic, rotations, signed div/rem, and OOB trap
    # type 0: (i32, i32) -> (i32)
    # type 1: (i64, i64) -> (i64)
    sec_type = _section(1, _vec([b"\x60\x02\x7f\x7f\x01\x7f", b"\x60\x02\x7e\x7e\x01\x7e"]))
    sec_func = _section(3, _vec([_uleb(0), _uleb(1), _uleb(0)]))
    sec_mem = _section(5, _vec([b"\x00" + _uleb(1)]))
    sec_export = _section(
        7,
        _vec(
            [
                _name("sdiv_rem") + b"\x00" + _uleb(0),
                _name("mix64") + b"\x00" + _uleb(1),
                _name("oob_read") + b"\x00" + _uleb(2),
            ]
        ),
    )

    # func 0: (a /_s b) * 100 + (a %_s b)  (for -7, 2 -> (-3)*100 + (-1) = -301)
    body_sdiv = (
        b"\x00"
        + b"\x20\x00\x20\x01\x6d"  # i32.div_s
        + b"\x41" + _sleb(100)
        + b"\x6c"  # i32.mul
        + b"\x20\x00\x20\x01\x6f"  # i32.rem_s
        + b"\x6a"  # i32.add
        + b"\x0b"
    )
    # func 1: rotl64(a, 8) ^ (b + 1)
    body_i64 = (
        b"\x00"
        + b"\x20\x00"
        + b"\x42" + _sleb(8)
        + b"\x89"  # i64.rotl
        + b"\x20\x01"
        + b"\x42" + _sleb(1)
        + b"\x7c"  # i64.add
        + b"\x85"  # i64.xor
        + b"\x0b"
    )
    # func 2: load from ptr (triggers OOB when ptr >= 65536)
    body_oob = b"\x00\x20\x00\x28\x02\x00\x0b"

    sec_code = _section(10, _vec([_uleb(len(b)) + b for b in (body_sdiv, body_i64, body_oob)]))
    wasm = b"\x00asm\x01\x00\x00\x00" + sec_type + sec_func + sec_mem + sec_export + sec_code

    # Signed division truncates toward zero (-7 / 2 == -3, -7 % 2 == -1)
    r_div = emulate_wasm_function(wasm, "sdiv_rem", args=[-7, 2])
    assert r_div.ok is True
    assert r_div.return_values == [-301]

    # i64.rotl + i64.add + i64.xor
    r_i64 = emulate_wasm_function(wasm, "mix64", args=[0x0102030405060708, 0xFF])
    expected_i64 = 0x0203040506070801 ^ 0x100
    assert r_i64.ok is True
    assert r_i64.return_values == [expected_i64]

    # Out-of-bounds memory read traps cleanly
    r_oob = emulate_wasm_function(wasm, "oob_read", args=[0x10000, 0])
    assert r_oob.ok is False
    assert r_oob.error is not None
    assert "Out-of-bounds" in r_oob.error

    # Step budget enforced cleanly on tight budget
    wasm_loop = _build_crypto_wasm(b"A" * 64)
    r_budget = emulate_wasm_function(wasm_loop, "decrypt", args=[0x100, 64, 0x5A], max_steps=20)
    assert r_budget.ok is False
    assert r_budget.error is not None
    assert "Step budget exceeded" in r_budget.error
    assert r_budget.steps_executed == 20
