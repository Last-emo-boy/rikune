"""Unit tests for Rikune v2.8.0 Lane 2: live custom cipher & Unicorn API stub plugins."""

from __future__ import annotations

import struct
from typing import Any, Literal

import pytest
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, Uc

from rikune.core.plugins import PluginRegistry
from rikune.static.crypto_ops import (
    crypto_transform,
    list_custom_ciphers,
    register_custom_cipher,
    unregister_custom_cipher,
)
from rikune.verify.stubs import StubContext, StubEngine
from rikune.verify.unicorn_emu import emulate_bytes


def _x64_call_iat(iat_slot: int) -> bytes:
    """Assemble x86_64: movabs rax, iat_slot; call qword ptr [rax]; ret."""
    return b"\x48\xb8" + struct.pack("<Q", iat_slot) + b"\xff\x10\xc3"


def _arm64_call_iat_via_x16() -> bytes:
    """Assemble ARM64: stp x29, x30, [sp, #-16]!; ldr x17, [x16]; blr x17; ldp x29, x30, [sp], #16; ret."""
    return struct.pack("<IIIII", 0xA9BF7BFD, 0xF9400211, 0xD63F0220, 0xA8C17BFD, 0xD65F03C0)


# ---------------------------------------------------------------------------
# 1. Custom Cipher Plugin Registry (static/crypto_ops.py)
# ---------------------------------------------------------------------------


def test_custom_cipher_register_roundtrip_and_unregister() -> None:
    cipher_name = "Custom_Shift_Cipher"
    normalized = "custom-shift-cipher"

    def custom_shift(
        operation: Literal["encrypt", "decrypt"],
        data: bytes,
        key: bytes,
        iv: bytes | None,
    ) -> bytes:
        salt = iv[0] if iv else 0
        out = bytearray(len(data))
        for i, b in enumerate(data):
            k = (key[i % len(key)] + salt) & 0xFF
            out[i] = ((b + k) if operation == "encrypt" else (b - k)) & 0xFF
        return bytes(out)

    try:
        register_custom_cipher(cipher_name, custom_shift)
        assert normalized in list_custom_ciphers()

        plaintext = b"Rikune-v2.8-CustomCipher!"
        key = b"\x11\x22\x33\x44"
        iv = b"\x07"

        enc = crypto_transform(
            algorithm="custom_shift_cipher",
            operation="encrypt",
            data=plaintext,
            key=key,
            iv=iv,
        )
        assert enc.algorithm == normalized
        assert enc.operation == "encrypt"
        assert enc.output_size == len(plaintext)
        assert enc.output_length == len(plaintext)
        assert enc.notes == ["Executed via custom cipher plugin"]
        assert enc.output_hex != plaintext.hex()

        dec = crypto_transform(
            algorithm="CUSTOM-SHIFT-CIPHER",
            operation="decrypt",
            data=bytes.fromhex(enc.output_hex),
            key=key,
            iv=iv,
        )
        assert dec.algorithm == normalized
        assert dec.operation == "decrypt"
        assert dec.output_hex == plaintext.hex()
        assert dec.output_ascii == plaintext.decode("ascii")
        assert dec.output_length == len(plaintext)
        assert dec.notes == ["Executed via custom cipher plugin"]
    finally:
        removed = unregister_custom_cipher(cipher_name)
        assert removed is True
        assert unregister_custom_cipher(cipher_name) is False
        assert normalized not in list_custom_ciphers()

    with pytest.raises(ValueError, match="Unsupported algorithm"):
        crypto_transform(algorithm=normalized, operation="decrypt", data=b"\x00", key=b"\x01")


def test_custom_cipher_validation_errors() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        register_custom_cipher("   ", lambda _op, data, _key, _iv: data)

    with pytest.raises(TypeError, match="callable"):
        register_custom_cipher("bad-cipher", "not-callable")  # type: ignore[arg-type]

    try:
        register_custom_cipher("bad-return", lambda _op, _d, _k, _iv: "nope")  # type: ignore[arg-type,return-value]
        with pytest.raises(TypeError, match="must return bytes"):
            crypto_transform(algorithm="bad-return", operation="encrypt", data=b"x", key=b"k")
    finally:
        unregister_custom_cipher("bad-return")


# ---------------------------------------------------------------------------
# 2. Custom Unicorn API Stub Injection (x86_64 & ARM64 + StubContext)
# ---------------------------------------------------------------------------


def test_custom_stub_x86_64_iat_and_stub_context() -> None:
    iat_slot = 0x200000
    out_buf = 0x300000
    observed: dict[str, Any] = {}

    def my_transform_stub(ctx: StubContext) -> int:
        observed["arch"] = ctx.arch
        observed["symbol"] = ctx.symbol
        src_ptr = ctx.read_arg(0)
        dst_ptr = ctx.read_arg(1)
        length = ctx.read_arg(2)

        text = ctx.read_cstr(src_ptr)
        raw = ctx.read_bytes(src_ptr, length)
        scratch = ctx.alloc_heap(64)
        assert scratch != 0

        transformed = text.upper().encode("ascii") + b"\x00"
        ctx.write_bytes(scratch, transformed)
        observed["scratch_readback"] = ctx.read_bytes(scratch, len(transformed))
        ctx.write_bytes(dst_ptr, transformed)
        observed["raw"] = raw
        return 0x1337

    res = emulate_bytes(
        _x64_call_iat(iat_slot),
        arch="x86_64",
        base_address=0x100000,
        args=["hello_plugin", out_buf, 12],
        write_memory={out_buf: b"\x00" * 64},
        read_memory={"out": (out_buf, 16)},
        stub_imports={iat_slot: "imp.my_custom_xform@plt"},
        custom_stubs={"_my_custom_xform": my_transform_stub},
    )

    assert res.ok is True, res.error
    assert res.return_value == 0x1337
    assert observed["arch"] == "x86_64"
    assert observed["symbol"] == "my_custom_xform"
    assert observed["raw"] == b"hello_plugin"
    assert observed["scratch_readback"] == b"HELLO_PLUGIN\x00"

    out_bytes = bytes.fromhex(res.memory_reads["out"]["hex"])
    assert out_bytes.startswith(b"HELLO_PLUGIN\x00")

    stub_calls = res.memory_reads["__stub_calls__"]
    assert stub_calls["count"] == 1
    assert stub_calls["unimplemented_symbols"] == []
    assert stub_calls["calls"][0]["symbol"] == "my_custom_xform"
    assert stub_calls["calls"][0]["implemented"] is True
    assert stub_calls["calls"][0]["custom_stub"] is True
    assert stub_calls["calls"][0]["return_value"] == 0x1337


def test_custom_stub_arm64_iat_and_plugin_registry_structured_dict() -> None:
    iat_slot = 0x200000
    out_buf = 0x300000
    observed: dict[str, Any] = {}

    class DemoStubPlugin:
        name = "demo-arm64-stub"
        version = "1.0.0"
        description = "Registers custom ARM64 API stub via structured api_stubs registry"

        def register_stubs(self, stub_registry: dict[str, Any]) -> None:
            def arm_custom_api(ctx: StubContext) -> int:
                observed["arch"] = ctx.arch
                observed["symbol"] = ctx.symbol
                name_ptr = ctx.read_arg(0)
                dst_ptr = ctx.read_arg(1)
                xor_key = ctx.read_arg(2) & 0xFF

                msg = ctx.read_cstr(name_ptr)
                raw = ctx.read_bytes(name_ptr, len(msg))
                heap_ptr = ctx.alloc_heap(32)
                assert heap_ptr != 0
                encoded = bytes(b ^ xor_key for b in raw)
                ctx.write_bytes(heap_ptr, encoded)
                ctx.write_bytes(dst_ptr, ctx.read_bytes(heap_ptr, len(encoded)))
                return 0xBEEF

            stub_registry.setdefault("api_stubs", {})["arm_custom_api"] = arm_custom_api
            stub_registry.setdefault("ciphers", {})["ignored_cipher_entry"] = (
                lambda _op, d, _k, _iv: d
            )

    registry = PluginRegistry(allow_external=False)
    registry.register_stub(DemoStubPlugin())
    stub_registry: dict[str, Any] = {}
    applied = registry.apply_stubs(stub_registry)
    assert applied == ["demo-arm64-stub"]

    res = emulate_bytes(
        _arm64_call_iat_via_x16(),
        arch="arm64",
        base_address=0x100000,
        args=["arm64_ok", out_buf, 0x5A],
        registers={"x16": iat_slot},
        write_memory={out_buf: b"\x00" * 32},
        read_memory={"out": (out_buf, 8)},
        stub_imports={iat_slot: "_arm_custom_api"},
        custom_stubs=stub_registry,
    )

    assert res.ok is True, res.error
    assert res.return_value == 0xBEEF
    assert observed["arch"] == "arm64"
    assert observed["symbol"] == "arm_custom_api"

    expected = bytes(b ^ 0x5A for b in b"arm64_ok")
    assert bytes.fromhex(res.memory_reads["out"]["hex"]) == expected

    stub_calls = res.memory_reads["__stub_calls__"]
    assert stub_calls["count"] == 1
    assert stub_calls["unimplemented_symbols"] == []
    assert stub_calls["calls"][0]["symbol"] == "arm_custom_api"
    assert stub_calls["calls"][0]["custom_stub"] is True
    assert stub_calls["calls"][0]["return_value"] == 0xBEEF


# ---------------------------------------------------------------------------
# 3. Overriding Standard Libc Symbols (getenv, built-in strlen) & None return
# ---------------------------------------------------------------------------


def test_custom_stub_overrides_getenv_and_builtin_strlen() -> None:
    iat_slot = 0x200000

    def fake_getenv(ctx: StubContext) -> int:
        var_name = ctx.read_cstr(ctx.read_arg(0))
        if var_name == "RIKUNE_TOKEN":
            ptr = ctx.alloc_heap(32)
            ctx.write_bytes(ptr, b"FLAG{stub_env}\x00")
            return ptr
        return 0

    res_env = emulate_bytes(
        _x64_call_iat(iat_slot),
        arch="x86_64",
        base_address=0x100000,
        args=["RIKUNE_TOKEN"],
        read_memory={"env_val": ("@rax", 14)},
        stub_imports={iat_slot: "getenv@@GLIBC_2.2.5"},
        custom_stubs={"api_stubs": {"getenv": fake_getenv}},
    )

    assert res_env.ok is True, res_env.error
    assert res_env.return_value != 0
    assert res_env.memory_reads["env_val"]["ascii"] == "FLAG{stub_env}"
    env_calls = res_env.memory_reads["__stub_calls__"]
    assert env_calls["count"] == 1
    assert env_calls["unimplemented_symbols"] == []
    assert env_calls["calls"][0]["symbol"] == "getenv"
    assert env_calls["calls"][0]["custom_stub"] is True

    # Override an already-built-in libc stub (`strlen`) cleanly and verify custom handler wins.
    def fake_strlen(ctx: StubContext) -> int:
        assert ctx.read_cstr(ctx.read_arg(0)) == "abc"
        return 999

    res_strlen = emulate_bytes(
        _x64_call_iat(iat_slot),
        arch="x86_64",
        base_address=0x100000,
        args=["abc"],
        stub_imports={iat_slot: "_strlen"},
        custom_stubs={"imp.strlen@plt": fake_strlen},
    )

    assert res_strlen.ok is True, res_strlen.error
    assert res_strlen.return_value == 999
    strlen_calls = res_strlen.memory_reads["__stub_calls__"]
    assert strlen_calls["calls"][0]["symbol"] == "strlen"
    assert strlen_calls["calls"][0]["custom_stub"] is True


def test_custom_stub_none_return_defaults_to_zero_and_call_log_alias() -> None:
    iat_slot = 0x200000
    called: list[str] = []

    def void_stub(ctx: StubContext) -> None:
        called.append(ctx.symbol)
        return None

    res = emulate_bytes(
        _x64_call_iat(iat_slot),
        arch="x86_64",
        base_address=0x100000,
        registers={"rax": 0xDEAD},
        stub_imports={iat_slot: "my_void_api"},
        custom_stubs={"my_void_api": void_stub},
    )
    assert res.ok is True, res.error
    assert called == ["my_void_api"]
    assert res.return_value == 0
    assert res.memory_reads["__stub_calls__"]["calls"][0]["return_value"] == 0
    assert res.memory_reads["__stub_calls__"]["calls"][0]["custom_stub"] is True

    # Direct StubEngine unit verification of register_custom_stubs & call_log alias.
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped: list[tuple[int, int]] = []

    def _map(start: int, size: int) -> None:
        p_start = start & ~0xFFF
        p_end = ((start + max(1, size) + 0xFFF) // 0x1000) * 0x1000
        uc.mem_map(p_start, p_end - p_start, UC_PROT_ALL)
        mapped.append((p_start, p_end))

    eng = StubEngine(
        uc,
        arch="x86_64",
        calling_convention="sysv",
        is_64=True,
        heap_cursor=0x6000_0000_0000,
        heap_end=0x6000_0010_0000,
        map_range=_map,
    )
    registered = eng.register_custom_stubs(
        {
            "api_stubs": {"_structured_api": lambda _ctx: 1},
            "flat_api@plt": lambda _ctx: 2,
            "ciphers": {"not_an_api": lambda _op, d, _k, _iv: d},
            "non_callable_meta": "ignored",
        }
    )
    assert registered == 2
    assert eng.allocate_stub_slot("structured_api") is not None
    assert eng.allocate_stub_slot("flat_api") is not None
    assert eng.call_log is eng.calls
