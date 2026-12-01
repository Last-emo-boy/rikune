"""Unit tests for Lane 2 (v2.6.0): multi-binary project linker & defensive static taint auditor."""

from __future__ import annotations

import io
import json
import struct
import zipfile
from pathlib import Path

from rikune.core.models import (
    BasicBlock,
    BinaryMetadata,
    CallGraphEdge,
    CfgResult,
    ExportEntry,
    ImportEntry,
)
from rikune.graph.project_link import (
    ProjectLinkReport,
    link_project_samples,
    mangle_jni_name,
)
from rikune.graph.taint_audit import (
    StaticTaintAuditReport,
    audit_static_taint,
)

# ---------------------------------------------------------------------------
# Pure-Python synthetic binary builders (DEX, APK, WASM, ASAR)
# ---------------------------------------------------------------------------


def _uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _sleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        done = (val == 0 and (b & 0x40) == 0) or (val == -1 and (b & 0x40) != 0)
        if done:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _build_jni_dex() -> bytes:
    """Build a valid DEX 035 binary with `<clinit>` calling `System.loadLibrary("demo_crypto")`
    and three native methods:
      - `com.demo.Crypto->native_decrypt(Ljava/lang/String;)Ljava/lang/String;` (static Java_* export)
      - `com.demo.Crypto->dynamicSign(Ljava/lang/String;)Ljava/lang/String;` (JNI_OnLoad RegisterNatives)
      - `com.demo.Crypto->missingNative()V` (intentionally unresolved)
    """
    strings = [
        "<clinit>",  # 0
        "Lcom/demo/Crypto;",  # 1
        "Ljava/lang/Object;",  # 2
        "Ljava/lang/String;",  # 3
        "Ljava/lang/System;",  # 4
        "LL",  # 5 shorty: (String) -> String
        "V",  # 6 shorty: () -> void
        "VL",  # 7 shorty: (String) -> void
        "demo_crypto",  # 8
        "dynamicSign",  # 9
        "loadLibrary",  # 10
        "missingNative",  # 11
        "native_decrypt",  # 12
    ]
    # type_ids -> string indices
    type_str_indices = [
        1,  # type 0: Lcom/demo/Crypto;
        2,  # type 1: Ljava/lang/Object;
        3,  # type 2: Ljava/lang/String;
        4,  # type 3: Ljava/lang/System;
        6,  # type 4: V
    ]
    # proto_ids: (shorty_idx, return_type_idx, param_type_indices)
    protos = [
        (6, 4, []),  # proto 0: ()V
        (7, 4, [2]),  # proto 1: (Ljava/lang/String;)V
        (5, 2, [2]),  # proto 2: (Ljava/lang/String;)Ljava/lang/String;
    ]
    # method_ids: (class_type_idx, proto_idx, name_str_idx)
    methods = [
        (0, 0, 0),  # method 0: com.demo.Crypto-><clinit>()V
        (0, 2, 12),  # method 1: com.demo.Crypto->native_decrypt(Ljava/lang/String;)Ljava/lang/String;
        (0, 2, 9),  # method 2: com.demo.Crypto->dynamicSign(Ljava/lang/String;)Ljava/lang/String;
        (0, 0, 11),  # method 3: com.demo.Crypto->missingNative()V
        (3, 1, 10),  # method 4: java.lang.System->loadLibrary(Ljava/lang/String;)V
    ]

    # <clinit> bytecode:
    #   const-string v0, string@8 ("demo_crypto")               -> [0x001a, 0x0008]
    #   invoke-static {v0}, method@4 (System.loadLibrary)       -> [0x1071, 0x0004, 0x0000]
    #   return-void                                             -> [0x000e]
    clinit_units = [0x001A, 0x0008, 0x1071, 0x0004, 0x0000, 0x000E]

    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(strings) * 4
    proto_ids_off = type_ids_off + len(type_str_indices) * 4
    field_ids_off = proto_ids_off + len(protos) * 12
    method_ids_off = field_ids_off
    class_defs_off = method_ids_off + len(methods) * 8
    data_off = class_defs_off + 32

    data_buf = bytearray()

    def alloc(raw: bytes, align: int = 1) -> int:
        if align > 1:
            rem = (data_off + len(data_buf)) % align
            if rem:
                data_buf.extend(b"\x00" * (align - rem))
        off = data_off + len(data_buf)
        data_buf.extend(raw)
        return off

    string_data_offsets: list[int] = []
    for s in strings:
        utf8 = s.encode("utf-8").replace(b"\x00", b"\xc0\x80")
        string_data_offsets.append(alloc(_uleb128(len(s)) + utf8 + b"\x00"))

    proto_param_offsets: list[int] = []
    for _shorty, _ret, param_types in protos:
        if param_types:
            tl = struct.pack(f"<I{len(param_types)}H", len(param_types), *param_types)
            proto_param_offsets.append(alloc(tl, align=4))
        else:
            proto_param_offsets.append(0)

    # code_item for <clinit>
    clinit_hdr = struct.pack("<HHHHII", 2, 0, 1, 0, 0, len(clinit_units))
    clinit_body = struct.pack(f"<{len(clinit_units)}H", *clinit_units)
    clinit_code_off = alloc(clinit_hdr + clinit_body, align=4)

    # class_data_item: 0 static fields, 0 instance fields, 4 direct methods, 0 virtual methods
    # ACC_STATIC=0x08, ACC_PUBLIC=0x01, ACC_NATIVE=0x100, ACC_CONSTRUCTOR=0x10000
    cdata = bytearray()
    cdata.extend(_uleb128(0))  # static_fields
    cdata.extend(_uleb128(0))  # instance_fields
    cdata.extend(_uleb128(4))  # direct_methods
    cdata.extend(_uleb128(0))  # virtual_methods
    # method 0: <clinit> (diff=0)
    cdata.extend(_uleb128(0) + _uleb128(0x10008) + _uleb128(clinit_code_off))
    # method 1: native_decrypt (diff=1, public static native, code_off=0)
    cdata.extend(_uleb128(1) + _uleb128(0x0109) + _uleb128(0))
    # method 2: dynamicSign (diff=1, public static native, code_off=0)
    cdata.extend(_uleb128(1) + _uleb128(0x0109) + _uleb128(0))
    # method 3: missingNative (diff=1, public static native, code_off=0)
    cdata.extend(_uleb128(1) + _uleb128(0x0109) + _uleb128(0))
    class_data_off = alloc(bytes(cdata))

    file_size = data_off + len(data_buf)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<III", header, 0x20, file_size, header_size, 0x12345678)
    struct.pack_into(
        "<12I",
        header,
        0x38,
        len(strings),
        string_ids_off,
        len(type_str_indices),
        type_ids_off,
        len(protos),
        proto_ids_off,
        0,
        0,
        len(methods),
        method_ids_off,
        1,
        class_defs_off,
    )
    struct.pack_into("<II", header, 0x68, len(data_buf), data_off)

    out = bytearray(header)
    for off in string_data_offsets:
        out.extend(struct.pack("<I", off))
    for s_idx in type_str_indices:
        out.extend(struct.pack("<I", s_idx))
    for (shorty_idx, ret_idx, _params), p_off in zip(protos, proto_param_offsets, strict=True):
        out.extend(struct.pack("<III", shorty_idx, ret_idx, p_off))
    for cls_idx, proto_idx, name_idx in methods:
        out.extend(struct.pack("<HHI", cls_idx, proto_idx, name_idx))
    # class_def_item (32 bytes): class_idx=0, access=public(1), superclass=1, class_data_off
    out.extend(struct.pack("<8I", 0, 1, 1, 0, 0xFFFFFFFF, 0, class_data_off, 0))
    out.extend(data_buf)
    return bytes(out)


def _build_apk(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes((sec_id,)) + _uleb128(len(payload)) + payload


def _wasm_vec(items: list[bytes]) -> bytes:
    return _uleb128(len(items)) + b"".join(items)


def _wasm_name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _uleb128(len(raw)) + raw


def _build_test_wasm() -> bytes:
    """Assemble a valid WASM 1.0 module exporting `decrypt` and `verify_sig`."""
    type_0 = b"\x60\x02\x7f\x7f\x01\x7f"  # (i32, i32) -> (i32)
    sec_type = _wasm_section(1, _wasm_vec([type_0]))
    sec_func = _wasm_section(3, _wasm_vec([_uleb128(0), _uleb128(0)]))
    sec_export = _wasm_section(
        7,
        _wasm_vec(
            [
                _wasm_name("decrypt") + b"\x00" + _uleb128(0),
                _wasm_name("verify_sig") + b"\x00" + _uleb128(1),
            ]
        ),
    )
    body_decrypt = b"\x00\x20\x00\x20\x01\x73\x0b"  # local.get 0; local.get 1; i32.xor; end
    body_verify = b"\x00\x20\x00\x20\x01\x46\x0b"  # local.get 0; local.get 1; i32.eq; end
    sec_code = _wasm_section(
        10,
        _wasm_vec([_uleb128(len(body_decrypt)) + body_decrypt, _uleb128(len(body_verify)) + body_verify]),
    )
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_func + sec_export + sec_code


def _build_asar(files: dict[str, bytes]) -> bytes:
    """Build a valid Chrome Pickle Electron .asar archive."""
    root: dict[str, object] = {"files": {}}
    payload = bytearray()
    for rel_path, content in files.items():
        offset = len(payload)
        payload.extend(content)
        parts = rel_path.split("/")
        cur = root["files"]
        assert isinstance(cur, dict)
        for folder in parts[:-1]:
            if folder not in cur:
                cur[folder] = {"files": {}}
            nxt = cur[folder]
            assert isinstance(nxt, dict)
            cur = nxt["files"]
            assert isinstance(cur, dict)
        cur[parts[-1]] = {"offset": str(offset), "size": len(content)}

    json_bytes = json.dumps(root, separators=(",", ":")).encode("utf-8")
    pad = (-len(json_bytes)) % 4
    aligned_str_len = len(json_bytes) + pad
    aligned_size = 4 + aligned_str_len
    header_size = 4 + aligned_size
    header = (
        struct.pack("<IIII", 4, header_size, aligned_size, len(json_bytes))
        + json_bytes
        + b"\x00" * pad
    )
    return header + bytes(payload)


# ---------------------------------------------------------------------------
# Project Linker Tests
# ---------------------------------------------------------------------------


def test_jni_name_mangling_escaping() -> None:
    """JNI name mangling properly escapes underscores (`_1`) and overloaded signatures."""
    assert mangle_jni_name("com.demo.Crypto", "native_decrypt") == "Java_com_demo_Crypto_native_1decrypt"
    assert (
        mangle_jni_name("Lcom/demo/My_Class;", "check_key")
        == "Java_com_demo_My_1Class_check_1key"
    )
    assert (
        mangle_jni_name("com.demo.Crypto", "decrypt", "(Ljava/lang/String;)I")
        == "Java_com_demo_Crypto_decrypt__Ljava_lang_String_2"
    )


def test_project_link_apk_dex_to_jni_so(tmp_path: Path) -> None:
    """APK/DEX native methods & System.loadLibrary cross-link to JNI `.so` exports & RegisterNatives."""
    dex_bytes = _build_jni_dex()
    apk_path = tmp_path / "demo_app.apk"
    apk_path.write_bytes(_build_apk({"classes.dex": dex_bytes, "AndroidManifest.xml": b"\x03\x00"}))

    # Synthetic .so blob containing RegisterNatives class/method/signature strings for dynamicSign
    so_path = tmp_path / "libdemo_crypto.so"
    so_path.write_bytes(
        b"\x00com/demo/Crypto\x00dynamicSign\x00(Ljava/lang/String;)Ljava/lang/String;\x00"
    )
    so_meta = BinaryMetadata(
        file_format="elf",
        arch="arm64",
        bits=64,
        exports=[
            ExportEntry(name="JNI_OnLoad", address=0x4000),
            ExportEntry(name="Java_com_demo_Crypto_native_1decrypt", address=0x4120),
        ],
    )

    report = link_project_samples(
        [
            ("apk_1", apk_path, None),
            ("so_1", so_path, so_meta),
        ]
    )

    assert isinstance(report, ProjectLinkReport)
    roles = {c.sample_id: c.role for c in report.components}
    assert roles == {"apk_1": "apk", "so_1": "native_lib"}

    # 1. System.loadLibrary("demo_crypto") -> libdemo_crypto.so
    load_links = [
        lk for lk in report.links if lk.kind == "dex_to_jni" and "loadLibrary" in lk.source_symbol
    ]
    assert len(load_links) == 1
    assert load_links[0].source_sample == "apk_1"
    assert load_links[0].target_sample == "so_1"
    assert load_links[0].target_symbol == "libdemo_crypto.so"
    assert load_links[0].target_address == 0x4000
    assert load_links[0].target_address_hex == "0x4000"
    assert load_links[0].confidence == "high"

    # 2. Static Java_com_demo_Crypto_native_1decrypt export link
    static_jni = [
        lk
        for lk in report.links
        if lk.kind == "dex_to_jni" and lk.target_symbol == "Java_com_demo_Crypto_native_1decrypt"
    ]
    assert len(static_jni) == 1
    assert "native_decrypt" in static_jni[0].source_symbol
    assert static_jni[0].target_address == 0x4120
    assert static_jni[0].target_address_hex == "0x4120"
    assert static_jni[0].confidence == "high"

    # 3. Dynamic JNI_OnLoad RegisterNatives heuristic link for dynamicSign
    dyn_jni = [
        lk
        for lk in report.links
        if lk.kind == "dex_to_jni" and "RegisterNatives" in lk.target_symbol
    ]
    assert len(dyn_jni) == 1
    assert "dynamicSign" in dyn_jni[0].source_symbol
    assert dyn_jni[0].target_address == 0x4000

    # 4. Unresolved native method reported cleanly
    unres_refs = [u["reference"] for u in report.unresolved_references]
    assert any("missingNative" in ref for ref in unres_refs)


def test_project_link_js_and_asar_to_wasm(tmp_path: Path) -> None:
    """JS and Electron ASAR scripts link `.wasm` loads and `exports.<fn>` calls to compiled WASM."""
    wasm_path = tmp_path / "crypto.wasm"
    wasm_path.write_bytes(_build_test_wasm())

    js_path = tmp_path / "app.js"
    js_path.write_text(
        """
        async function run(a, b) {
          const res = await WebAssembly.instantiateStreaming(fetch('./crypto.wasm'));
          const { verify_sig } = res.instance.exports;
          const out = res.instance.exports.decrypt(a, b);
          return verify_sig(out, 42);
        }
        """,
        encoding="utf-8",
    )

    asar_path = tmp_path / "app.asar"
    asar_path.write_bytes(
        _build_asar(
            {
                "package.json": b'{"name":"demo-electron","main":"main.js"}',
                "main.js": (
                    b"const addon = require('./native_addon.node');\n"
                    b"const mod = WebAssembly.instantiate(fetch('crypto.wasm'));\n"
                    b"mod.instance.exports.decrypt(1, 2);\n"
                    b"addon.sign_token('abc');\n"
                ),
            }
        )
    )

    addon_path = tmp_path / "native_addon.node"
    addon_path.write_bytes(b"")
    addon_meta = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        exports=[ExportEntry(name="sign_token", address=0x2080)],
    )

    report = link_project_samples(
        [
            ("js_1", js_path, None),
            ("wasm_1", wasm_path, None),
            ("asar_1", asar_path, None),
            ("node_1", addon_path, addon_meta),
        ]
    )

    roles = {c.sample_id: c.role for c in report.components}
    assert roles == {
        "js_1": "js_script",
        "wasm_1": "wasm_module",
        "asar_1": "asar_bundle",
        "node_1": "native_lib",
    }

    # JS -> WASM links
    js_wasm_links = [lk for lk in report.links if lk.kind == "js_to_wasm"]
    target_syms = {lk.target_symbol for lk in js_wasm_links}
    assert {"crypto.wasm", "decrypt", "verify_sig"}.issubset(target_syms)
    decrypt_link = next(lk for lk in js_wasm_links if lk.target_symbol == "decrypt")
    assert decrypt_link.source_sample == "js_1"
    assert decrypt_link.target_sample == "wasm_1"
    assert decrypt_link.target_address is not None and decrypt_link.target_address > 0
    assert decrypt_link.target_address_hex == f"0x{decrypt_link.target_address:x}"
    assert decrypt_link.confidence == "high"

    # ASAR -> WASM links
    asar_links = [lk for lk in report.links if lk.kind == "asar_to_js_or_wasm"]
    assert any(lk.target_sample == "wasm_1" and lk.target_symbol == "decrypt" for lk in asar_links)

    # ASAR require('./native_addon.node') + sign_token -> native_lib export
    native_links = [
        lk for lk in report.links if lk.kind == "import_to_export" and lk.source_sample == "asar_1"
    ]
    assert any(lk.target_sample == "node_1" and lk.target_symbol == "native_addon.node" for lk in native_links)
    assert any(
        lk.target_sample == "node_1"
        and lk.target_symbol == "sign_token"
        and lk.target_address == 0x2080
        for lk in native_links
    )


def test_project_link_native_import_to_export(tmp_path: Path) -> None:
    """Native executable imports resolve cleanly to custom shared library exports without libc noise."""
    exe_path = tmp_path / "client_app"
    exe_path.write_bytes(b"")
    exe_meta = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        libraries=["libcrypto_custom.so", "libc.so.6"],
        imports=[
            ImportEntry(library="libcrypto_custom.so", name="crypto_verify", address=0x601018),
            ImportEntry(library="libcrypto_custom.so", name="crypto_missing", address=0x601020),
            ImportEntry(library="libc.so.6", name="printf", address=0x601028),
        ],
    )

    lib_path = tmp_path / "libcrypto_custom.so"
    lib_path.write_bytes(b"")
    lib_meta = BinaryMetadata(
        file_format="elf",
        arch="x86_64",
        bits=64,
        exports=[
            ExportEntry(name="crypto_verify", address=0x1140),
            ExportEntry(name="crypto_init", address=0x1100),
        ],
    )

    report = link_project_samples(
        [
            ("exe_1", exe_path, exe_meta),
            ("lib_1", lib_path, lib_meta),
        ]
    )

    roles = {c.sample_id: c.role for c in report.components}
    assert roles == {"exe_1": "executable", "lib_1": "native_lib"}

    imp_links = [lk for lk in report.links if lk.kind == "import_to_export"]
    assert len(imp_links) == 1
    assert imp_links[0].source_sample == "exe_1"
    assert imp_links[0].source_symbol == "crypto_verify"
    assert imp_links[0].target_sample == "lib_1"
    assert imp_links[0].target_symbol == "crypto_verify"
    assert imp_links[0].target_address == 0x1140
    assert imp_links[0].target_address_hex == "0x1140"
    assert imp_links[0].confidence == "high"

    # Missing custom export is flagged; standard libc printf is NOT flagged as unresolved
    unres_refs = [u["reference"] for u in report.unresolved_references]
    assert "libcrypto_custom.so!crypto_missing" in unres_refs
    assert not any("printf" in ref for ref in unres_refs)


# ---------------------------------------------------------------------------
# Defensive Static Taint Audit Tests
# ---------------------------------------------------------------------------


def test_taint_audit_unguarded_arg1_to_strcpy() -> None:
    """Unguarded `arg1 -> strcpy` is flagged as HIGH `buffer_overflow_risk` with remediation."""
    cfg = CfgResult(
        backend="test",
        address=0x401000,
        name="copy_username",
        blocks=[
            BasicBlock(
                address=0x401000,
                size=24,
                instructions=[
                    "0x401000: push rbp",
                    "0x401001: mov rbp, rsp",
                    "0x401004: sub rsp, 0x50",
                    "0x401008: mov qword ptr [rbp - 0x48], rdi",
                    "0x40100c: mov rsi, qword ptr [rbp - 0x48]",
                    "0x401010: lea rdi, [rbp - 0x40]",
                    "0x401014: call sym.imp.strcpy",
                    "0x401019: leave",
                    "0x40101a: ret",
                ],
                jump_target=None,
                fail_target=None,
            )
        ],
    )

    report = audit_static_taint([cfg])
    assert isinstance(report, StaticTaintAuditReport)
    assert report.functions_audited == 1
    assert len(report.findings) == 1

    f = report.findings[0]
    assert f.severity == "high"
    assert f.category == "buffer_overflow_risk"
    assert f.function_name == "copy_username"
    assert f.function_addr == 0x401000
    assert f.source_kind == "arg1"
    assert f.sink_name == "strcpy"
    assert f.sink_block_addr == 0x401000
    assert f.sink_block_hex == "0x401000"
    assert f.has_bounds_guard is False
    assert f.tainted_path_blocks == ["0x401000"]
    assert "strlcpy" in f.remediation or "snprintf" in f.remediation


def test_taint_audit_guarded_arg1_cmp_memcpy() -> None:
    """Guarded `arg1 -> cmp -> memcpy` sets `has_bounds_guard=True` and lowers severity."""
    cfg = CfgResult(
        backend="test",
        address=0x402000,
        name="safe_copy_packet",
        blocks=[
            BasicBlock(
                address=0x402000,
                size=16,
                instructions=[
                    "0x402000: push rbp",
                    "0x402001: mov rbp, rsp",
                    "0x402004: sub rsp, 0x50",
                    "0x402008: cmp rdi, 0x40",
                    "0x40200c: ja 0x402040",
                ],
                jump_target=0x402040,
                fail_target=0x402010,
            ),
            BasicBlock(
                address=0x402010,
                size=20,
                instructions=[
                    "0x402010: mov rdx, rdi",
                    "0x402013: lea rdi, [rbp - 0x40]",
                    "0x402017: call sym.imp.memcpy",
                    "0x40201c: jmp 0x402040",
                ],
                jump_target=0x402040,
                fail_target=None,
            ),
            BasicBlock(
                address=0x402040,
                size=4,
                instructions=[
                    "0x402040: leave",
                    "0x402041: ret",
                ],
                jump_target=None,
                fail_target=None,
            ),
        ],
    )

    report = audit_static_taint([cfg])
    assert report.functions_audited == 1
    assert len(report.findings) == 1

    f = report.findings[0]
    assert f.has_bounds_guard is True
    assert f.severity == "low"
    assert f.category == "buffer_overflow_risk"
    assert f.source_kind == "arg1"
    assert f.sink_name == "memcpy"
    assert f.sink_block_hex == "0x402010"
    assert f.tainted_path_blocks == ["0x402000", "0x402010"]


def test_taint_audit_getenv_to_system_high_command_injection() -> None:
    """`getenv -> (null check) -> system` remains HIGH `command_injection_risk`."""
    cfg = CfgResult(
        backend="test",
        address=0x403000,
        name="run_hook",
        blocks=[
            BasicBlock(
                address=0x403000,
                size=20,
                instructions=[
                    "0x403000: push rbp",
                    "0x403001: mov rbp, rsp",
                    "0x403004: lea rdi, [rip + 0x1000]",
                    "0x40300b: call sym.imp.getenv",
                    "0x403010: test rax, rax",
                    "0x403013: jz 0x403030",
                ],
                jump_target=0x403030,
                fail_target=0x403018,
            ),
            BasicBlock(
                address=0x403018,
                size=12,
                instructions=[
                    "0x403018: mov rdi, rax",
                    "0x40301b: call sym.imp.system",
                    "0x403020: jmp 0x403030",
                ],
                jump_target=0x403030,
                fail_target=None,
            ),
            BasicBlock(
                address=0x403030,
                size=4,
                instructions=[
                    "0x403030: pop rbp",
                    "0x403031: ret",
                ],
                jump_target=None,
                fail_target=None,
            ),
        ],
    )

    report = audit_static_taint([cfg])
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.severity == "high"
    assert f.category == "command_injection_risk"
    assert f.source_kind == "getenv"
    assert f.sink_name == "system"
    assert f.has_bounds_guard is False
    assert f.tainted_path_blocks == ["0x403000", "0x403018"]
    assert "execve" in f.remediation


def test_taint_audit_arm64_recv_stack_and_format_string() -> None:
    """ARM64 `recv` into `[sp, #0x10]` flowing into `printf` triggers HIGH `format_string_risk`."""
    cfg = CfgResult(
        backend="test",
        address=0x10000,
        name="log_network_banner",
        blocks=[
            BasicBlock(
                address=0x10000,
                size=32,
                instructions=[
                    "0x10000: stp x29, x30, [sp, #-0x50]",
                    "0x10004: add x1, sp, #0x10",
                    "0x10008: movz x2, #0x40",
                    "0x1000c: movz x3, #0",
                    "0x10010: bl sym.imp.recv",
                    "0x10014: add x0, sp, #0x10",
                    "0x10018: bl sym.imp.printf",
                    "0x1001c: ret",
                ],
                jump_target=None,
                fail_target=None,
            )
        ],
    )

    report = audit_static_taint([cfg])
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.severity == "high"
    assert f.category == "format_string_risk"
    assert f.source_kind == "recv"
    assert f.sink_name == "printf"
    assert f.has_bounds_guard is False


def test_taint_audit_clean_benign_functions_zero_findings() -> None:
    """Clean arithmetic, constant-format `printf`, and constant-src/len `memcpy` yield 0 findings."""
    cfg_arith = CfgResult(
        backend="test",
        address=0x500000,
        name="add_numbers",
        blocks=[
            BasicBlock(
                address=0x500000,
                size=12,
                instructions=[
                    "0x500000: mov eax, edi",
                    "0x500002: add eax, esi",
                    "0x500004: ret",
                ],
            )
        ],
    )
    cfg_const_printf = CfgResult(
        backend="test",
        address=0x500100,
        name="log_safe_status",
        blocks=[
            BasicBlock(
                address=0x500100,
                size=24,
                instructions=[
                    "0x500100: push rbp",
                    "0x500101: mov rbp, rsp",
                    "0x500104: mov rsi, rdi",
                    "0x500107: lea rdi, [rip + 0x2000]",  # constant "%s" format string
                    "0x50010e: xor eax, eax",
                    "0x500110: call sym.imp.printf",
                    "0x500115: pop rbp",
                    "0x500116: ret",
                ],
            )
        ],
    )
    cfg_const_memcpy = CfgResult(
        backend="test",
        address=0x500200,
        name="init_magic_header",
        blocks=[
            BasicBlock(
                address=0x500200,
                size=24,
                instructions=[
                    "0x500200: lea rsi, [rip + 0x3000]",  # constant source
                    "0x500207: mov edx, 8",  # constant length
                    "0x50020c: call sym.imp.memcpy",
                    "0x500211: ret",
                ],
            )
        ],
    )

    report = audit_static_taint([cfg_arith, cfg_const_printf, cfg_const_memcpy])
    assert report.functions_audited == 3
    assert report.findings == []


def test_taint_audit_interprocedural_call_chains() -> None:
    """Inter-procedural call graph chains connect source-calling functions to sink-calling functions."""
    cfg_sink = CfgResult(
        backend="test",
        address=0x405200,
        name="unsafe_copy",
        blocks=[
            BasicBlock(
                address=0x405200,
                size=16,
                instructions=[
                    "0x405200: mov rsi, rdi",
                    "0x405203: lea rdi, [rbp - 0x40]",
                    "0x405207: call sym.imp.strcpy",
                    "0x40520c: ret",
                ],
            )
        ],
    )

    edges = [
        CallGraphEdge(caller=0x405000, callee=0x401010, caller_name="handle_client", callee_name="sym.imp.recv"),
        CallGraphEdge(caller=0x405000, callee=0x405100, caller_name="handle_client", callee_name="parse_frame"),
        CallGraphEdge(caller=0x405100, callee=0x405200, caller_name="parse_frame", callee_name="unsafe_copy"),
        CallGraphEdge(caller=0x405200, callee=0x401020, caller_name="unsafe_copy", callee_name="sym.imp.strcpy"),
    ]

    report = audit_static_taint([cfg_sink], call_graph_edges=edges)
    assert len(report.findings) == 1
    assert len(report.call_chains) >= 1
    chain = next(
        c
        for c in report.call_chains
        if c["source_function"] == "handle_client" and c["sink_function"] == "unsafe_copy"
    )
    assert chain["path"] == ["handle_client", "parse_frame", "unsafe_copy"]
    assert chain["depth"] == 2
    assert "recv" in chain["source_apis"]
    assert "strcpy" in chain["sink_apis"]


def test_taint_audit_fgets_stack_to_popen_and_integer_size_risk() -> None:
    """`fgets` into `[rbp-0x80]` -> `popen` (HIGH command_injection_risk) and `arg1` arith -> `malloc` (MEDIUM integer_size_risk)."""
    cfg_popen = CfgResult(
        backend="test",
        address=0x406000,
        name="run_stdin_cmd",
        blocks=[
            BasicBlock(
                address=0x406000,
                size=32,
                instructions=[
                    "0x406000: push rbp",
                    "0x406001: mov rbp, rsp",
                    "0x406004: sub rsp, 0x80",
                    "0x406008: lea rdi, [rbp - 0x80]",
                    "0x40600c: mov esi, 0x80",
                    "0x406011: call sym.imp.fgets",
                    "0x406016: lea rdi, [rbp - 0x80]",
                    "0x40601a: lea rsi, [rip + 0x400]",
                    "0x406021: call sym.imp.popen",
                    "0x406026: leave",
                    "0x406027: ret",
                ],
            )
        ],
    )
    cfg_alloc = CfgResult(
        backend="test",
        address=0x406100,
        name="alloc_records",
        blocks=[
            BasicBlock(
                address=0x406100,
                size=16,
                instructions=[
                    "0x406100: shl rdi, 4",
                    "0x406104: add rdi, 0x10",
                    "0x406108: call sym.imp.malloc",
                    "0x40610d: ret",
                ],
            )
        ],
    )

    report = audit_static_taint([cfg_popen, cfg_alloc])
    assert report.functions_audited == 2
    assert len(report.findings) == 2

    by_fn = {f.function_name: f for f in report.findings}
    assert by_fn["run_stdin_cmd"].severity == "high"
    assert by_fn["run_stdin_cmd"].category == "command_injection_risk"
    assert by_fn["run_stdin_cmd"].source_kind == "fgets"
    assert by_fn["run_stdin_cmd"].sink_name == "popen"

    assert by_fn["alloc_records"].severity == "medium"
    assert by_fn["alloc_records"].category == "integer_size_risk"
    assert by_fn["alloc_records"].sink_name == "malloc"
    assert "overflow" in by_fn["alloc_records"].remediation.lower()

