"""Tests for Wave B: Android AXML decoder, Dalvik DEX disassembler, and .NET CIL disassembler."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

import pytest

from rikune.static.axml import (
    RES_STRING_POOL_TYPE,
    RES_XML_END_ELEMENT_TYPE,
    RES_XML_END_NAMESPACE_TYPE,
    RES_XML_RESOURCE_MAP_TYPE,
    RES_XML_START_ELEMENT_TYPE,
    RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE,
    TYPE_INT_BOOLEAN,
    TYPE_INT_DEC,
    TYPE_INT_HEX,
    TYPE_STRING,
    parse_apk_manifest,
    parse_axml_bytes,
)
from rikune.static.dex_disasm import (
    disassemble_dex_method,
    extract_apk_entry,
    list_apk_native_libs,
    list_dex_methods,
)
from rikune.static.dotnet_il import (
    disassemble_dotnet_method,
    list_dotnet_methods,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + b"\x00" * (4 - rem)


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _encode_compressed_uint(val: int) -> bytes:
    if val <= 0x7F:
        return bytes([val])
    if val <= 0x3FFF:
        return struct.pack(">H", 0x8000 | val)
    return struct.pack(">I", 0xC0000000 | val)


def _build_apk(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Synthetic AXML builder
# ---------------------------------------------------------------------------


class _AxmlBuilder:
    """Minimal spec-compliant Android Binary XML builder supporting UTF-16LE & UTF-8 pools."""

    def __init__(self, *, utf8: bool = False) -> None:
        self.utf8 = utf8
        self.strings: list[str] = []
        self._str_map: dict[str, int] = {}
        self.resource_ids: dict[int, int] = {}
        self.chunks: list[bytes] = []

    def intern(self, text: str, res_id: int | None = None) -> int:
        if text in self._str_map:
            idx = self._str_map[text]
        else:
            idx = len(self.strings)
            self.strings.append(text)
            self._str_map[text] = idx
        if res_id is not None:
            self.resource_ids[idx] = res_id
        return idx

    def start_ns(self, prefix: str, uri: str) -> None:
        p_idx = self.intern(prefix)
        u_idx = self.intern(uri)
        body = struct.pack("<ii", p_idx, u_idx)
        hdr = struct.pack("<HHIii", RES_XML_START_NAMESPACE_TYPE, 16, 16 + len(body), 1, -1)
        self.chunks.append(hdr + body)

    def end_ns(self, prefix: str, uri: str) -> None:
        p_idx = self.intern(prefix)
        u_idx = self.intern(uri)
        body = struct.pack("<ii", p_idx, u_idx)
        hdr = struct.pack("<HHIii", RES_XML_END_NAMESPACE_TYPE, 16, 16 + len(body), 1, -1)
        self.chunks.append(hdr + body)

    def start_elem(
        self,
        tag: str,
        attrs: list[tuple[str | None, str, int, int | str | bool]],
    ) -> None:
        tag_idx = self.intern(tag)
        attr_bytes = bytearray()
        for ns_uri, name, data_type, value in attrs:
            ns_idx = self.intern(ns_uri) if ns_uri is not None else -1
            name_idx = self.intern(name)
            raw_idx = -1
            if data_type == TYPE_STRING:
                assert isinstance(value, str)
                s_idx = self.intern(value)
                raw_idx = s_idx
                data_u32 = s_idx
            elif data_type == TYPE_INT_BOOLEAN:
                data_u32 = 0xFFFFFFFF if bool(value) else 0
            else:
                assert isinstance(value, int)
                data_u32 = value & 0xFFFFFFFF
            attr_bytes.extend(
                struct.pack("<iiiHBBI", ns_idx, name_idx, raw_idx, 8, 0, data_type, data_u32)
            )

        ext = struct.pack("<iiHHHHHH", -1, tag_idx, 20, 20, len(attrs), 0, 0, 0)
        body = ext + bytes(attr_bytes)
        hdr = struct.pack("<HHIii", RES_XML_START_ELEMENT_TYPE, 16, 16 + len(body), 1, -1)
        self.chunks.append(hdr + body)

    def end_elem(self, tag: str) -> None:
        tag_idx = self.intern(tag)
        body = struct.pack("<ii", -1, tag_idx)
        hdr = struct.pack("<HHIii", RES_XML_END_ELEMENT_TYPE, 16, 16 + len(body), 1, -1)
        self.chunks.append(hdr + body)

    def _build_string_pool(self) -> bytes:
        offsets: list[int] = []
        buf = bytearray()
        for text in self.strings:
            offsets.append(len(buf))
            if self.utf8:
                u16_len = len(text.encode("utf-16-le")) // 2
                raw = text.encode("utf-8")
                for n in (u16_len, len(raw)):
                    if n >= 0x80:
                        buf.append(0x80 | ((n >> 8) & 0x7F))
                        buf.append(n & 0xFF)
                    else:
                        buf.append(n)
                buf.extend(raw + b"\x00")
            else:
                raw = text.encode("utf-16-le")
                char_len = len(raw) // 2
                if char_len >= 0x8000:
                    buf.extend(struct.pack("<HH", 0x8000 | (char_len >> 16), char_len & 0xFFFF))
                else:
                    buf.extend(struct.pack("<H", char_len))
                buf.extend(raw + b"\x00\x00")

        padded_data = _pad4(bytes(buf))
        header_size = 28
        strings_start = header_size + len(self.strings) * 4
        total_size = strings_start + len(padded_data)
        flags = 0x100 if self.utf8 else 0
        hdr = struct.pack(
            "<HHI5I",
            RES_STRING_POOL_TYPE,
            header_size,
            total_size,
            len(self.strings),
            0,
            flags,
            strings_start,
            0,
        )
        off_table = struct.pack(f"<{len(offsets)}I", *offsets) if offsets else b""
        return hdr + off_table + padded_data

    def _build_resource_map(self) -> bytes:
        if not self.resource_ids:
            return b""
        count = max(self.resource_ids) + 1
        vals = [self.resource_ids.get(i, 0) for i in range(count)]
        payload = struct.pack(f"<{count}I", *vals)
        return struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8 + len(payload)) + payload

    def build(self) -> bytes:
        sp = self._build_string_pool()
        rmap = self._build_resource_map()
        inner = sp + rmap + b"".join(self.chunks)
        return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(inner)) + inner


def _build_sample_manifest_axml(*, utf8: bool = False) -> bytes:
    android_ns = "http://schemas.android.com/apk/res/android"
    b = _AxmlBuilder(utf8=utf8)
    # Pre-intern attribute names with real Android resource IDs
    b.intern("name", 0x01010003)
    b.intern("debuggable", 0x0101000F)
    b.intern("exported", 0x01010010)
    b.intern("versionCode", 0x0101021B)
    b.intern("versionName", 0x0101021C)
    b.intern("minSdkVersion", 0x0101020C)
    b.intern("targetSdkVersion", 0x01010270)

    b.start_ns("android", android_ns)
    b.start_elem(
        "manifest",
        [
            (None, "package", TYPE_STRING, "com.demo.app"),
            (android_ns, "versionName", TYPE_STRING, "2.3.0"),
            (android_ns, "versionCode", TYPE_INT_DEC, 23),
        ],
    )
    b.start_elem(
        "uses-sdk",
        [
            (android_ns, "minSdkVersion", TYPE_INT_DEC, 24),
            (android_ns, "targetSdkVersion", TYPE_INT_HEX, 0x22),
        ],
    )
    b.end_elem("uses-sdk")

    b.start_elem(
        "uses-permission",
        [(android_ns, "name", TYPE_STRING, "android.permission.INTERNET")],
    )
    b.end_elem("uses-permission")
    b.start_elem(
        "uses-permission",
        [(android_ns, "name", TYPE_STRING, "android.permission.ACCESS_NETWORK_STATE")],
    )
    b.end_elem("uses-permission")

    b.start_elem(
        "application",
        [
            (android_ns, "name", TYPE_STRING, ".MyApp"),
            (android_ns, "debuggable", TYPE_INT_BOOLEAN, True),
        ],
    )
    b.start_elem(
        "activity",
        [
            (android_ns, "name", TYPE_STRING, ".MainActivity"),
            (android_ns, "exported", TYPE_INT_BOOLEAN, True),
        ],
    )
    b.start_elem("intent-filter", [])
    b.start_elem("action", [(android_ns, "name", TYPE_STRING, "android.intent.action.VIEW")])
    b.end_elem("action")
    b.start_elem("category", [(android_ns, "name", TYPE_STRING, "android.intent.category.DEFAULT")])
    b.end_elem("category")
    b.start_elem(
        "data",
        [
            (android_ns, "scheme", TYPE_STRING, "demoapp"),
            (android_ns, "host", TYPE_STRING, "pay"),
            (android_ns, "pathPrefix", TYPE_STRING, "/checkout"),
        ],
    )
    b.end_elem("data")
    b.end_elem("intent-filter")
    b.end_elem("activity")

    b.start_elem(
        "service",
        [
            (android_ns, "name", TYPE_STRING, ".SyncService"),
            (android_ns, "exported", TYPE_INT_BOOLEAN, False),
        ],
    )
    b.end_elem("service")

    b.start_elem(
        "receiver",
        [
            (android_ns, "name", TYPE_STRING, ".BootReceiver"),
            (android_ns, "exported", TYPE_INT_BOOLEAN, True),
        ],
    )
    b.end_elem("receiver")

    b.start_elem(
        "provider",
        [
            (android_ns, "name", TYPE_STRING, ".VaultProvider"),
            (android_ns, "authorities", TYPE_STRING, "com.demo.app.vault"),
            (android_ns, "exported", TYPE_INT_BOOLEAN, False),
        ],
    )
    b.end_elem("provider")

    b.end_elem("application")
    b.end_elem("manifest")
    b.end_ns("android", android_ns)
    return b.build()


# ---------------------------------------------------------------------------
# Synthetic DEX builder with real class_data_item + code_item
# ---------------------------------------------------------------------------


def _build_synthetic_dex() -> bytes:
    """Build a valid DEX 035 binary with a class, field, helper method, and real Dalvik bytecode."""
    strings = [
        "I",  # 0
        "Lcom/demo/Crypto;",  # 1
        "Ljava/lang/Object;",  # 2
        "Ljava/lang/String;",  # 3
        "LL",  # 4 shorty: (String) -> String
        "LLI",  # 5 shorty: (String, int) -> String
        "SECRET_API_KEY_42",  # 6
        "decrypt",  # 7
        "keyField",  # 8
        "transform",  # 9
    ]
    # type_ids -> string indices
    type_str_indices = [
        0,  # type 0: I
        1,  # type 1: Lcom/demo/Crypto;
        2,  # type 2: Ljava/lang/Object;
        3,  # type 3: Ljava/lang/String;
    ]
    # proto_ids: (shorty_idx, return_type_idx, param_type_indices)
    protos = [
        (4, 3, [3]),  # proto 0: (Ljava/lang/String;)Ljava/lang/String;
        (5, 3, [3, 0]),  # proto 1: (Ljava/lang/String;I)Ljava/lang/String;
    ]
    # field_ids: (class_type_idx, type_idx, name_str_idx)
    fields = [
        (1, 3, 8),  # field 0: com.demo.Crypto->keyField:Ljava/lang/String;
    ]
    # method_ids: (class_type_idx, proto_idx, name_str_idx)
    methods = [
        (1, 0, 7),  # method 0: com.demo.Crypto->decrypt(Ljava/lang/String;)Ljava/lang/String;
        (1, 1, 9),  # method 1: com.demo.Crypto->transform(Ljava/lang/String;I)Ljava/lang/String;
    ]

    # Build bytecode for method 0 (decrypt):
    #   const-string v0, string@6 ("SECRET_API_KEY_42")    -> 0x1a, 21c: [0x001a, 0x0006]
    #   const/4 v1, #5                                     -> 0x12, 11n: [0x5112]
    #   xor-int/lit8 v1, v1, #0x2a (42)                    -> 0xdf, 22b: [0x01df, 0x2a01]
    #   sget-object v2, field@0                            -> 0x62, 21c: [0x0262, 0x0000]
    #   invoke-static {v0, v1}, method@1                   -> 0x71, 35c: [0x2071, 0x0001, 0x0010]
    #   move-result-object v0                              -> 0x0c, 11x: [0x000c]
    #   return-object v0                                   -> 0x11, 11x: [0x0011]
    decrypt_units = [
        0x001A,
        0x0006,
        0x5112,
        0x01DF,
        0x2A01,
        0x0262,
        0x0000,
        0x2071,
        0x0001,
        0x0010,
        0x000C,
        0x0011,
    ]
    # Build bytecode for method 1 (transform):
    #   return-object v0
    transform_units = [0x0011]

    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(strings) * 4
    proto_ids_off = type_ids_off + len(type_str_indices) * 4
    field_ids_off = proto_ids_off + len(protos) * 12
    method_ids_off = field_ids_off + len(fields) * 8
    class_defs_off = method_ids_off + len(methods) * 8
    data_off = class_defs_off + 1 * 32

    data_buf = bytearray()

    def alloc(raw: bytes, align: int = 1) -> int:
        if align > 1:
            rem = (data_off + len(data_buf)) % align
            if rem:
                data_buf.extend(b"\x00" * (align - rem))
        off = data_off + len(data_buf)
        data_buf.extend(raw)
        return off

    # 1. String data items
    string_data_offsets: list[int] = []
    for s in strings:
        utf8 = s.encode("utf-8").replace(b"\x00", b"\xc0\x80")
        string_data_offsets.append(alloc(_encode_uleb128(len(s)) + utf8 + b"\x00"))

    # 2. Proto type_lists (4-byte aligned)
    proto_param_offsets: list[int] = []
    for _shorty, _ret, param_types in protos:
        if param_types:
            tl = struct.pack(f"<I{len(param_types)}H", len(param_types), *param_types)
            proto_param_offsets.append(alloc(tl, align=4))
        else:
            proto_param_offsets.append(0)

    # 3. Code items (4-byte aligned)
    def build_code_item(regs: int, ins: int, outs: int, units: list[int]) -> int:
        hdr = struct.pack("<HHHHII", regs, ins, outs, 0, 0, len(units))
        body = struct.pack(f"<{len(units)}H", *units)
        return alloc(hdr + body, align=4)

    code0_off = build_code_item(regs=4, ins=1, outs=2, units=decrypt_units)
    code1_off = build_code_item(regs=3, ins=2, outs=0, units=transform_units)

    # 4. class_data_item: 1 static field, 0 instance fields, 2 direct methods, 0 virtual methods
    cdata = bytearray()
    cdata.extend(_encode_uleb128(1))  # static_fields_size
    cdata.extend(_encode_uleb128(0))  # instance_fields_size
    cdata.extend(_encode_uleb128(2))  # direct_methods_size
    cdata.extend(_encode_uleb128(0))  # virtual_methods_size
    # static_field 0: field_idx_diff=0, access_flags=ACC_PRIVATE|ACC_STATIC (0x0A)
    cdata.extend(_encode_uleb128(0))
    cdata.extend(_encode_uleb128(0x0A))
    # direct_method 0: method_idx_diff=0, access_flags=ACC_PUBLIC|ACC_STATIC (0x09), code_off=code0_off
    cdata.extend(_encode_uleb128(0))
    cdata.extend(_encode_uleb128(0x09))
    cdata.extend(_encode_uleb128(code0_off))
    # direct_method 1: method_idx_diff=1, access_flags=ACC_PRIVATE|ACC_STATIC (0x0A), code_off=code1_off
    cdata.extend(_encode_uleb128(1))
    cdata.extend(_encode_uleb128(0x0A))
    cdata.extend(_encode_uleb128(code1_off))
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
        len(fields),
        field_ids_off,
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
    for (shorty_idx, ret_idx, _), p_off in zip(protos, proto_param_offsets, strict=True):
        out.extend(struct.pack("<III", shorty_idx, ret_idx, p_off))
    for cls_idx, t_idx, n_idx in fields:
        out.extend(struct.pack("<HHI", cls_idx, t_idx, n_idx))
    for cls_idx, p_idx, n_idx in methods:
        out.extend(struct.pack("<HHI", cls_idx, p_idx, n_idx))
    # class_def 0: class_idx=1, access=public(1), superclass=2, class_data_off=class_data_off
    out.extend(struct.pack("<8I", 1, 1, 2, 0, 0xFFFFFFFF, 0, class_data_off, 0))
    out.extend(data_buf)
    return bytes(out)


# ---------------------------------------------------------------------------
# Synthetic .NET PE builder with CLI Header, #~, #Strings, #US, Tiny & Fat IL
# ---------------------------------------------------------------------------


def _build_synthetic_dotnet_pe() -> bytes:
    """Build a valid PE32 with .text section, CLI header, BSJB metadata, and Tiny + Fat CIL bodies."""
    text_rva = 0x2000
    text_raw_ptr = 0x200

    # Build #Strings heap
    strings_buf = bytearray(b"\x00")
    str_map: dict[str, int] = {"": 0}

    def intern_str(s: str) -> int:
        if s in str_map:
            return str_map[s]
        off = len(strings_buf)
        strings_buf.extend(s.encode("utf-8") + b"\x00")
        str_map[s] = off
        return off

    mod_name_idx = intern_str("DemoApp.exe")
    sys_ns_idx = intern_str("System")
    console_name_idx = intern_str("Console")
    writeline_idx = intern_str("WriteLine")
    mod_type_idx = intern_str("<Module>")
    demo_ns_idx = intern_str("Demo.Core")
    prog_name_idx = intern_str("Program")
    main_name_idx = intern_str("Main")
    check_name_idx = intern_str("CheckKey")
    abstract_name_idx = intern_str("ExternalStub")
    strings_stream = _pad4(bytes(strings_buf))

    # Build #US heap and record exact token offset for our secret string
    us_buf = bytearray(b"\x00")
    us_secret = "HELLO_DOTNET_CIL_KEY"
    us_secret_off = len(us_buf)
    u16 = us_secret.encode("utf-16-le")
    us_payload = u16 + b"\x00"
    us_buf.extend(_encode_compressed_uint(len(us_payload)))
    us_buf.extend(us_payload)
    us_stream = _pad4(bytes(us_buf))

    guid_stream = b"\x22" * 16
    blob_stream = _pad4(b"\x00\x02\x00\x01")

    # Layout inside .text section:
    #   offset 0x000: IMAGE_COR20_HEADER (72 bytes = 0x48)
    #   offset 0x050: Main IL body (Tiny header)
    #   offset 0x080: CheckKey IL body (Fat header)
    #   offset 0x100: BSJB metadata root
    cli_hdr_off = 0x000
    main_il_off = 0x050
    check_il_off = 0x080
    bsjb_off = 0x100

    main_rva = text_rva + main_il_off
    check_rva = text_rva + check_il_off
    bsjb_rva = text_rva + bsjb_off

    # Token for #US string: 0x70000000 | us_secret_off
    ldstr_token = 0x70000000 | us_secret_off
    # Token for MemberRef #1 (System.Console::WriteLine): 0x0A000001
    writeline_token = 0x0A000001
    # Token for MethodDef #2 (Demo.Core.Program::CheckKey): 0x06000002
    check_token = 0x06000002

    # Tiny-header CIL body for Main:
    #   ldstr "HELLO_DOTNET_CIL_KEY"      (0x72 + u32 token) -> 5 bytes
    #   call System.Console::WriteLine    (0x28 + u32 token) -> 5 bytes
    #   call Demo.Core.Program::CheckKey  (0x28 + u32 token) -> 5 bytes
    #   ret                               (0x2A)             -> 1 byte
    # Total = 16 bytes -> Tiny header byte = (16 << 2) | 0x02 = 0x42
    main_il = (
        bytes([0x72])
        + struct.pack("<I", ldstr_token)
        + bytes([0x28])
        + struct.pack("<I", writeline_token)
        + bytes([0x28])
        + struct.pack("<I", check_token)
        + bytes([0x2A])
    )
    main_body = bytes([(len(main_il) << 2) | 0x02]) + main_il

    # Fat-header CIL body for CheckKey:
    #   0x00: ldarg.0      (0x02)
    #   0x01: ldc.i4.s 42  (0x1F, 42)
    #   0x03: xor          (0x61)
    #   0x04: ldc.i4.0     (0x16)
    #   0x05: ceq          (0xFE, 0x01)
    #   0x07: brfalse.s +1 (0x2C, 0x01) -> target IL_000a
    #   0x09: ret          (0x2A)
    #   0x0A: ldc.i4.1     (0x17)
    #   0x0B: ret          (0x2A)
    check_il = bytes([0x02, 0x1F, 42, 0x61, 0x16, 0xFE, 0x01, 0x2C, 0x01, 0x2A, 0x17, 0x2A])
    # Fat header: flags_and_size = (3 << 12) | 0x03 = 0x3003, max_stack = 4, code_size = len(check_il), local_sig = 0
    check_body = struct.pack("<HHII", 0x3003, 4, len(check_il), 0) + check_il

    # Build #~ tables: Module (0x00), TypeRef (0x01), TypeDef (0x02), MethodDef (0x06), MemberRef (0x0A)
    valid_mask = (1 << 0x00) | (1 << 0x01) | (1 << 0x02) | (1 << 0x06) | (1 << 0x0A)
    tables_buf = bytearray()
    tables_buf.extend(struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid_mask, 0))
    # Row counts: Module=1, TypeRef=1, TypeDef=2, MethodDef=3, MemberRef=1
    tables_buf.extend(struct.pack("<5I", 1, 1, 2, 3, 1))
    # Module (1 row): Generation(2), Name(2), Mvid(2), EncId(2), EncBaseId(2)
    tables_buf.extend(struct.pack("<5H", 0, mod_name_idx, 1, 0, 0))
    # TypeRef (1 row): ResolutionScope(2), Name(2), Namespace(2)
    tables_buf.extend(struct.pack("<3H", 0, console_name_idx, sys_ns_idx))
    # TypeDef (2 rows): Flags(4), Name(2), Namespace(2), Extends(2), FieldList(2), MethodList(2)
    #   Row 1: <Module>, MethodList=1
    #   Row 2: Demo.Core.Program, MethodList=1 (owns MethodDef 1..3)
    tables_buf.extend(struct.pack("<I5H", 0, mod_type_idx, 0, 0, 1, 1))
    tables_buf.extend(struct.pack("<I5H", 0x00100001, prog_name_idx, demo_ns_idx, 0, 1, 1))
    # MethodDef (3 rows): RVA(4), ImplFlags(2), Flags(2), Name(2), Signature(2), ParamList(2)
    tables_buf.extend(struct.pack("<IHHHHH", main_rva, 0, 0x0096, main_name_idx, 1, 1))
    tables_buf.extend(struct.pack("<IHHHHH", check_rva, 0, 0x0096, check_name_idx, 1, 1))
    tables_buf.extend(struct.pack("<IHHHHH", 0, 0, 0x0096, abstract_name_idx, 1, 1))
    # MemberRef (1 row): Class(MemberRefParent coded idx), Name(2), Signature(2)
    #   Parent = TypeRef #1 -> tag=1, rid=1 -> (1 << 3) | 1 = 9
    tables_buf.extend(struct.pack("<HHH", (1 << 3) | 1, writeline_idx, 1))
    tables_stream = _pad4(bytes(tables_buf))

    stream_items = [
        ("#~", tables_stream),
        ("#Strings", strings_stream),
        ("#US", us_stream),
        ("#GUID", guid_stream),
        ("#Blob", blob_stream),
    ]
    ver_bytes = _pad4(b"v4.0.30319\x00")
    root_hdr = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(ver_bytes)) + ver_bytes
    root_hdr += struct.pack("<HH", 0, len(stream_items))
    sh_size = sum(8 + len(_pad4(name.encode("ascii") + b"\x00")) for name, _ in stream_items)
    cur_off = len(root_hdr) + sh_size
    s_headers = bytearray()
    s_payloads = bytearray()
    for name, content in stream_items:
        s_headers.extend(struct.pack("<II", cur_off, len(content)))
        s_headers.extend(_pad4(name.encode("ascii") + b"\x00"))
        s_payloads.extend(content)
        cur_off += len(content)
    bsjb_bytes = root_hdr + bytes(s_headers) + bytes(s_payloads)

    # Assemble .text section content
    text_size = bsjb_off + len(bsjb_bytes)
    text_raw_size = ((text_size + 0x1FF) // 0x200) * 0x200
    text_sec = bytearray(text_raw_size)

    # IMAGE_COR20_HEADER at offset 0 of .text
    struct.pack_into("<IHHII", text_sec, cli_hdr_off, 72, 2, 5, bsjb_rva, len(bsjb_bytes))
    text_sec[main_il_off : main_il_off + len(main_body)] = main_body
    text_sec[check_il_off : check_il_off + len(check_body)] = check_body
    text_sec[bsjb_off : bsjb_off + len(bsjb_bytes)] = bsjb_bytes

    # Assemble minimal valid PE32 headers (0x200 bytes)
    headers = bytearray(text_raw_ptr)
    headers[0:2] = b"MZ"
    pe_off = 0x40
    struct.pack_into("<I", headers, 0x3C, pe_off)
    headers[pe_off : pe_off + 4] = b"PE\x00\x00"
    # COFF header (20 bytes): machine=0x014C, num_sections=1, opt_hdr_size=224
    opt_hdr_size = 224
    struct.pack_into("<HHIIIHH", headers, pe_off + 4, 0x014C, 1, 0, 0, 0, opt_hdr_size, 0x0102)
    opt_off = pe_off + 24
    struct.pack_into("<H", headers, opt_off, 0x010B)  # PE32 magic
    struct.pack_into("<I", headers, opt_off + 92, 16)  # NumberOfRvaAndSizes = 16
    # Data Directory #14 (CLI Header): RVA = text_rva, Size = 72
    struct.pack_into("<II", headers, opt_off + 96 + 14 * 8, text_rva, 72)

    # Section Header #0 (.text, 40 bytes)
    sec_off = opt_off + opt_hdr_size
    headers[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    struct.pack_into(
        "<IIII",
        headers,
        sec_off + 8,
        text_size,  # VirtualSize
        text_rva,  # VirtualAddress
        text_raw_size,  # SizeOfRawData
        text_raw_ptr,  # PointerToRawData
    )
    struct.pack_into("<I", headers, sec_off + 36, 0x60000020)

    return bytes(headers) + bytes(text_sec)


# ---------------------------------------------------------------------------
# 1. Android AXML tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("use_utf8", [False, True])
def test_axml_parse_utf16_and_utf8_pools(use_utf8: bool) -> None:
    axml_bytes = _build_sample_manifest_axml(utf8=use_utf8)
    info = parse_axml_bytes(axml_bytes)

    assert info.package == "com.demo.app"
    assert info.version_name == "2.3.0"
    assert info.version_code == 23
    assert info.min_sdk == 24
    assert info.target_sdk == 34
    assert info.application_name == ".MyApp"
    assert info.debuggable is True
    assert info.permissions == [
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
    ]
    assert len(info.activities) == 1
    assert info.activities[0]["name"] == ".MainActivity"
    assert info.activities[0]["exported"] is True
    assert info.activities[0]["intent_filters"][0]["actions"] == ["android.intent.action.VIEW"]
    assert info.deep_links == ["demoapp://pay/checkout"]
    assert len(info.services) == 1
    assert info.services[0]["name"] == ".SyncService"
    assert info.services[0]["exported"] is False
    assert len(info.receivers) == 1
    assert info.receivers[0]["name"] == ".BootReceiver"
    assert len(info.providers) == 1
    assert info.providers[0]["authorities"] == "com.demo.app.vault"
    assert '<manifest package="com.demo.app"' in info.xml_preview
    assert 'android:exported="true"' in info.xml_preview


def test_parse_apk_manifest_wrapper(tmp_path: Path) -> None:
    axml_bytes = _build_sample_manifest_axml(utf8=True)
    apk_path = tmp_path / "demo.apk"
    apk_path.write_bytes(
        _build_apk(
            {
                "AndroidManifest.xml": axml_bytes,
                "classes.dex": _build_synthetic_dex(),
            }
        )
    )

    info = parse_apk_manifest(apk_path)
    assert info.package == "com.demo.app"
    assert info.application_name == ".MyApp"
    assert "android.permission.INTERNET" in info.permissions
    assert info.activities[0]["exported"] is True


def test_axml_bounds_checking_rejects_malformed_and_truncated() -> None:
    valid = _build_sample_manifest_axml(utf8=False)

    with pytest.raises(ValueError):
        parse_axml_bytes(b"")
    with pytest.raises(ValueError):
        parse_axml_bytes(b"\x01\x00\x08\x00\x08\x00\x00\x00")
    with pytest.raises(ValueError):
        parse_axml_bytes(valid[:24])

    # Corrupt inner string pool chunk size past EOF
    bad = bytearray(valid)
    struct.pack_into("<I", bad, 12, 0x00FFFFFF)
    with pytest.raises(ValueError):
        parse_axml_bytes(bytes(bad))


# ---------------------------------------------------------------------------
# 2. Dalvik DEX indexer & disassembler + APK helpers tests
# ---------------------------------------------------------------------------


def test_dex_list_and_disassemble_resolves_string_field_and_callee() -> None:
    dex_bytes = _build_synthetic_dex()

    methods = list_dex_methods(dex_bytes)
    assert len(methods) == 2
    assert methods[0].class_name == "com.demo.Crypto"
    assert methods[0].method_name == "decrypt"
    assert methods[0].descriptor == "(Ljava/lang/String;)Ljava/lang/String;"
    assert "public" in methods[0].access_flags
    assert "static" in methods[0].access_flags
    assert methods[0].code_offset > 0
    assert methods[0].insns_size == 12

    filtered = list_dex_methods(dex_bytes, query="transform")
    assert len(filtered) == 1
    assert filtered[0].method_name == "transform"

    disasm = disassemble_dex_method(dex_bytes, "com.demo.Crypto->decrypt")
    assert disasm.class_name == "com.demo.Crypto"
    assert disasm.method_name == "decrypt"
    assert disasm.registers_size == 4
    assert disasm.ins_size == 1
    assert disasm.outs_size == 2

    mnemonics = [ins.mnemonic for ins in disasm.instructions]
    assert mnemonics == [
        "const-string",
        "const/4",
        "xor-int/lit8",
        "sget-object",
        "invoke-static",
        "move-result-object",
        "return-object",
    ]

    # Verify resolved inline string, literal XOR, field name, and callee signature
    assert "SECRET_API_KEY_42" in disasm.instructions[0].operands
    assert disasm.instructions[0].comment == "SECRET_API_KEY_42"
    assert disasm.instructions[2].operands == "v1, v1, #42"
    assert "com.demo.Crypto->keyField:Ljava/lang/String;" in disasm.instructions[3].operands
    assert (
        "com.demo.Crypto->transform(Ljava/lang/String;I)Ljava/lang/String;"
        in disasm.instructions[4].operands
    )
    assert disasm.instructions[6].operands == "v0"


def test_apk_native_libs_and_extract_entry(tmp_path: Path) -> None:
    elf_arm64 = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16
    dex_bytes = _build_synthetic_dex()
    apk_path = tmp_path / "app.apk"
    apk_path.write_bytes(
        _build_apk(
            {
                "AndroidManifest.xml": _build_sample_manifest_axml(),
                "classes.dex": dex_bytes,
                "lib/arm64-v8a/libcrypto.so": elf_arm64,
                "lib/armeabi-v7a/libhelper.so": b"\x7fELF\x01\x01\x01\x00",
            }
        )
    )

    libs = list_apk_native_libs(apk_path)
    assert len(libs) == 2
    assert libs[0]["name"] == "lib/arm64-v8a/libcrypto.so"
    assert libs[0]["abi"] == "arm64-v8a"
    assert libs[0]["filename"] == "libcrypto.so"
    assert libs[0]["uncompressed_size"] == len(elf_arm64)
    assert libs[1]["abi"] == "armeabi-v7a"

    extracted = extract_apk_entry(apk_path, "lib/arm64-v8a/libcrypto.so")
    assert extracted == elf_arm64
    assert extract_apk_entry(apk_path, "classes.dex") == dex_bytes

    with pytest.raises(FileNotFoundError):
        extract_apk_entry(apk_path, "lib/x86_64/missing.so")


# ---------------------------------------------------------------------------
# 3. .NET MethodDef & CIL/MSIL disassembler tests
# ---------------------------------------------------------------------------


def test_dotnet_list_and_disassemble_tiny_and_fat_cil(tmp_path: Path) -> None:
    pe_path = tmp_path / "DemoApp.exe"
    pe_path.write_bytes(_build_synthetic_dotnet_pe())

    methods = list_dotnet_methods(pe_path)
    assert len(methods) == 3
    assert methods[0].token == "0x06000001"
    assert methods[0].type_name == "Demo.Core.Program"
    assert methods[0].method_name == "Main"
    assert methods[0].rva == 0x2050
    assert methods[1].method_name == "CheckKey"
    assert methods[1].rva == 0x2080
    assert methods[2].method_name == "ExternalStub"
    assert methods[2].rva == 0

    filtered = list_dotnet_methods(pe_path, query="CheckKey")
    assert len(filtered) == 1
    assert filtered[0].token == "0x06000002"

    # Tiny-header method: ldstr (#US), call (MemberRef), call (MethodDef), ret
    main_dis = disassemble_dotnet_method(pe_path, "Demo.Core.Program::Main")
    assert main_dis.token == "0x06000001"
    assert main_dis.max_stack == 8
    assert main_dis.code_size == 16
    assert [i.opcode for i in main_dis.instructions] == ["ldstr", "call", "call", "ret"]
    assert main_dis.instructions[0].operand == '"HELLO_DOTNET_CIL_KEY"'
    assert main_dis.instructions[1].operand == "System.Console::WriteLine"
    assert main_dis.instructions[2].operand == "Demo.Core.Program::CheckKey"

    # Fat-header method by metadata token: includes 0xFE 0x01 (ceq) and short branch
    check_dis = disassemble_dotnet_method(pe_path, "0x06000002")
    assert check_dis.method_name == "CheckKey"
    assert check_dis.max_stack == 4
    assert check_dis.code_size == 12
    assert [i.opcode for i in check_dis.instructions] == [
        "ldarg.0",
        "ldc.i4.s",
        "xor",
        "ldc.i4.0",
        "ceq",
        "brfalse.s",
        "ret",
        "ldc.i4.1",
        "ret",
    ]
    assert check_dis.instructions[1].operand == "42"
    assert check_dis.instructions[5].operand == "IL_000a"

    # RVA=0 method raises ValueError cleanly
    with pytest.raises(ValueError, match="no IL body"):
        disassemble_dotnet_method(pe_path, "ExternalStub")

    # Unknown method raises ValueError cleanly
    with pytest.raises(ValueError, match="not found"):
        disassemble_dotnet_method(pe_path, "DoesNotExist")
