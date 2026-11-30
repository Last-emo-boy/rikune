"""Tests for pure-Python .NET CLR (BSJB) and Android DEX/APK static parsers."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

from rikune.static.managed import (
    inspect_managed_binary,
    parse_apk_bytes,
    parse_dex_bytes,
    parse_dotnet_bytes,
)

# ---------------------------------------------------------------------------
# Synthetic binary builders
# ---------------------------------------------------------------------------


def _encode_compressed_uint(val: int) -> bytes:
    if val <= 0x7F:
        return bytes([val])
    if val <= 0x3FFF:
        return struct.pack(">H", 0x8000 | val)
    return struct.pack(">I", 0xC0000000 | val)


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


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + b"\x00" * (4 - rem)


def _build_dotnet_bsjb(
    *,
    runtime_version: str = "v4.0.30319",
    assembly_name: str = "RikuneLoader",
    module_name: str = "RikuneLoader.exe",
    types: list[tuple[str, str]] | None = None,
    user_strings: list[str] | None = None,
    extra_strings: list[str] | None = None,
) -> bytes:
    types = types if types is not None else [
        ("", "<Module>"),
        ("Rikune.Core", "Program"),
        ("Rikune.Net", "BeaconClient"),
        ("Rikune.Core", "CryptoVault"),
    ]
    user_strings = user_strings if user_strings is not None else [
        "https://c2.dotnet.invalid/api",
        "AES_KEY_1234",
    ]
    extra_strings = extra_strings or []

    # Build #Strings heap with index lookup
    strings_buf = bytearray(b"\x00")
    str_offsets: dict[str, int] = {"": 0}

    def intern_str(s: str) -> int:
        if s in str_offsets:
            return str_offsets[s]
        off = len(strings_buf)
        strings_buf.extend(s.encode("utf-8") + b"\x00")
        str_offsets[s] = off
        return off

    mod_idx = intern_str(module_name)
    asm_idx = intern_str(assembly_name)
    type_indices: list[tuple[int, int]] = []
    for ns, name in types:
        type_indices.append((intern_str(ns), intern_str(name)))
    for extra in extra_strings:
        intern_str(extra)
    strings_stream = _pad4(bytes(strings_buf))

    # Build #US heap (ECMA-335 compressed-length UTF-16LE + terminal byte)
    us_buf = bytearray(b"\x00")
    for text in user_strings:
        u16 = text.encode("utf-16-le")
        has_high = 1 if any(ord(c) > 0x7F for c in text) else 0
        payload = u16 + bytes([has_high])
        us_buf.extend(_encode_compressed_uint(len(payload)))
        us_buf.extend(payload)
    us_stream = _pad4(bytes(us_buf))

    guid_stream = b"\x11" * 16
    blob_stream = _pad4(b"\x00\x01\x00")

    # Build #~ tables stream with Module (0x00), TypeDef (0x02), Assembly (0x20)
    valid_mask = (1 << 0x00) | (1 << 0x02) | (1 << 0x20)
    tables_buf = bytearray()
    tables_buf.extend(struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid_mask, 0))
    tables_buf.extend(struct.pack("<III", 1, len(type_indices), 1))
    # Module row: Generation(2) + Name(2) + Mvid(2) + EncId(2) + EncBaseId(2)
    tables_buf.extend(struct.pack("<HHHHH", 0, mod_idx, 1, 0, 0))
    # TypeDef rows: Flags(4) + Name(2) + Namespace(2) + Extends(2) + FieldList(2) + MethodList(2)
    for ns_idx, name_idx in type_indices:
        tables_buf.extend(struct.pack("<IHHHHH", 0x00100001, name_idx, ns_idx, 0, 1, 1))
    # Assembly row: HashAlg(4) + Ver(2*4) + Flags(4) + PublicKey(2) + Name(2) + Culture(2)
    tables_buf.extend(struct.pack("<IHHHHIHHH", 0x8004, 1, 0, 0, 0, 0, 0, asm_idx, 0))
    tables_stream = _pad4(bytes(tables_buf))

    stream_items = [
        ("#~", tables_stream),
        ("#Strings", strings_stream),
        ("#US", us_stream),
        ("#GUID", guid_stream),
        ("#Blob", blob_stream),
    ]

    ver_bytes = _pad4(runtime_version.encode("ascii") + b"\x00")
    root_header = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(ver_bytes)) + ver_bytes
    root_header += struct.pack("<HH", 0, len(stream_items))

    # Compute stream header table size
    sh_size = sum(8 + len(_pad4(name.encode("ascii") + b"\x00")) for name, _ in stream_items)
    cur_off = len(root_header) + sh_size

    headers_buf = bytearray()
    payloads_buf = bytearray()
    for name, content in stream_items:
        headers_buf.extend(struct.pack("<II", cur_off, len(content)))
        headers_buf.extend(_pad4(name.encode("ascii") + b"\x00"))
        payloads_buf.extend(content)
        cur_off += len(content)

    return root_header + bytes(headers_buf) + bytes(payloads_buf)


def _build_pe_stub_with_bsjb(bsjb: bytes, prefix_pad: int = 0x100) -> bytes:
    dos = bytearray(b"MZ" + b"\x00" * (prefix_pad - 2))
    dos[0x3C:0x40] = struct.pack("<I", 0x40)
    dos[0x40:0x44] = b"PE\x00\x00"
    return bytes(dos) + bsjb


def _build_dex(
    *,
    version: str = "035",
    strings: list[str] | None = None,
    type_str_indices: list[int] | None = None,
    class_type_indices: list[int] | None = None,
    method_count: int = 7,
) -> bytes:
    if strings is None:
        strings = [
            "Lcom/rikune/Payload;",
            "Ljavax/crypto/Cipher;",
            "[Lcom/rikune/Payload;",
            "https://android.c2.invalid/gate",
            "decryptPayload",
        ]
    if type_str_indices is None:
        type_str_indices = [0, 1, 2]
    if class_type_indices is None:
        class_type_indices = [0, 1]

    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(strings) * 4
    class_defs_off = type_ids_off + len(type_str_indices) * 4
    data_off = class_defs_off + len(class_type_indices) * 32

    string_data = bytearray()
    string_id_offsets: list[int] = []
    for s in strings:
        string_id_offsets.append(data_off + len(string_data))
        utf8 = s.encode("utf-8").replace(b"\x00", b"\xc0\x80")
        string_data.extend(_encode_uleb128(len(s)))
        string_data.extend(utf8 + b"\x00")

    file_size = data_off + len(string_data)

    header = bytearray(header_size)
    header[0:8] = b"dex\n" + version.encode("ascii") + b"\x00"
    struct.pack_into("<III", header, 0x20, file_size, header_size, 0x12345678)
    struct.pack_into(
        "<12I",
        header,
        0x38,
        len(strings),
        string_ids_off,
        len(type_str_indices),
        type_ids_off,
        0,
        0,
        0,
        0,
        method_count,
        0,
        len(class_type_indices),
        class_defs_off,
    )
    struct.pack_into("<II", header, 0x68, len(string_data), data_off)

    body = bytearray(header)
    for off in string_id_offsets:
        body.extend(struct.pack("<I", off))
    for idx in type_str_indices:
        body.extend(struct.pack("<I", idx))
    for cls_idx in class_type_indices:
        body.extend(struct.pack("<8I", cls_idx, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0, 0))
    body.extend(string_data)
    return bytes(body)


def _build_apk(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# .NET CLR tests
# ---------------------------------------------------------------------------


def test_dotnet_pe_bsjb_parsing_and_inspect(tmp_path: Path) -> None:
    long_us_secret = "SECRET_TOKEN_" + ("X" * 140)  # >127 bytes -> 2-byte compressed uint
    bsjb = _build_dotnet_bsjb(
        runtime_version="v4.0.30319",
        assembly_name="RikuneLoader",
        user_strings=["https://c2.dotnet.invalid/api", "AES_KEY_1234", long_us_secret],
        extra_strings=["InvokePayload", "DecryptConfig"],
    )
    pe_bytes = _build_pe_stub_with_bsjb(bsjb)

    meta = parse_dotnet_bytes(pe_bytes)
    assert meta is not None
    assert meta.runtime_version == "v4.0.30319"
    assert meta.streams == ["#~", "#Strings", "#US", "#GUID", "#Blob"]
    assert meta.assembly_name == "RikuneLoader"
    assert "Rikune.Core.Program" in meta.type_names
    assert "Rikune.Net.BeaconClient" in meta.type_names
    assert "Rikune.Core.CryptoVault" in meta.type_names
    assert "<Module>" not in meta.type_names
    assert meta.user_strings == [
        "https://c2.dotnet.invalid/api",
        "AES_KEY_1234",
        long_us_secret,
    ]
    assert "InvokePayload" in meta.string_heap_preview
    assert "DecryptConfig" in meta.string_heap_preview
    assert meta.is_obfuscated_hint is False

    sample_path = tmp_path / "loader.exe"
    sample_path.write_bytes(pe_bytes)
    inspected = inspect_managed_binary(sample_path)
    assert "dotnet" in inspected
    assert inspected["dotnet"]["runtime_version"] == "v4.0.30319"
    assert "https://c2.dotnet.invalid/api" in inspected["dotnet"]["user_strings"]


def test_dotnet_skips_bogus_bsjb_and_detects_obfuscation() -> None:
    obf_types = [
        ("", "<Module>"),
        ("", "\u0410\u0411\u0412"),
        ("", "\u202e\u200b"),
        ("", "\u0391\u0392"),
        ("", "\u0420\u0421"),
    ]
    bsjb = _build_dotnet_bsjb(types=obf_types, user_strings=["stage2"])
    # Prepend a false-positive BSJB marker before the real metadata root
    data = b"MZ" + b"BSJB\xff\xff\xff\xff\x00\x00" + b"\x00" * 32 + bsjb
    meta = parse_dotnet_bytes(data)
    assert meta is not None
    assert meta.is_obfuscated_hint is True
    assert meta.user_strings == ["stage2"]

    # Repeated 1-char type names should also trigger obfuscation hint
    one_char_types = [("", "<Module>"), ("", "a"), ("", "b"), ("", "a"), ("", "b"), ("", "c")]
    meta_1char = parse_dotnet_bytes(_build_dotnet_bsjb(types=one_char_types))
    assert meta_1char is not None
    assert meta_1char.is_obfuscated_hint is True


# ---------------------------------------------------------------------------
# Android DEX & APK tests
# ---------------------------------------------------------------------------


def test_dex_parsing_and_inspect(tmp_path: Path) -> None:
    dex_bytes = _build_dex(version="035", method_count=19)
    meta = parse_dex_bytes(dex_bytes)
    assert meta is not None
    assert meta.version == "035"
    assert meta.string_count == 5
    assert meta.type_count == 3
    assert meta.method_count == 19
    assert meta.class_count == 2
    assert meta.classes == ["com.rikune.Payload", "javax.crypto.Cipher"]
    assert "https://android.c2.invalid/gate" in meta.strings_preview
    assert "decryptPayload" in meta.strings_preview

    dex_path = tmp_path / "classes.dex"
    dex_path.write_bytes(dex_bytes)
    inspected = inspect_managed_binary(dex_path)
    assert "dex" in inspected
    assert inspected["dex"]["classes"] == ["com.rikune.Payload", "javax.crypto.Cipher"]


def test_dex_version_041_and_array_descriptor() -> None:
    dex_bytes = _build_dex(
        version="041",
        strings=["[Lcom/rikune/Payload;"],
        type_str_indices=[0],
        class_type_indices=[0],
        method_count=3,
    )
    meta = parse_dex_bytes(dex_bytes)
    assert meta is not None
    assert meta.version == "041"
    assert meta.classes == ["com.rikune.Payload[]"]


def test_apk_parsing_and_inspect(tmp_path: Path) -> None:
    dex1 = _build_dex(version="035", method_count=12)
    dex2 = _build_dex(
        version="039",
        strings=["Lcom/rikune/AuxService;", "aux_key"],
        type_str_indices=[0],
        class_type_indices=[0],
        method_count=4,
    )
    apk_bytes = _build_apk(
        {
            "AndroidManifest.xml": b"\x03\x00\x08\x00manifest",
            "classes.dex": dex1,
            "classes2.dex": dex2,
            "lib/arm64-v8a/libnative.so": b"\x7fELF\x02\x01\x01\x00",
            "lib/armeabi-v7a/libhelper.so": b"\x7fELF\x01\x01\x01\x00",
            "res/layout/main.xml": b"<LinearLayout/>",
        }
    )

    apk = parse_apk_bytes(apk_bytes)
    assert apk is not None
    assert apk.has_manifest is True
    assert apk.dex_files == ["classes.dex", "classes2.dex"]
    assert apk.native_libs == ["lib/arm64-v8a/libnative.so", "lib/armeabi-v7a/libhelper.so"]
    assert apk.entry_count == 6
    assert len(apk.dex_summaries) == 2
    assert apk.dex_summaries[0].classes == ["com.rikune.Payload", "javax.crypto.Cipher"]
    assert apk.dex_summaries[1].classes == ["com.rikune.AuxService"]
    assert "https://android.c2.invalid/gate" in apk.dex_summaries[0].strings_preview

    # Verify max_dex cap
    apk_capped = parse_apk_bytes(apk_bytes, max_dex=1)
    assert apk_capped is not None
    assert apk_capped.dex_files == ["classes.dex", "classes2.dex"]
    assert len(apk_capped.dex_summaries) == 1

    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(apk_bytes)
    inspected = inspect_managed_binary(apk_path)
    assert "apk" in inspected
    assert inspected["apk"]["has_manifest"] is True
    assert "lib/arm64-v8a/libnative.so" in inspected["apk"]["native_libs"]
    assert inspected["apk"]["dex_summaries"][0]["classes"] == [
        "com.rikune.Payload",
        "javax.crypto.Cipher",
    ]


# ---------------------------------------------------------------------------
# Corrupted / truncated / non-managed degradation tests
# ---------------------------------------------------------------------------


def test_corrupted_and_truncated_inputs_degrade_cleanly(tmp_path: Path) -> None:
    # Truncated / malformed BSJB
    assert parse_dotnet_bytes(b"BSJB") is None
    assert parse_dotnet_bytes(b"BSJB" + b"\x00" * 40) is None
    valid_bsjb = _build_dotnet_bsjb()
    assert parse_dotnet_bytes(valid_bsjb[:28]) is None

    # Truncated / malformed DEX
    assert parse_dex_bytes(b"dex\n035\x00" + b"\x00" * 16) is None
    assert parse_dex_bytes(b"dex\n099\x00" + b"\x00" * 120) is None
    valid_dex = _build_dex()
    assert parse_dex_bytes(valid_dex[:0x70]) is None  # offsets point past truncated end
    bad_endian = bytearray(valid_dex)
    struct.pack_into("<I", bad_endian, 0x28, 0xDEADBEEF)
    assert parse_dex_bytes(bytes(bad_endian)) is None

    # APK with corrupted classes.dex still degrades cleanly
    bad_dex_apk = _build_apk(
        {
            "AndroidManifest.xml": b"\x03\x00\x08\x00",
            "classes.dex": b"dex\n035\x00truncated",
        }
    )
    parsed_bad_apk = parse_apk_bytes(bad_dex_apk)
    assert parsed_bad_apk is not None
    assert parsed_bad_apk.has_manifest is True
    assert parsed_bad_apk.dex_files == ["classes.dex"]
    assert parsed_bad_apk.dex_summaries == []

    # Non-APK generic ZIP and corrupted ZIP
    generic_zip = _build_apk({"README.txt": b"hello", "data/info.json": b"{}"})
    assert parse_apk_bytes(generic_zip) is None
    assert parse_apk_bytes(b"PK\x03\x04corrupted_not_a_real_zip") is None

    generic_path = tmp_path / "archive.zip"
    generic_path.write_bytes(generic_zip)
    assert inspect_managed_binary(generic_path) == {}

    plain_path = tmp_path / "plain.bin"
    plain_path.write_bytes(b"\x7fELF\x02\x01\x01\x00not_managed")
    assert inspect_managed_binary(plain_path) == {}
    assert inspect_managed_binary(tmp_path / "does_not_exist.bin") == {}
