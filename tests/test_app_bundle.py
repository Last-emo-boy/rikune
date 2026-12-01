"""Unit tests for rikune.static.app_bundle (PyInstaller, Electron ASAR, Hermes HBC, Flutter Dart AOT, .pyc)."""

from __future__ import annotations

import importlib.util
import json
import marshal
import struct
import sys
import zlib
from pathlib import Path

from rikune.static.app_bundle import (
    AppBundleReport,
    detect_app_bundle,
    inspect_app_bundle,
)

# ---------------------------------------------------------------------------
# Synthetic builders (zero external fixtures or downloads)
# ---------------------------------------------------------------------------


def _build_pyinstaller_binary(
    entries: list[tuple[str, str, bytes, bool]],
    *,
    v21: bool = True,
    pyver: int | None = None,
    pylibname: str = "libpython3.12.so.1.0",
) -> bytes:
    """Build a synthetic ELF-prefixed PyInstaller CArchive (v2.1+ or v2.0)."""
    if pyver is None:
        pyver = sys.version_info.major * 100 + sys.version_info.minor

    prefix = b"\x7fELF" + b"\x00" * 124  # Fake ELF prefix before overlay
    archive_body = bytearray()
    toc = bytearray()

    for name, typecode, raw_payload, compress in entries:
        entry_pos = len(archive_body)
        stored = zlib.compress(raw_payload) if compress else raw_payload
        archive_body.extend(stored)

        name_bytes = name.encode("utf-8") + b"\x00"
        # Pad TOC entry to 4-byte boundary like PyInstaller does
        entry_len = 18 + len(name_bytes)
        pad = (-entry_len) % 4
        entry_len += pad
        toc.extend(
            struct.pack(
                ">IIIIBB",
                entry_len,
                entry_pos,
                len(stored),
                len(raw_payload),
                1 if compress else 0,
                ord(typecode),
            )
        )
        toc.extend(name_bytes + b"\x00" * pad)

    toc_pos = len(archive_body)
    toc_len = len(toc)
    cookie_size = 88 if v21 else 24
    pkg_len = len(archive_body) + toc_len + cookie_size

    cookie = struct.pack(
        ">8sIIII",
        b"MEI\x0c\x0b\x0a\x0b\x0e",
        pkg_len,
        toc_pos,
        toc_len,
        pyver,
    )
    if v21:
        pylib_padded = pylibname.encode("utf-8")[:64].ljust(64, b"\x00")
        cookie += pylib_padded

    return prefix + bytes(archive_body) + bytes(toc) + cookie


def _build_asar(files: dict[str, bytes]) -> bytes:
    """Build a valid Chrome Pickle Electron .asar archive from flat/nested paths."""
    root: dict[str, object] = {"files": {}}
    payload = bytearray()

    for rel_path, content in files.items():
        offset = len(payload)
        payload.extend(content)
        # Preserve raw traversal paths directly as a key when testing zip-slip
        if rel_path.startswith("../") or rel_path.startswith("..\\"):
            files_dict = root["files"]
            assert isinstance(files_dict, dict)
            files_dict[rel_path] = {"offset": str(offset), "size": len(content)}
            continue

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
    aligned_size = 4 + aligned_str_len  # second pickle payload size
    header_size = 4 + aligned_size  # total size of second pickle

    header = (
        struct.pack("<IIII", 4, header_size, aligned_size, len(json_bytes))
        + json_bytes
        + b"\x00" * pad
    )
    assert len(header) == 8 + header_size
    return header + bytes(payload)


def _build_hermes_hbc_v96(
    strings: list[str],
    func_name_indices: list[int],
    *,
    version: int = 96,
) -> bytes:
    """Build a synthetic Hermes .hbc v96 bytecode bundle with valid tables."""
    # Pack string storage + SmallStringTableEntry records
    storage = bytearray()
    small_str_entries = bytearray()
    for s in strings:
        raw = s.encode("utf-8")
        off = len(storage)
        storage.extend(raw)
        # isUTF16 (1 bit = 0) | offset (23 bits) | length (8 bits)
        word = (0) | ((off & 0x7FFFFF) << 1) | ((len(raw) & 0xFF) << 24)
        small_str_entries.extend(struct.pack("<I", word))

    # Pack SmallFuncHeader records (16 bytes each)
    func_headers = bytearray()
    for idx, name_idx in enumerate(func_name_indices):
        w0 = (0x200 + idx * 32) | ((2 & 0x7F) << 25)  # offset + paramCount=2
        w1 = (32 & 0x7FFF) | ((name_idx & 0x1FFFF) << 15)  # bytecodeSize + functionName
        w2 = (0) | ((4 & 0x7F) << 25)  # infoOffset + frameSize
        w3 = 0
        func_headers.extend(struct.pack("<4I", w0, w1, w2, w3))

    string_kind_table = struct.pack("<I", len(strings))
    ident_hash_table = b"\x00" * (len(func_name_indices) * 4)

    body = (
        bytes(func_headers)
        + string_kind_table
        + ident_hash_table
        + bytes(small_str_entries)
        + bytes(storage)
    )
    total_len = 128 + len(body)

    header = bytearray(128)
    header[0:8] = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
    struct.pack_into("<I", header, 8, version)
    header[12:32] = bytes(range(20))  # source_hash
    struct.pack_into(
        "<8I",
        header,
        32,
        total_len,  # file_length
        0,  # global_code_index
        len(func_name_indices),  # function_count
        1,  # string_kind_count
        len(func_name_indices),  # identifier_count
        len(strings),  # string_count
        0,  # overflow_string_count
        len(storage),  # string_storage_size
    )
    return bytes(header) + body


def _build_py39_pyc() -> bytes:
    """Build a synthetic Python 3.9 .pyc (magic 3425) with Python 3.9 TYPE_CODE layout."""

    def m_short_ascii(s: str) -> bytes:
        b = s.encode("ascii")
        return bytes([ord("z"), len(b)]) + b

    def m_bytes(b: bytes) -> bytes:
        return b"s" + struct.pack("<I", len(b)) + b

    def m_small_tuple(items: list[bytes]) -> bytes:
        return bytes([ord(")"), len(items)]) + b"".join(items)

    # Python 3.9 TYPE_CODE: 6x uint32 + code, consts, names, varnames, freevars, cellvars, filename, name, firstlineno, lnotab
    code_obj = (
        b"c"
        + struct.pack("<6I", 1, 0, 0, 2, 4, 67)
        + m_bytes(b"\x64\x00\x53\x00")
        + m_small_tuple(
            [
                m_short_ascii("https://auth.py39.example/v2/token"),
                m_short_ascii("PY39_HARDCODED_SECRET_KEY"),
            ]
        )
        + m_small_tuple([m_short_ascii("check_remote_license")])
        + m_small_tuple([m_short_ascii("api_token"), m_short_ascii("user_id")])
        + m_small_tuple([])
        + m_small_tuple([])
        + m_short_ascii("legacy_client.py")
        + m_short_ascii("authenticate_py39")
        + struct.pack("<I", 42)
        + m_bytes(b"")
    )
    header = struct.pack("<H", 3425) + b"\r\n" + struct.pack("<III", 0, 0, 0)
    return header + code_obj


# ---------------------------------------------------------------------------
# 1. PyInstaller v2.1+ & v2.0 tests
# ---------------------------------------------------------------------------


def test_pyinstaller_v21_inspect_extract_and_disasm(tmp_path: Path) -> None:
    source = (
        "def authenticate_user(api_key):\n"
        "    url = 'https://api.acme-corp.example/v1/auth'\n"
        "    secret_token = 'TOK_99887766'\n"
        "    return api_key == secret_token and url\n"
    )
    compiled = compile(source, "entry_main.py", "exec")
    marshaled_script = marshal.dumps(compiled)

    sample = _build_pyinstaller_binary(
        [
            ("entry_main", "s", marshaled_script, True),
            ("PYZ-00.pyz", "z", b"PYZ\x00\x00\x00\x00\x00", False),
            ("libcrypto.so", "b", b"\x7fELFfake_so_bytes", True),
            ("config.dat", "x", b"key=value", False),
            ("../../escape.py", "x", b"evil", False),
        ],
        v21=True,
    )
    bin_path = tmp_path / "packed_app"
    bin_path.write_bytes(sample)

    assert detect_app_bundle(bin_path) == "pyinstaller"

    out_dir = tmp_path / "extracted_pyi"
    report = inspect_app_bundle(bin_path, extract_dir=out_dir)

    assert isinstance(report, AppBundleReport)
    assert report.detected is True
    assert report.bundle_type == "pyinstaller"
    assert report.version_hint is not None
    assert "v2.1+" in report.version_hint
    assert report.entry_count == 5

    by_name = {e.name: e for e in report.entries}
    assert by_name["entry_main"].kind == "script"
    assert by_name["entry_main"].is_compressed is True
    assert by_name["PYZ-00.pyz"].kind == "archive"
    assert by_name["libcrypto.so"].kind == "native"
    assert by_name["config.dat"].kind == "asset"

    # Bytecode disassembly preview + marshal string extraction
    assert report.disassembly_preview is not None
    assert "LOAD_CONST" in report.disassembly_preview or "MAKE_FUNCTION" in report.disassembly_preview
    joined_strings = "\n".join(report.interesting_strings)
    assert "https://api.acme-corp.example/v1/auth" in joined_strings
    assert "TOK_99887766" in joined_strings
    assert "authenticate_user" in joined_strings

    # Safe extraction & .pyc header reconstruction
    extracted_map = {f.entry_name: f for f in report.extracted_files}
    assert "entry_main" in extracted_map
    reconstructed = Path(extracted_map["entry_main"].output_path).read_bytes()
    assert reconstructed[2:4] == b"\r\n"
    assert reconstructed[16:] == marshaled_script
    assert "reconstructed" in extracted_map["entry_main"].note

    # Path traversal rejected
    assert "../../escape.py" not in extracted_map
    assert not (tmp_path / "escape.py").exists()
    assert by_name["../../escape.py"].extra.get("unsafe_path") is True


def test_pyinstaller_v20_cookie_detection(tmp_path: Path) -> None:
    co = compile("flag = 'FLAG{pyi_v20_ok}'", "boot.py", "exec")
    sample = _build_pyinstaller_binary([("boot", "s", marshal.dumps(co), True)], v21=False)
    p = tmp_path / "legacy_pyi"
    p.write_bytes(sample)

    assert detect_app_bundle(p) == "pyinstaller"
    report = inspect_app_bundle(p)
    assert report.detected is True
    assert report.version_hint is not None and "v2.0" in report.version_hint
    assert any("FLAG{pyi_v20_ok}" in s for s in report.interesting_strings)


# ---------------------------------------------------------------------------
# 2. Electron ASAR tests
# ---------------------------------------------------------------------------


def test_electron_asar_inspect_filter_extract_and_traversal_rejection(tmp_path: Path) -> None:
    pkg_json = json.dumps(
        {"name": "secret-desktop", "version": "1.4.0", "main": "dist/main.js"}
    ).encode("utf-8")
    main_js = (
        b"const { ipcMain } = require('electron');\n"
        b"const API_URL = 'https://desktop.internal.example/api/v1/sync';\n"
    )
    core_wasm = b"\x00asm\x01\x00\x00\x00" + b"\x00" * 16

    asar_bytes = _build_asar(
        {
            "package.json": pkg_json,
            "dist/main.js": main_js,
            "assets/core.wasm": core_wasm,
            "../evil.js": b"console.log('pwned');",
        }
    )
    asar_path = tmp_path / "app.asar"
    asar_path.write_bytes(asar_bytes)

    assert detect_app_bundle(asar_path) == "electron_asar"

    extract_dir = tmp_path / "asar_out"
    report = inspect_app_bundle(asar_path, extract_dir=extract_dir)

    assert report.detected is True
    assert report.bundle_type == "electron_asar"
    assert report.entry_count == 4
    assert report.version_hint is not None
    assert "dist/main.js" in report.version_hint
    assert any("dist/main.js" in line for line in report.summary)

    by_name = {e.name: e for e in report.entries}
    assert by_name["package.json"].kind == "asset"
    assert by_name["package.json"].extra.get("high_value") is True
    assert by_name["dist/main.js"].kind == "script"
    assert by_name["dist/main.js"].size == len(main_js)
    assert by_name["assets/core.wasm"].kind == "bytecode"
    assert by_name["assets/core.wasm"].offset == len(pkg_json) + len(main_js)

    assert any("https://desktop.internal.example/api/v1/sync" in s for s in report.interesting_strings)

    # Valid files extracted accurately
    assert (extract_dir / "dist" / "main.js").read_bytes() == main_js
    assert (extract_dir / "assets" / "core.wasm").read_bytes() == core_wasm

    # Path traversal entry strictly rejected
    assert not (tmp_path / "evil.js").exists()
    assert not any("evil.js" in f.output_path for f in report.extracted_files)
    assert by_name["../evil.js"].extra.get("unsafe_path") is True

    # Query filtering works for both substring and glob
    filtered = inspect_app_bundle(asar_path, query="*.wasm")
    assert filtered.entry_count == 1
    assert [e.name for e in filtered.entries] == ["assets/core.wasm"]


# ---------------------------------------------------------------------------
# 3. Hermes HBC tests
# ---------------------------------------------------------------------------


def test_hermes_hbc_v96_inspection(tmp_path: Path) -> None:
    strings = [
        "global",
        "loginWithCredentials",
        "https://mobile-api.example.org/v2/oauth/token",
        "X-API-KEY-SECRET-42",
        "refreshAuthSession",
    ]
    hbc_bytes = _build_hermes_hbc_v96(strings, func_name_indices=[0, 1, 4], version=96)
    hbc_path = tmp_path / "index.android.bundle"
    hbc_path.write_bytes(hbc_bytes)

    assert detect_app_bundle(hbc_path) == "hermes_hbc"

    report = inspect_app_bundle(hbc_path)
    assert report.detected is True
    assert report.bundle_type == "hermes_hbc"
    assert report.version_hint == "Hermes HBC v96"
    assert report.entry_count == 3

    func_names = [e.name for e in report.entries]
    assert "global" in func_names
    assert "loginWithCredentials" in func_names
    assert "refreshAuthSession" in func_names
    assert all(e.kind == "function" for e in report.entries)

    assert "https://mobile-api.example.org/v2/oauth/token" in report.interesting_strings
    assert "X-API-KEY-SECRET-42" in report.interesting_strings


# ---------------------------------------------------------------------------
# 4. Flutter Dart AOT tests
# ---------------------------------------------------------------------------


def test_flutter_dart_aot_snapshot_inspection(tmp_path: Path) -> None:
    snap_header = b"\xf5\xf5\xdc\xdc" + struct.pack("<qq", 4096, 3)  # FullAOT
    payload = (
        b"\x7fELF"
        + b"\x00" * 60
        + b"_kDartVmSnapshotData\x00"
        + b"_kDartIsolateSnapshotData\x00"
        + b"_kDartIsolateSnapshotInstructions\x00"
        + snap_header
        + b"3.2.3 (stable) (Tue Dec 5 17:58:33 2023 +0000) on \"android_arm64\"\x00"
        + b"package:myapp/auth.dart\x00"
        + b"package:myapp/crypto_vault.dart\x00"
        + b"package:flutter/widgets.dart\x00"
        + b"https://api.flutterapp.example/v1/login\x00"
        + b"wss://realtime.flutterapp.example/ws\x00"
        + b"bearer_secret_signing_key\x00"
    )
    libapp = tmp_path / "libapp.so"
    libapp.write_bytes(payload)

    assert detect_app_bundle(libapp) == "flutter_dart_aot"

    report = inspect_app_bundle(libapp)
    assert report.detected is True
    assert report.bundle_type == "flutter_dart_aot"
    assert report.version_hint is not None
    assert "3.2.3 (stable)" in report.version_hint

    entry_names = {e.name for e in report.entries}
    assert "_kDartIsolateSnapshotData" in entry_names
    assert "package:myapp/auth.dart" in entry_names
    assert any(e.kind == "bytecode" and e.extra.get("snapshot_kind") == "FullAOT" for e in report.entries)

    assert "package:myapp/auth.dart" in report.interesting_strings
    assert "https://api.flutterapp.example/v1/login" in report.interesting_strings
    assert "wss://realtime.flutterapp.example/ws" in report.interesting_strings
    assert "bearer_secret_signing_key" in report.interesting_strings


def test_flutter_dart_aot_little_endian_magic_only(tmp_path: Path) -> None:
    raw_snap = (
        b"\xdc\xdc\xf5\xf5"
        + struct.pack("<qq", 256, 3)
        + b"3.4.1 (stable)\x00package:wallet/keys.dart\x00https://rpc.wallet.example/v1\x00"
    )
    p = tmp_path / "isolate_snapshot_data"
    p.write_bytes(raw_snap)

    assert detect_app_bundle(p) == "flutter_dart_aot"
    report = inspect_app_bundle(p)
    assert report.detected is True
    assert "3.4.1 (stable)" in (report.version_hint or "")
    assert "package:wallet/keys.dart" in report.interesting_strings


# ---------------------------------------------------------------------------
# 5. Standalone .pyc tests (current Python + cross-version Python 3.9)
# ---------------------------------------------------------------------------


def test_standalone_pyc_disasm_and_string_extraction(tmp_path: Path) -> None:
    src = (
        "def decrypt_payload(buf, key):\n"
        "    endpoint = 'https://c2.example.net/api/v1/beacon'\n"
        "    aes_iv = 'AES_IV_STATIC_01'\n"
        "    return (buf, key, endpoint, aes_iv)\n"
    )
    code_obj = compile(src, "beacon.py", "exec")
    pyc_bytes = importlib.util.MAGIC_NUMBER + struct.pack("<III", 0, 0, 0) + marshal.dumps(code_obj)
    pyc_path = tmp_path / "beacon.pyc"
    pyc_path.write_bytes(pyc_bytes)

    assert detect_app_bundle(pyc_path) == "pyc"

    report = inspect_app_bundle(pyc_path)
    assert report.detected is True
    assert report.bundle_type == "pyc"
    assert report.version_hint is not None
    assert f"{sys.version_info.major}.{sys.version_info.minor}" in report.version_hint
    assert report.disassembly_preview is not None
    assert "decrypt_payload" in report.disassembly_preview

    func_names = {e.name for e in report.entries}
    assert "decrypt_payload" in func_names
    assert "https://c2.example.net/api/v1/beacon" in report.interesting_strings
    assert "AES_IV_STATIC_01" in report.interesting_strings


def test_standalone_pyc_cross_version_py39_no_crash(tmp_path: Path) -> None:
    pyc_path = tmp_path / "legacy_py39.pyc"
    pyc_path.write_bytes(_build_py39_pyc())

    assert detect_app_bundle(pyc_path) == "pyc"

    report = inspect_app_bundle(pyc_path)
    assert report.detected is True
    assert report.bundle_type == "pyc"
    assert "3.9" in (report.version_hint or "")
    # Disassembly skipped safely due to version mismatch, but pure-Python marshal parser recovers symbols & strings
    assert report.disassembly_preview is None
    assert any(e.name == "authenticate_py39" for e in report.entries)
    assert "https://auth.py39.example/v2/token" in report.interesting_strings
    assert "PY39_HARDCODED_SECRET_KEY" in report.interesting_strings
    assert "check_remote_license" in report.interesting_strings


# ---------------------------------------------------------------------------
# 6. Non-bundle / missing file tests
# ---------------------------------------------------------------------------


def test_ordinary_binary_and_missing_file_not_detected(tmp_path: Path) -> None:
    plain_elf = tmp_path / "hello_elf"
    plain_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 120 + b"Hello, world!\x00")

    assert detect_app_bundle(plain_elf) is None
    report = inspect_app_bundle(plain_elf)
    assert report.detected is False
    assert report.bundle_type == "none"

    missing = tmp_path / "does_not_exist.bin"
    assert detect_app_bundle(missing) is None
    missing_report = inspect_app_bundle(missing)
    assert missing_report.detected is False
    assert missing_report.bundle_type == "none"
