"""Unit tests for Go .gopclntab recovery, Rust/C++ demangling, and truncated ELF safety."""

from __future__ import annotations

import struct
import warnings
from pathlib import Path

from rikune.core.models import BinaryMetadata, FunctionInfo, SectionInfo
from rikune.static.formats import parse_binary_metadata
from rikune.static.lang_symbols import (
    LanguageMetadata,
    RecoveredSymbol,
    demangle_symbol,
    enrich_functions_with_lang_symbols,
    extract_language_metadata,
    parse_go_pclntab,
)


def _build_go120_pclntab(
    functions: list[tuple[int, str]],
    *,
    text_start: int = 0x401000,
    magic: int = 0xFFFFFFF1,
    endian: str = "<",
    ptr_size: int = 8,
) -> bytes:
    """Build a valid synthetic Go 1.18/1.20+ pclntab buffer."""
    ptr_fmt = f"{endian}{'Q' if ptr_size == 8 else 'I'}"
    u32_fmt = f"{endian}I"

    header_size = 8 + 8 * ptr_size
    funcname_offset = header_size

    funcnames = bytearray()
    name_offsets: list[int] = []
    for _addr, name in functions:
        name_offsets.append(len(funcnames))
        funcnames.extend(name.encode("utf-8") + b"\x00")

    # Align functab to 8 bytes
    while (funcname_offset + len(funcnames)) % 8 != 0:
        funcnames.append(0)
    functab_offset = funcname_offset + len(funcnames)

    nfunc = len(functions)
    # functab has nfunc entries of (entryoff: u32, funcoff: u32) plus sentinel entryoff
    ftab_entries_size = nfunc * 8 + 8
    func_infos = bytearray()
    ftab = bytearray()

    for (addr, _name), name_off in zip(functions, name_offsets, strict=True):
        entry_off = addr - text_start
        funcoff = ftab_entries_size + len(func_infos)
        ftab.extend(struct.pack(u32_fmt, entry_off))
        ftab.extend(struct.pack(u32_fmt, funcoff))
        # _func struct: entryoff(u32), nameoff(u32), extra padding
        func_infos.extend(struct.pack(u32_fmt, entry_off))
        func_infos.extend(struct.pack(u32_fmt, name_off))
        func_infos.extend(b"\x00" * 16)

    # Sentinel
    ftab.extend(struct.pack(u32_fmt, 0xFFFF))
    ftab.extend(struct.pack(u32_fmt, 0))

    header = bytearray()
    header.extend(struct.pack(u32_fmt, magic))
    header.extend(b"\x00\x00")
    header.append(1)  # minLC
    header.append(ptr_size)
    header.extend(struct.pack(ptr_fmt, nfunc))  # nfunc
    header.extend(struct.pack(ptr_fmt, 0))  # nfiles
    header.extend(struct.pack(ptr_fmt, text_start))  # textStart
    header.extend(struct.pack(ptr_fmt, funcname_offset))  # funcnameOffset
    header.extend(struct.pack(ptr_fmt, 0))  # cuOffset
    header.extend(struct.pack(ptr_fmt, 0))  # filetabOffset
    header.extend(struct.pack(ptr_fmt, 0))  # pctabOffset
    header.extend(struct.pack(ptr_fmt, functab_offset))  # pclnOffset

    return bytes(header + funcnames + ftab + func_infos)


def _build_go116_pclntab(
    functions: list[tuple[int, str]],
    *,
    endian: str = "<",
    ptr_size: int = 8,
) -> bytes:
    """Build a valid synthetic Go 1.16 (0xfffffffa) pclntab buffer."""
    ptr_fmt = f"{endian}{'Q' if ptr_size == 8 else 'I'}"
    u32_fmt = f"{endian}I"

    header_size = 8 + 7 * ptr_size
    funcname_offset = header_size

    funcnames = bytearray()
    name_offsets: list[int] = []
    for _addr, name in functions:
        name_offsets.append(len(funcnames))
        funcnames.extend(name.encode("utf-8") + b"\x00")

    while (funcname_offset + len(funcnames)) % 8 != 0:
        funcnames.append(0)
    functab_offset = funcname_offset + len(funcnames)

    nfunc = len(functions)
    entry_size = 2 * ptr_size
    ftab_entries_size = nfunc * entry_size + ptr_size
    ftab = bytearray()
    func_infos = bytearray()

    for (addr, _name), name_off in zip(functions, name_offsets, strict=True):
        funcoff = ftab_entries_size + len(func_infos)
        ftab.extend(struct.pack(ptr_fmt, addr))
        ftab.extend(struct.pack(ptr_fmt, funcoff))
        # _func struct: entry(uintptr), nameoff(u32)
        func_infos.extend(struct.pack(ptr_fmt, addr))
        func_infos.extend(struct.pack(u32_fmt, name_off))
        func_infos.extend(b"\x00" * 12)

    ftab.extend(struct.pack(ptr_fmt, 0))

    header = bytearray()
    header.extend(struct.pack(u32_fmt, 0xFFFFFFFA))
    header.extend(b"\x00\x00")
    header.append(1)
    header.append(ptr_size)
    header.extend(struct.pack(ptr_fmt, nfunc))
    header.extend(struct.pack(ptr_fmt, 0))
    header.extend(struct.pack(ptr_fmt, funcname_offset))
    header.extend(struct.pack(ptr_fmt, 0))
    header.extend(struct.pack(ptr_fmt, 0))
    header.extend(struct.pack(ptr_fmt, 0))
    header.extend(struct.pack(ptr_fmt, functab_offset))

    return bytes(header + funcnames + ftab + func_infos)


def _build_go12_pclntab(functions: list[tuple[int, str]], *, ptr_size: int = 8) -> bytes:
    """Build a valid synthetic Go 1.2 (0xfffffffb) pclntab buffer."""
    ptr_fmt = "<Q" if ptr_size == 8 else "<I"
    u32_fmt = "<I"

    nfunc = len(functions)
    functab_offset = 8 + ptr_size
    entry_size = 2 * ptr_size
    info_base = functab_offset + nfunc * entry_size + ptr_size
    info_size = ptr_size + 4 + 4
    names_base = info_base + nfunc * info_size

    ftab = bytearray()
    infos = bytearray()
    names = bytearray()

    for i, (addr, name) in enumerate(functions):
        funcoff = info_base + i * info_size
        nameoff = names_base + len(names)
        ftab.extend(struct.pack(ptr_fmt, addr))
        ftab.extend(struct.pack(ptr_fmt, funcoff))
        infos.extend(struct.pack(ptr_fmt, addr))
        infos.extend(struct.pack(u32_fmt, nameoff))
        infos.extend(b"\x00" * 4)
        names.extend(name.encode("utf-8") + b"\x00")

    ftab.extend(struct.pack(ptr_fmt, 0))

    header = bytearray()
    header.extend(struct.pack(u32_fmt, 0xFFFFFFFB))
    header.extend(b"\x00\x00")
    header.append(1)
    header.append(ptr_size)
    header.extend(struct.pack(ptr_fmt, nfunc))

    return bytes(header + ftab + infos + names)


# ---------------------------------------------------------------------------
# Go pclntab & metadata tests
# ---------------------------------------------------------------------------


def test_go120_pclntab_recovery_and_packages(tmp_path: Path) -> None:
    expected = [
        (0x401000, "runtime.mallocgc"),
        (0x401200, "internal/abi.Name"),
        (0x402000, "main.main"),
        (0x402140, "main.decryptPayload"),
        (0x403000, "github.com/acme/implant/crypto.(*Cipher).Decrypt"),
        (0x403400, "github.com/acme/implant/c2.SendBeacon.func1"),
    ]
    pclntab = _build_go120_pclntab(expected, text_start=0x401000, magic=0xFFFFFFF1)

    recovered = parse_go_pclntab(pclntab)
    assert [(s.address, s.demangled_name) for s in recovered] == expected
    assert all(s.language == "go" and s.source == "gopclntab" for s in recovered)

    # Embed inside synthetic binary with Go buildinfo version
    blob = b"\x00" * 64 + b"\xff Go buildinf:\x08\x00go1.22.4\x00" + b"\x00" * 32 + pclntab
    bin_path = tmp_path / "implant_go122.bin"
    bin_path.write_bytes(blob)

    lang_meta = extract_language_metadata(bin_path)
    assert lang_meta.language == "go"
    assert lang_meta.go_version == "go1.22.4"
    assert [(s.address, s.demangled_name) for s in lang_meta.recovered_symbols] == expected
    assert lang_meta.packages == [
        "main",
        "github.com/acme/implant/crypto",
        "github.com/acme/implant/c2",
    ]
    assert "runtime" not in lang_meta.packages
    assert not any(p.startswith("internal") for p in lang_meta.packages)


def test_go116_and_go12_and_big_endian_pclntab(tmp_path: Path) -> None:
    expected_116 = [
        (0x480000, "runtime.rt0_go"),
        (0x490100, "main.runAgent"),
        (0x490500, "github.com/org/tool/net.DialC2"),
    ]
    pclntab_116 = _build_go116_pclntab(expected_116)
    recovered_116 = parse_go_pclntab(pclntab_116)
    assert [(s.address, s.demangled_name) for s in recovered_116] == expected_116

    # Also test via BinaryMetadata .gopclntab section lookup
    prefix = b"Go build ID: abcdef\x00go1.16.15\x00"
    bin_path = tmp_path / "tool_go116.bin"
    bin_path.write_bytes(prefix + pclntab_116)
    meta = BinaryMetadata(
        file_format="elf",
        compiler_hints=["go"],
        sections=[
            SectionInfo(
                name=".gopclntab",
                virtual_address=0x600000,
                virtual_size=len(pclntab_116),
                raw_offset=len(prefix),
                raw_size=len(pclntab_116),
                entropy=4.2,
                permissions="r--",
            )
        ],
    )
    lang_meta = extract_language_metadata(bin_path, metadata=meta)
    assert lang_meta.language == "go"
    assert lang_meta.go_version == "go1.16.15"
    assert [(s.address, s.demangled_name) for s in lang_meta.recovered_symbols] == expected_116
    assert lang_meta.packages == ["main", "github.com/org/tool/net"]

    # Go 1.2 (0xfffffffb)
    expected_12 = [(0x401100, "main.legacyEntry")]
    assert [(s.address, s.demangled_name) for s in parse_go_pclntab(_build_go12_pclntab(expected_12))] == expected_12

    # Go 1.18 big-endian (0xfffffff0)
    expected_be = [(0x100080, "main.bigEndianFunc")]
    pclntab_be = _build_go120_pclntab(expected_be, text_start=0x100000, magic=0xFFFFFFF0, endian=">", ptr_size=4)
    assert [(s.address, s.demangled_name) for s in parse_go_pclntab(pclntab_be)] == expected_be


def test_go_buildinfo_package_fallback_when_pclntab_stripped(tmp_path: Path) -> None:
    bin_path = tmp_path / "stripped_go.bin"
    bin_path.write_bytes(
        b"\xff Go buildinf:\x08\x00go1.21.3\n"
        b"path\tgithub.com/example/loader/cmd/agent\n"
        b"mod\tgithub.com/example/loader\tv0.1.0\n"
        b"dep\tgolang.org/x/crypto\tv0.14.0\n"
    )
    lang_meta = extract_language_metadata(bin_path)
    assert lang_meta.language == "go"
    assert lang_meta.go_version == "go1.21.3"
    assert "github.com/example/loader/cmd/agent" in lang_meta.packages
    assert "github.com/example/loader" in lang_meta.packages
    assert "golang.org/x/crypto" in lang_meta.packages


def test_corrupted_and_truncated_pclntab_fail_gracefully() -> None:
    cases = [
        b"",
        b"\xf1\xff\xff\xff",
        b"\xf1\xff\xff\xff\x01\x00\x01\x08" + b"\x00" * 64,  # invalid pad bytes
        b"\xf1\xff\xff\xff\x00\x00\x09\x08" + b"\x00" * 64,  # invalid minLC
        b"\xf1\xff\xff\xff\x00\x00\x01\x03" + b"\x00" * 64,  # invalid ptrSize
        # Huge nfunc + out-of-bounds offsets
        struct.pack("<IHBBQQQQQQQQ", 0xFFFFFFF1, 0, 1, 8, 0xFFFFFFFF, 0, 0x400000, 999999, 0, 0, 0, 999999),
        # Valid header but truncated functab and non-NUL-terminated names
        struct.pack("<IHBBQQQQQQQQ", 0xFFFFFFF1, 0, 1, 8, 50, 0, 0x400000, 72, 0, 0, 0, 80) + b"A" * 24,
        # Go 1.16 truncated mid-header
        struct.pack("<IHBBQQ", 0xFFFFFFFA, 0, 1, 8, 10, 0),
        # Go 1.2 with bogus funcoff pointing past EOF
        struct.pack("<IHBBQQQ", 0xFFFFFFFB, 0, 1, 8, 1, 0x401000, 0xDEADBEEF),
    ]
    for buf in cases:
        assert parse_go_pclntab(buf) == []


# ---------------------------------------------------------------------------
# Rust & Itanium C++ demangling tests
# ---------------------------------------------------------------------------


def test_demangle_rust_legacy_symbols() -> None:
    assert (
        demangle_symbol("_ZN7mycrate6crypto7decrypt17h0123456789abcdefE")
        == "mycrate::crypto::decrypt"
    )
    assert (
        demangle_symbol(
            "_ZN52_$LT$mycrate..Cipher$u20$as$u20$mycrate..Decrypt$GT$7decrypt17h0123456789abcdefE"
        )
        == "<mycrate::Cipher as mycrate::Decrypt>::decrypt"
    )
    assert (
        demangle_symbol(
            "_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h1122334455667788E"
        )
        == "core::ptr::drop_in_place<alloc::string::String>"
    )
    # Escape tokens: $LP$, $RP$, $C$, $SP$, $BP$, $RF$, $u7b$, $u7d$
    escaped_part = "$LP$$RF$u8$C$$u20$$BP$const$u20$u8$RP$$SP$$u7b$closure$u7d$"
    sym = f"_ZN7mycrate{len(escaped_part)}{escaped_part}17hfedcba9876543210E"
    assert demangle_symbol(sym) == "mycrate::(&u8, *const u8)@{closure}"

    # Leading sym. / Mach-O __ prefixes
    assert (
        demangle_symbol("sym.__ZN7mycrate6crypto7decrypt17h0123456789abcdefE")
        == "mycrate::crypto::decrypt"
    )


def test_demangle_rust_v0_symbols() -> None:
    assert demangle_symbol("_RNvCs1234_7mycrate12verify_token") == "mycrate::verify_token"
    assert (
        demangle_symbol("_RNvNtCs1234_7mycrate6crypto12verify_token")
        == "mycrate::crypto::verify_token"
    )
    assert demangle_symbol("sym._RNvCs1234_7mycrate12verify_token") == "mycrate::verify_token"
    assert demangle_symbol("__RNvCs1234_7mycrate12verify_token") == "mycrate::verify_token"


def test_demangle_itanium_cpp_symbols() -> None:
    assert demangle_symbol("_ZN6Crypto6Cipher7decryptEPhm") == "Crypto::Cipher::decrypt"
    assert demangle_symbol("sym._ZN6Crypto6Cipher7decryptEPhm") == "Crypto::Cipher::decrypt"
    assert demangle_symbol("__ZN6Crypto6Cipher7decryptEPhm") == "Crypto::Cipher::decrypt"
    assert demangle_symbol("_Z7decryptPhm") == "decrypt"
    assert demangle_symbol("_ZN6Crypto6CipherD1Ev") == "Crypto::Cipher::~Cipher"
    assert demangle_symbol("_ZNSt6vectorIiE9push_backERKi") == "std::vector::push_back"


def test_demangle_leaves_non_mangled_names_untouched() -> None:
    for raw in ("", "main", "sub_401000", "_start", "__libc_start_main", "sym.main", "_Zbroken"):
        assert demangle_symbol(raw) == raw


def test_extract_language_metadata_rust_and_cpp(tmp_path: Path) -> None:
    rust_bin = tmp_path / "agent_rs.bin"
    rust_bin.write_bytes(b"rustc/1.80.0\x00rust_panic\x00")
    rust_meta = extract_language_metadata(
        rust_bin,
        symbol_names=[
            (0x1000, "_ZN7mycrate6crypto7decrypt17h0123456789abcdefE"),
            (0x1100, "_RNvCs1234_7mycrate12verify_token"),
        ],
    )
    assert rust_meta.language == "rust"
    assert "mycrate" in rust_meta.packages
    assert [s.demangled_name for s in rust_meta.recovered_symbols] == [
        "mycrate::crypto::decrypt",
        "mycrate::verify_token",
    ]

    cpp_bin = tmp_path / "agent_cpp.bin"
    cpp_bin.write_bytes(b"__gxx_personality_v0\x00")
    cpp_meta = extract_language_metadata(
        cpp_bin,
        symbol_names=[(0x2000, "_ZN6Crypto6Cipher7decryptEPhm")],
    )
    assert cpp_meta.language == "cpp"
    assert cpp_meta.recovered_symbols[0].demangled_name == "Crypto::Cipher::decrypt"
    assert cpp_meta.recovered_symbols[0].language == "cpp"


# ---------------------------------------------------------------------------
# Function enrichment & analyst-rename precedence
# ---------------------------------------------------------------------------


def test_enrich_functions_preserves_analyst_display_name() -> None:
    lang_meta = LanguageMetadata(
        language="go",
        go_version="go1.22.4",
        packages=["main"],
        recovered_symbols=[
            RecoveredSymbol(
                address=0x401000,
                raw_name="main.decryptPayload",
                demangled_name="main.decryptPayload",
                language="go",
                source="gopclntab",
            ),
            RecoveredSymbol(
                address=0x402000,
                raw_name="main.initBeacon",
                demangled_name="main.initBeacon",
                language="go",
                source="gopclntab",
            ),
        ],
    )
    functions = [
        FunctionInfo(address=0x401000, name="fcn.00401000"),
        FunctionInfo(address=0x402000, name="fcn.00402000", display_name="analyst_verified_beacon"),
        FunctionInfo(address=0x403000, name="_ZN6Crypto6Cipher7decryptEPhm"),
        FunctionInfo(address=0x404000, name="sub_404000"),
    ]

    enriched = enrich_functions_with_lang_symbols(functions, lang_meta)

    assert enriched[0].display_name == "main.decryptPayload"
    # Existing analyst annotation must NEVER be overwritten
    assert enriched[1].display_name == "analyst_verified_beacon"
    # Mangled symbol without pclntab entry is still demangled
    assert enriched[2].display_name == "Crypto::Cipher::decrypt"
    # Plain symbol remains None
    assert enriched[3].display_name is None
    # Input list is not mutated in place
    assert functions[0].display_name is None


# ---------------------------------------------------------------------------
# Truncated ELF LIEF RuntimeWarning regression test
# ---------------------------------------------------------------------------


def test_truncated_elf_has_zero_runtime_warnings(tmp_path: Path) -> None:
    stage2 = tmp_path / "stage2_payload.elf"
    stage2.write_bytes(b"\x7fELF\x02\x01\x01\x00stage2_payload_ok\x00")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        meta = parse_binary_metadata(stage2)

    runtime_warnings = [w for w in caught if issubclass(w.category, RuntimeWarning)]
    assert runtime_warnings == []
    assert meta.file_format == "elf"
    assert meta.bits == 64
    assert meta.endianness == "little"

    # Also check a >=64-byte corrupted synthetic ELF with bogus machine/file_type ints
    corrupt_elf = tmp_path / "corrupt64.elf"
    corrupt_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"stage2_payload_ok" * 4)
    with warnings.catch_warnings(record=True) as caught_corrupt:
        warnings.simplefilter("always")
        meta_corrupt = parse_binary_metadata(corrupt_elf)

    runtime_warnings_corrupt = [
        w for w in caught_corrupt if issubclass(w.category, RuntimeWarning)
    ]
    assert runtime_warnings_corrupt == []
    assert meta_corrupt.file_format == "elf"
