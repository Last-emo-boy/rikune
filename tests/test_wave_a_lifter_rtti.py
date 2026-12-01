"""Tests for Wave A: Zero-dep CFG pseudocode lifter and pure-Python C++ RTTI/vtable recovery."""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from rikune.core.models import AnnotationRecord, BasicBlock, CfgResult, FunctionInfo
from rikune.graph.lifter import LiftedBlockSummary, lift_cfg_to_pseudocode, summarize_block
from rikune.static.rtti import (
    CppClassInfo,
    CppRttiReport,
    CppVtableEntry,
    demangle_itanium_rtti_symbol,
    demangle_msvc_type_name,
    extract_cpp_rtti,
)

# ---------------------------------------------------------------------------
# Lifter tests
# ---------------------------------------------------------------------------


def test_lift_dropbear_style_cfg_with_renames_and_anomaly() -> None:
    """Realistic multi-block Dropbear auth CFG: predicates, renames, strings, and duplicate-call anomaly."""
    cfg = CfgResult(
        backend="fast_native",
        address=0x1E300,
        name="sub_1e300",
        blocks=[
            BasicBlock(
                address=0x1E300,
                size=0x14,
                instructions=[
                    "0x1e300: mov rdi, r12",
                    '0x1e303: lea rsi, [rip + 0x2000] ; "ssh-rsa"',
                    "0x1e30a: call sub_1e500",
                    "0x1e30f: test eax, eax",
                    "0x1e311: je 0x1e340",
                ],
                jump_target=0x1E340,
                fail_target=0x1E320,
            ),
            BasicBlock(
                address=0x1E320,
                size=0x18,
                instructions=[
                    '0x1e320: lea rdi, [rip + 0x2040] ; "Bad signature"',
                    "0x1e327: call sub_1e600",
                    "0x1e32c: cmp r13d, 0xdeadbeef",
                    "0x1e333: jne 0x1e360",
                ],
                jump_target=0x1E360,
                fail_target=0x1E350,
            ),
            BasicBlock(
                address=0x1E340,
                size=0x14,
                instructions=[
                    '0x1e340: lea rdi, [rip + 0x2080] ; "Pubkey auth succeeded"',
                    "0x1e347: call sub_1e600",
                    "0x1e34c: call fcn.0001e700",
                    "0x1e351: xor eax, eax",
                    "0x1e353: ret",
                ],
            ),
            BasicBlock(
                address=0x1E350,
                size=0x08,
                instructions=[
                    "0x1e350: call 0x1e700",
                    "0x1e355: xor eax, eax",
                    "0x1e357: ret",
                ],
            ),
            BasicBlock(
                address=0x1E360,
                size=0x0C,
                instructions=[
                    "0x1e360: call sub_1e720",
                    "0x1e365: mov eax, 1",
                    "0x1e36a: ret",
                ],
            ),
        ],
    )

    known_functions = [
        FunctionInfo(address=0x1E500, name="sub_1e500", display_name="verify_pubkey_sig"),
        FunctionInfo(address=0x1E600, name="sym.dropbear_log"),
        FunctionInfo(address=0x1E700, name="fcn.0001e700"),
        FunctionInfo(address=0x1E720, name="sub_1e720", display_name="send_msg_userauth_failure"),
    ]
    annotations = [
        AnnotationRecord(
            id="ann-1",
            sample_sha256="deadbeef",
            address=0x1E300,
            kind="rename",
            value="svr_auth_pubkey",
        ),
        AnnotationRecord(
            id="ann-2",
            sample_sha256="deadbeef",
            address=0x1E700,
            kind="rename",
            value="send_msg_userauth_success",
        ),
        AnnotationRecord(
            id="ann-3",
            sample_sha256="deadbeef",
            address=0x1E300,
            kind="comment",
            value="Handles SSH publickey auth",
            verified=True,
        ),
    ]

    pseudo = lift_cfg_to_pseudocode(
        cfg,
        annotations=annotations,
        known_functions=known_functions,
    )

    # Function header & annotations
    assert "void svr_auth_pubkey(void)" in pseudo
    assert "[VERIFIED] NOTE (analyst): Handles SSH publickey auth" in pseudo

    # Resolved symbols replaced sub_ / fcn. / raw hex targets
    assert 'verify_pubkey_sig(r12, "ssh-rsa")' in pseudo
    assert 'dropbear_log("Bad signature")' in pseudo
    assert 'dropbear_log("Pubkey auth succeeded")' in pseudo
    assert pseudo.count("send_msg_userauth_success()") == 2
    assert "send_msg_userauth_failure()" in pseudo

    # Structured branch predicates & inlined return paths
    assert "if (eax == 0)" in pseudo
    assert "if (r13d != 0xdeadbeef)" in pseudo
    assert "return 0;" in pseudo
    assert "return 1;" in pseudo
    assert "goto bb_1e320;" in pseudo

    # Key string refs & constants surfaced
    assert '"ssh-rsa"' in pseudo
    assert '"Bad signature"' in pseudo
    assert "0xdeadbeef" in pseudo

    # Anomaly highlights duplicate auth-success call across branches, not routine logging
    assert "[ANOMALY] Duplicate call to 'send_msg_userauth_success'" in pseudo
    assert "Duplicate call to 'dropbear_log'" not in pseudo


def test_lift_arm64_cbz_loop_and_tail_call() -> None:
    """Verify ARM64 cbz/b.lt predicates, loop back-edge annotation, and tail-call lifting."""
    cfg = CfgResult(
        backend="fast_native",
        address=0x1000,
        name="arm_worker",
        blocks=[
            BasicBlock(
                address=0x1000,
                size=0x14,
                instructions=[
                    "0x1000: mov w0, #0x42",
                    "0x1004: bl #0x2000",
                    "0x1008: cbz w0, #0x1028",
                ],
                jump_target=0x1028,
                fail_target=0x1010,
            ),
            BasicBlock(
                address=0x1010,
                size=0x18,
                instructions=[
                    "0x1010: cmp w1, #0x10",
                    "0x1014: b.lt #0x1000",
                ],
                jump_target=0x1000,
                fail_target=0x1020,
            ),
            BasicBlock(
                address=0x1020,
                size=0x08,
                instructions=[
                    "0x1020: b #0x2080",
                ],
            ),
            BasicBlock(
                address=0x1028,
                size=0x08,
                instructions=[
                    "0x1028: mov w0, #0",
                    "0x102c: ret",
                ],
            ),
        ],
    )
    fns = [
        FunctionInfo(address=0x2000, name="check_item"),
        FunctionInfo(address=0x2080, name="finalize_work"),
    ]

    pseudo = lift_cfg_to_pseudocode(cfg, known_functions=fns)
    assert "w0 = check_item(0x42);" in pseudo
    assert "if (w0 == 0)" in pseudo
    assert "if (w1 < 0x10)" in pseudo
    assert "goto bb_1000; /* loop */" in pseudo
    assert "return finalize_work(); /* tail call */" in pseudo


def test_lift_empty_cfg_fallback_and_unreachable_anomaly() -> None:
    """Empty CFG falls back to annotated raw_disasm or stub; unreachable blocks are flagged."""
    empty_cfg = CfgResult(backend="fast_native", address=0x401000, name="sub_401000", blocks=[])
    anns = [
        AnnotationRecord(
            id="r1",
            sample_sha256="abc",
            address=0x401000,
            kind="rename",
            value="decrypt_payload",
        ),
        AnnotationRecord(
            id="r2",
            sample_sha256="abc",
            address=0x402000,
            kind="rename",
            value="xor_block",
        ),
    ]

    fallback = lift_cfg_to_pseudocode(
        empty_cfg,
        annotations=anns,
        raw_disasm="0x401000: call sub_402000\n0x401005: ret",
    )
    assert "decrypt_payload" in fallback
    assert "falling back to raw disassembly" in fallback
    assert "xor_block" in fallback

    stub = lift_cfg_to_pseudocode(empty_cfg, annotations=anns)
    assert "void decrypt_payload(void)" in stub
    assert "empty CFG" in stub

    # Unreachable block detection
    unreachable_cfg = CfgResult(
        backend="rizin",
        address=0x5000,
        name="entry_fn",
        blocks=[
            BasicBlock(address=0x5000, size=4, instructions=["0x5000: ret"]),
            BasicBlock(address=0x5010, size=8, instructions=["0x5010: call sub_9000", "0x5015: ret"]),
        ],
    )
    out = lift_cfg_to_pseudocode(unreachable_cfg)
    assert "[ANOMALY] Unreachable basic block(s): bb_5010" in out


def test_summarize_block_model_fields() -> None:
    """Verify summarize_block returns a well-typed LiftedBlockSummary."""
    blk = BasicBlock(
        address=0x1000,
        size=16,
        instructions=[
            '0x1000: lea rdi, [rip + 0x100] ; "hello"',
            "0x1007: call 0x2000",
            "0x100c: ret",
        ],
    )
    summary = summarize_block(
        blk,
        addr_to_name={0x2000: "puts"},
        alias_to_name={},
        anns_by_addr={},
        cfg_block_addrs={0x1000},
    )
    assert isinstance(summary, LiftedBlockSummary)
    assert summary.label == "bb_1000"
    assert summary.calls == ["puts"]
    assert summary.call_targets == [0x2000]
    assert summary.strings == ["hello"]
    assert summary.is_return is True


# ---------------------------------------------------------------------------
# RTTI demangling unit tests
# ---------------------------------------------------------------------------


def test_demangle_msvc_and_itanium_rtti_names() -> None:
    assert demangle_msvc_type_name(".?AVAuthHandler@App@@") == "App::AuthHandler"
    assert demangle_msvc_type_name(".?AUConfig@Net@Core@@") == "Core::Net::Config"
    assert demangle_msvc_type_name(".?AVSimple@@") == "Simple"
    assert demangle_msvc_type_name(".?AV?$vector@HV?$allocator@H@std@@@std@@") == "std::vector<...>"

    assert demangle_itanium_rtti_symbol("_ZTVN3App11AuthHandlerE") == ("vtable", "App::AuthHandler")
    assert demangle_itanium_rtti_symbol("__ZTIN3App4BaseE") == ("typeinfo", "App::Base")
    assert demangle_itanium_rtti_symbol("_ZTV4Base") == ("vtable", "Base")
    assert demangle_itanium_rtti_symbol("_ZTVSt9exception") == ("vtable", "std::exception")
    assert demangle_itanium_rtti_symbol("regular_func") == (None, None)


# ---------------------------------------------------------------------------
# Synthetic MSVC x64 & x86 PE RTTI fixtures
# ---------------------------------------------------------------------------


def _build_msvc_pe64_rtti_fixture() -> tuple[bytes, dict[str, int]]:
    """Build a valid PE32+ binary containing MSVC x64 TypeDescriptors, CHD/BCD, COL, and vtable."""
    image_base = 0x140000000
    text_rva = 0x1000
    rdata_rva = 0x2000

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0x65000000, 0, 0, 0xF0, 0x0022)
    opt_fixed = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B,  # PE32+
        14,
        0,
        0x200,
        0x400,
        0,
        text_rva,
        text_rva,
        image_base,
        0x1000,
        0x200,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        0x3000,
        0x200,
        0,
        3,
        0x8160,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    dirs = bytes(128)

    def _sec(name: bytes, vsize: int, rva: int, raw_sz: int, raw_off: int, chars: int) -> bytes:
        return struct.pack(
            "<8sIIIIIIHHI",
            name.ljust(8, b"\x00"),
            vsize,
            rva,
            raw_sz,
            raw_off,
            0,
            0,
            0,
            0,
            chars,
        )

    sec_hdrs = _sec(b".text", 0x200, text_rva, 0x200, 0x200, 0x60000020) + _sec(
        b".rdata", 0x400, rdata_rva, 0x400, 0x400, 0x40000040
    )
    headers = (bytes(dos) + pe_sig + coff + opt_fixed + dirs + sec_hdrs).ljust(0x200, b"\x00")

    # .text: three simple `ret` method stubs
    text = bytearray(0x200)
    m0_va = image_base + text_rva + 0x10
    m1_va = image_base + text_rva + 0x40
    m2_va = image_base + text_rva + 0x70
    for off in (0x10, 0x40, 0x70):
        text[off] = 0xC3  # ret

    # .rdata layout:
    # 0x020: TypeDescriptor for App::AuthHandler (header 16B + ".?AVAuthHandler@App@@\0")
    # 0x080: TypeDescriptor for App::BaseHandler (header 16B + ".?AVBaseHandler@App@@\0")
    # 0x100: BaseClassDescriptor[0] (self: AuthHandler)
    # 0x120: BaseClassDescriptor[1] (base: BaseHandler)
    # 0x140: BaseClassArray (2 RVAs -> 0x2100, 0x2120)
    # 0x160: ClassHierarchyDescriptor (sig=0, attrs=0, numBases=2, pBaseClassArray=0x2140)
    # 0x180: CompleteObjectLocator (sig=1, offset=0, cdOffset=0, pTD=0x2020, pCHD=0x2160, pSelf=0x2180)
    # 0x200: vtable[-1] = COL VA (0x140002180)
    # 0x208: vtable[0] = m0_va, vtable[1] = m1_va, vtable[2] = m2_va, vtable[3] = 0
    rdata = bytearray(0x400)

    td_auth_off = 0x020
    td_auth_rva = rdata_rva + td_auth_off
    td_auth_va = image_base + td_auth_rva
    auth_mangled = b".?AVAuthHandler@App@@\x00"
    rdata[td_auth_off + 0x10 : td_auth_off + 0x10 + len(auth_mangled)] = auth_mangled

    td_base_off = 0x080
    td_base_rva = rdata_rva + td_base_off
    base_mangled = b".?AVBaseHandler@App@@\x00"
    rdata[td_base_off + 0x10 : td_base_off + 0x10 + len(base_mangled)] = base_mangled

    bcd0_off = 0x100
    bcd1_off = 0x120
    struct.pack_into("<I", rdata, bcd0_off, td_auth_rva)
    struct.pack_into("<I", rdata, bcd1_off, td_base_rva)

    arr_off = 0x140
    struct.pack_into("<II", rdata, arr_off, rdata_rva + bcd0_off, rdata_rva + bcd1_off)

    chd_off = 0x160
    chd_rva = rdata_rva + chd_off
    struct.pack_into("<IIII", rdata, chd_off, 0, 0, 2, rdata_rva + arr_off)

    col_off = 0x180
    col_rva = rdata_rva + col_off
    col_va = image_base + col_rva
    struct.pack_into("<IIIIII", rdata, col_off, 1, 0, 0, td_auth_rva, chd_rva, col_rva)

    meta_off = 0x200
    vtable_va = image_base + rdata_rva + meta_off + 8
    struct.pack_into("<QQQQQ", rdata, meta_off, col_va, m0_va, m1_va, m2_va, 0)

    return headers + bytes(text) + bytes(rdata), {
        "td_auth_va": td_auth_va,
        "vtable_va": vtable_va,
        "m0_va": m0_va,
        "m1_va": m1_va,
        "m2_va": m2_va,
    }


def _build_msvc_pe32_rtti_fixture() -> tuple[bytes, dict[str, int]]:
    """Build a valid PE32 (x86) binary containing VA-based MSVC RTTI COL and vtable."""
    image_base = 0x00400000
    text_rva = 0x1000
    rdata_rva = 0x2000

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 2, 0x65000000, 0, 0, 0xE0, 0x0102)
    opt_fixed = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B,  # PE32
        14,
        0,
        0x200,
        0x200,
        0,
        text_rva,
        text_rva,
        rdata_rva,
        image_base,
        0x1000,
        0x200,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        0x3000,
        0x200,
        0,
        3,
        0x0140,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    dirs = bytes(128)

    def _sec(name: bytes, vsize: int, rva: int, raw_sz: int, raw_off: int, chars: int) -> bytes:
        return struct.pack(
            "<8sIIIIIIHHI",
            name.ljust(8, b"\x00"),
            vsize,
            rva,
            raw_sz,
            raw_off,
            0,
            0,
            0,
            0,
            chars,
        )

    sec_hdrs = _sec(b".text", 0x200, text_rva, 0x200, 0x200, 0x60000020) + _sec(
        b".rdata", 0x200, rdata_rva, 0x200, 0x400, 0x40000040
    )
    headers = (bytes(dos) + pe_sig + coff + opt_fixed + dirs + sec_hdrs).ljust(0x200, b"\x00")

    text = bytearray(0x200)
    m0_va = image_base + text_rva + 0x10
    m1_va = image_base + text_rva + 0x30
    text[0x10] = 0xC3
    text[0x30] = 0xC3

    rdata = bytearray(0x200)
    td_off = 0x020
    td_va = image_base + rdata_rva + td_off
    mangled = b".?AVLegacyWorker@Win@@\x00"
    rdata[td_off + 8 : td_off + 8 + len(mangled)] = mangled

    col_off = 0x080
    col_va = image_base + rdata_rva + col_off
    struct.pack_into("<IIIII", rdata, col_off, 0, 0, 0, td_va, 0)

    meta_off = 0x100
    vtable_va = image_base + rdata_rva + meta_off + 4
    struct.pack_into("<IIII", rdata, meta_off, col_va, m0_va, m1_va, 0)

    return headers + bytes(text) + bytes(rdata), {
        "td_va": td_va,
        "vtable_va": vtable_va,
        "m0_va": m0_va,
        "m1_va": m1_va,
    }


def test_extract_msvc_pe64_rtti(tmp_path: Path) -> None:
    pe_bytes, addrs = _build_msvc_pe64_rtti_fixture()
    sample = tmp_path / "msvc64_rtti.exe"
    sample.write_bytes(pe_bytes)

    report = extract_cpp_rtti(sample)
    assert isinstance(report, CppRttiReport)
    assert report.vtable_count == 1

    by_name = {c.name: c for c in report.classes}
    assert "App::AuthHandler" in by_name
    auth = by_name["App::AuthHandler"]
    assert isinstance(auth, CppClassInfo)
    assert auth.abi == "msvc"
    assert auth.mangled_name == ".?AVAuthHandler@App@@"
    assert auth.vtable_address == addrs["vtable_va"]
    assert auth.typeinfo_address == addrs["td_auth_va"]
    assert auth.base_classes == ["App::BaseHandler"]
    assert auth.methods == [
        CppVtableEntry(slot=0, address=addrs["m0_va"], name=None),
        CppVtableEntry(slot=1, address=addrs["m1_va"], name=None),
        CppVtableEntry(slot=2, address=addrs["m2_va"], name=None),
    ]


def test_extract_msvc_pe32_rtti(tmp_path: Path) -> None:
    pe_bytes, addrs = _build_msvc_pe32_rtti_fixture()
    sample = tmp_path / "msvc32_rtti.exe"
    sample.write_bytes(pe_bytes)

    report = extract_cpp_rtti(sample)
    assert report.vtable_count == 1
    assert len(report.classes) == 1
    cls = report.classes[0]
    assert cls.name == "Win::LegacyWorker"
    assert cls.abi == "msvc"
    assert cls.vtable_address == addrs["vtable_va"]
    assert cls.typeinfo_address == addrs["td_va"]
    assert [m.address for m in cls.methods] == [addrs["m0_va"], addrs["m1_va"]]


# ---------------------------------------------------------------------------
# Synthetic Itanium ELF64 RTTI fixture
# ---------------------------------------------------------------------------


def _build_itanium_elf64_fixture() -> tuple[bytes, dict[str, int]]:
    """Build a minimal valid ELF64 binary with .text, .data.rel.ro, .symtab, .strtab, .shstrtab."""
    text_va = 0x401000
    ro_va = 0x402000

    check_va = text_va + 0x00
    grant_va = text_va + 0x20
    text_data = bytearray(0x40)
    text_data[0x00] = 0xC3  # ret
    text_data[0x20] = 0xC3  # ret

    # .data.rel.ro layout:
    # 0x00: _ZTVN3App11AuthHandlerE (offset_to_top=0, typeinfo=ro_va+0x28, check_va, grant_va, 0)
    # 0x28: _ZTIN3App11AuthHandlerE (vtable_ptr=0, name_ptr=0, base_ti=ro_va+0x40)
    # 0x40: _ZTIN3App4BaseE         (vtable_ptr=0, name_ptr=0)
    vt_va = ro_va + 0x00
    ti_auth_va = ro_va + 0x28
    ti_base_va = ro_va + 0x40
    ro_data = bytearray(0x60)
    struct.pack_into("<QQQQQ", ro_data, 0x00, 0, ti_auth_va, check_va, grant_va, 0)
    struct.pack_into("<QQQ", ro_data, 0x28, 0, 0, ti_base_va)
    struct.pack_into("<QQ", ro_data, 0x40, 0, 0)

    # String tables
    strtab = bytearray(b"\x00")

    def _add_str(buf: bytearray, s: str) -> int:
        off = len(buf)
        buf.extend(s.encode("ascii") + b"\x00")
        return off

    s_check = _add_str(strtab, "_ZN3App11AuthHandler5checkEi")
    s_grant = _add_str(strtab, "_ZN3App11AuthHandler5grantEv")
    s_vt = _add_str(strtab, "_ZTVN3App11AuthHandlerE")
    s_ti_auth = _add_str(strtab, "_ZTIN3App11AuthHandlerE")
    s_ti_base = _add_str(strtab, "_ZTIN3App4BaseE")

    shstrtab = bytearray(b"\x00")
    sh_text = _add_str(shstrtab, ".text")
    sh_ro = _add_str(shstrtab, ".data.rel.ro")
    sh_sym = _add_str(shstrtab, ".symtab")
    sh_str = _add_str(shstrtab, ".strtab")
    sh_shstr = _add_str(shstrtab, ".shstrtab")

    # ELF64 symtab entries (24 bytes each: st_name, st_info, st_other, st_shndx, st_value, st_size)
    def _sym(name_off: int, st_type: int, shndx: int, val: int, size: int) -> bytes:
        info = (1 << 4) | st_type  # STB_GLOBAL
        return struct.pack("<IBBHQQ", name_off, info, 0, shndx, val, size)

    symtab = (
        bytes(24)  # STN_UNDEF
        + _sym(s_check, 2, 1, check_va, 0x10)
        + _sym(s_grant, 2, 1, grant_va, 0x10)
        + _sym(s_vt, 1, 2, vt_va, 0x28)
        + _sym(s_ti_auth, 1, 2, ti_auth_va, 0x18)
        + _sym(s_ti_base, 1, 2, ti_base_va, 0x10)
    )

    # File offsets (ELF header = 64 bytes)
    text_off = 0x100
    ro_off = 0x200
    sym_off = 0x300
    str_off = 0x400
    shstr_off = 0x500
    shdr_off = 0x600

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        text_va,
        0,  # e_phoff
        shdr_off,
        0,
        64,
        56,
        0,
        64,
        6,  # 6 sections
        5,  # e_shstrndx
    )

    def _shdr(
        name: int,
        sh_type: int,
        flags: int,
        addr: int,
        off: int,
        size: int,
        link: int = 0,
        info: int = 0,
        align: int = 8,
        entsize: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            name,
            sh_type,
            flags,
            addr,
            off,
            size,
            link,
            info,
            align,
            entsize,
        )

    shdrs = (
        _shdr(0, 0, 0, 0, 0, 0, align=0)  # [0] NULL
        + _shdr(sh_text, 1, 0x6, text_va, text_off, len(text_data), align=16)  # [1] .text
        + _shdr(sh_ro, 1, 0x2, ro_va, ro_off, len(ro_data), align=8)  # [2] .data.rel.ro
        + _shdr(sh_sym, 2, 0, 0, sym_off, len(symtab), link=4, info=1, entsize=24)  # [3] .symtab
        + _shdr(sh_str, 3, 0, 0, str_off, len(strtab), align=1)  # [4] .strtab
        + _shdr(sh_shstr, 3, 0, 0, shstr_off, len(shstrtab), align=1)  # [5] .shstrtab
    )

    buf = bytearray(shdr_off + len(shdrs))
    buf[0 : len(ehdr)] = ehdr
    buf[text_off : text_off + len(text_data)] = text_data
    buf[ro_off : ro_off + len(ro_data)] = ro_data
    buf[sym_off : sym_off + len(symtab)] = symtab
    buf[str_off : str_off + len(strtab)] = strtab
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab
    buf[shdr_off : shdr_off + len(shdrs)] = shdrs

    return bytes(buf), {
        "vt_va": vt_va,
        "ti_auth_va": ti_auth_va,
        "check_va": check_va,
        "grant_va": grant_va,
    }


def test_extract_itanium_elf64_rtti(tmp_path: Path) -> None:
    elf_bytes, addrs = _build_itanium_elf64_fixture()
    sample = tmp_path / "itanium_rtti.elf"
    sample.write_bytes(elf_bytes)

    report = extract_cpp_rtti(sample)
    assert report.vtable_count == 1
    by_name = {c.name: c for c in report.classes}
    assert "App::AuthHandler" in by_name

    auth = by_name["App::AuthHandler"]
    assert auth.abi == "itanium"
    assert auth.vtable_address == addrs["vt_va"]
    assert auth.typeinfo_address == addrs["ti_auth_va"]
    assert auth.base_classes == ["App::Base"]
    assert auth.methods == [
        CppVtableEntry(slot=0, address=addrs["check_va"], name="App::AuthHandler::check"),
        CppVtableEntry(slot=1, address=addrs["grant_va"], name="App::AuthHandler::grant"),
    ]


@pytest.mark.skipif(
    shutil.which("clang++") is None and shutil.which("c++") is None,
    reason="No C++ compiler available",
)
def test_extract_real_compiled_cpp_binary_rtti(tmp_path: Path) -> None:
    """Compile a real C++ program with inheritance & virtual methods and verify RTTI extraction."""
    compiler = shutil.which("clang++") or shutil.which("c++")
    assert compiler is not None

    src = tmp_path / "rtti_demo.cpp"
    out_bin = tmp_path / "rtti_demo"
    src.write_text(
        """
#include <cstdio>
namespace App {
class Base {
public:
    virtual ~Base() {}
    virtual int check(int x) { return x + 1; }
};
class AuthHandler : public Base {
public:
    int check(int x) override { return x * 2; }
    virtual void grant() { puts("ok"); }
};
}
int main() {
    App::Base* h = new App::AuthHandler();
    int r = h->check(3);
    delete h;
    return r;
}
""".strip()
    )
    subprocess.run([compiler, "-O0", str(src), "-o", str(out_bin)], check=True)

    report = extract_cpp_rtti(out_bin)
    assert report.vtable_count >= 2
    by_name = {c.name: c for c in report.classes}
    assert "App::Base" in by_name
    assert "App::AuthHandler" in by_name

    auth = by_name["App::AuthHandler"]
    assert auth.abi == "itanium"
    assert auth.vtable_address is not None
    assert auth.typeinfo_address is not None
    assert "App::Base" in auth.base_classes
    method_names = [m.name for m in auth.methods if m.name]
    assert "App::AuthHandler::check" in method_names
    assert "App::AuthHandler::grant" in method_names


def test_extract_cpp_rtti_handles_corrupt_and_non_cpp_safely(tmp_path: Path) -> None:
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert extract_cpp_rtti(empty) == CppRttiReport()

    trunc_elf = tmp_path / "trunc.elf"
    trunc_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 10)
    assert extract_cpp_rtti(trunc_elf) == CppRttiReport()

    garbage = tmp_path / "random.bin"
    garbage.write_bytes(b"NOT_A_BINARY_HEADER_1234567890" * 4)
    assert extract_cpp_rtti(garbage) == CppRttiReport()

    missing = tmp_path / "does_not_exist.bin"
    assert extract_cpp_rtti(missing) == CppRttiReport()
