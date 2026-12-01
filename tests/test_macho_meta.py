"""Unit tests for pure-Python Mach-O ObjC 2.0, Swift 5+, and Code-Signature inspector."""

from __future__ import annotations

import plistlib
import struct
import sys
from pathlib import Path

import pytest

from rikune.static.macho_meta import (
    MachOMetadataReport,
    demangle_swift_symbol,
    inspect_macho_metadata,
)

# ---------------------------------------------------------------------------
# Synthetic 64-bit Mach-O Builder
# ---------------------------------------------------------------------------

_IMAGE_BASE = 0x100000000
_TEXT_VA = _IMAGE_BASE
_DATA_VA = _IMAGE_BASE + 0x4000
_DATA_FILEOFF = 0x4000
_LINKEDIT_VA = _IMAGE_BASE + 0x8000
_LINKEDIT_FILEOFF = 0x8000


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + b"\x00" * (4 - rem)


def _pad8(data: bytes) -> bytes:
    rem = len(data) % 8
    return data if rem == 0 else data + b"\x00" * (8 - rem)


def _build_dylib_cmd(cmd: int, name: str) -> bytes:
    raw = name.encode("utf-8") + b"\x00"
    cmdsize = 24 + len(raw)
    pad = (8 - (cmdsize % 8)) % 8
    cmdsize += pad
    return struct.pack("<IIIIII", cmd, cmdsize, 24, 2, 0x00010000, 0x00010000) + raw + b"\x00" * pad


def _build_section_64(
    sectname: str,
    segname: str,
    addr: int,
    size: int,
    offset: int,
    align: int = 3,
    flags: int = 0,
) -> bytes:
    return struct.pack(
        "<16s16sQQIIIIIIII",
        sectname.encode("ascii")[:16].ljust(16, b"\x00"),
        segname.encode("ascii")[:16].ljust(16, b"\x00"),
        addr,
        size,
        offset,
        align,
        0,
        0,
        flags,
        0,
        0,
        0,
    )


def _build_segment_64(
    segname: str,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    maxprot: int,
    initprot: int,
    sections: list[bytes],
) -> bytes:
    cmdsize = 72 + sum(len(s) for s in sections)
    hdr = struct.pack(
        "<II16sQQQQiiII",
        0x19,  # LC_SEGMENT_64
        cmdsize,
        segname.encode("ascii")[:16].ljust(16, b"\x00"),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        len(sections),
        0,
    )
    return hdr + b"".join(sections)


def _build_code_signature(
    *,
    identifier: str,
    team_id: str,
    flags: int,
    entitlements: dict[str, object],
) -> bytes:
    # Build CodeDirectory (version 0x20400, big-endian)
    ident_bytes = identifier.encode("utf-8") + b"\x00"
    team_bytes = team_id.encode("utf-8") + b"\x00"
    cd_header_size = 52
    ident_off = cd_header_size
    team_off = ident_off + len(ident_bytes)
    hash_off = team_off + len(team_bytes)
    cd_len = hash_off + 32
    cd_blob = (
        struct.pack(
            ">IIIIIIIII4BIII",
            0xFADE0C02,  # CSMAGIC_CODEDIRECTORY
            cd_len,
            0x20400,  # version >= 0x20200
            flags,
            hash_off,
            ident_off,
            0,  # nSpecialSlots
            1,  # nCodeSlots
            0x8000,  # codeLimit
            32,  # hashSize
            2,  # hashType (SHA256)
            0,  # platform
            12,  # pageSize
            0,  # spare2
            0,  # scatterOffset
            team_off,  # teamOffset
        )
        + ident_bytes
        + team_bytes
        + (b"\xAA" * 32)
    )

    # Build Entitlements blob (big-endian)
    xml_bytes = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
    ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(xml_bytes)) + xml_bytes

    # Build CS_SuperBlob with 2 entries: CSSLOT_CODEDIRECTORY (0) and CSSLOT_ENTITLEMENTS (5)
    super_hdr_size = 12 + 2 * 8
    cd_off = super_hdr_size
    ent_off = cd_off + len(cd_blob)
    total_len = ent_off + len(ent_blob)
    super_hdr = struct.pack(
        ">IIIIIII",
        0xFADE0CC0,  # CSMAGIC_EMBEDDED_SIGNATURE
        total_len,
        2,  # count
        0x0,
        cd_off,
        0x5,
        ent_off,
    )
    return super_hdr + cd_blob + ent_blob


def _build_synthetic_macho64(
    *,
    cputype: int = 0x0100000C,
    cpusubtype: int = 0,
    include_full_metadata: bool = True,
) -> bytes:
    """Build a valid 64-bit Mach-O binary exercising ObjC 2.0, Swift 5+, and CodeSignature."""
    # Layout:
    # 0x0000..0x3FFF : __TEXT (headers + code + strings + objc methnames/types + swift5 sections)
    # 0x4000..0x7FFF : __DATA (objc_classlist, objc_data, selrefs, cfstring)
    # 0x8000..end    : __LINKEDIT (symtab + strtab + code signature)
    buf = bytearray(0x8000)

    # ------------------------------------------------------------------
    # Populate __TEXT payload starting at offset 0x1000
    # ------------------------------------------------------------------
    text_cursor = 0x1000

    def alloc_text(blob: bytes, align: int = 4) -> tuple[int, int]:
        nonlocal text_cursor
        rem = text_cursor % align
        if rem:
            text_cursor += align - rem
        off = text_cursor
        buf[off : off + len(blob)] = blob
        text_cursor += len(blob)
        return _TEXT_VA + off, off

    # Dummy __text function stubs
    imp_unlock_va, _ = alloc_text(b"\xC0\x03\x5F\xD6", 4)
    imp_shared_va, _ = alloc_text(b"\xC0\x03\x5F\xD6", 4)
    imp_verify_va, _ = alloc_text(b"\xC0\x03\x5F\xD6", 4)
    imp_direct_va, _ = alloc_text(b"\xC0\x03\x5F\xD6", 4)

    # __objc_methname strings
    methnames_start = text_cursor
    sel_unlock_va, _ = alloc_text(b"unlockVault:\x00", 1)
    sel_shared_va, _ = alloc_text(b"sharedInstance\x00", 1)
    sel_verify_va, _ = alloc_text(b"verifyToken:\x00", 1)
    sel_direct_va, _ = alloc_text(b"refreshSession\x00", 1)
    methnames_size = text_cursor - methnames_start

    # __objc_classname + __objc_methtype + __cstring
    cname_base_va, _ = alloc_text(b"BaseController\x00", 1)
    cname_vault_va, _ = alloc_text(b"VaultController\x00", 1)
    cname_auth_va, _ = alloc_text(b"ChainedAuthService\x00", 1)
    mtype_bool_va, _ = alloc_text(b"B24@0:8@16\x00", 1)
    mtype_id_va, _ = alloc_text(b"@16@0:8\x00", 1)
    mtype_void_va, _ = alloc_text(b"v16@0:8\x00", 1)
    prop_key_va, _ = alloc_text(b"masterKey\x00", 1)
    prop_attr_va, _ = alloc_text(b'T@"NSString",C,N,V_masterKey\x00', 1)
    ivar_key_va, _ = alloc_text(b"_masterKey\x00", 1)
    ivar_type_va, _ = alloc_text(b'@"NSString"\x00', 1)

    cf_utf8_bytes = b"https://vault.internal/api\x00"
    cf_utf8_va, _ = alloc_text(cf_utf8_bytes, 4)
    cf_utf16_str = "Secret\U0001F511Unicode"
    cf_utf16_bytes = cf_utf16_str.encode("utf-16-le") + b"\x00\x00"
    cf_utf16_va, _ = alloc_text(cf_utf16_bytes, 4)

    # __swift5_reflstr
    refl_start = text_cursor
    s_field_token_va, _ = alloc_text(b"authToken\x00", 1)
    s_field_expiry_va, _ = alloc_text(b"expiresAt\x00", 1)
    s_field_ok_va, _ = alloc_text(b"authenticated\x00", 1)
    s_field_denied_va, _ = alloc_text(b"denied\x00", 1)
    s_name_mgr_va, _ = alloc_text(b"AuthManager\x00", 1)
    s_name_cfg_va, _ = alloc_text(b"VaultConfig\x00", 1)
    s_name_state_va, _ = alloc_text(b"SessionState\x00", 1)
    s_name_proto_va, _ = alloc_text(b"TokenValidating\x00", 1)
    refl_size = text_cursor - refl_start

    # __swift5_fieldmd: two FieldDescriptors (one for AuthManager, one for SessionState)
    fieldmd_start = (text_cursor + 3) & ~3
    text_cursor = fieldmd_start

    # FieldDescriptor 1 (AuthManager: authToken, expiresAt)
    fd1_va = _TEXT_VA + text_cursor
    fd1_off = text_cursor
    fd1_bytes = bytearray()
    fd1_bytes += struct.pack("<iiHHI", 0, 0, 1, 12, 2)  # header (16 bytes)
    rec0_va = fd1_va + 16
    fd1_bytes += struct.pack("<Iii", 0, 0, s_field_token_va - (rec0_va + 8))
    rec1_va = fd1_va + 28
    fd1_bytes += struct.pack("<Iii", 0, 0, s_field_expiry_va - (rec1_va + 8))
    buf[fd1_off : fd1_off + len(fd1_bytes)] = fd1_bytes
    text_cursor += len(fd1_bytes)

    # FieldDescriptor 2 (SessionState enum: authenticated, denied)
    fd2_va = _TEXT_VA + text_cursor
    fd2_off = text_cursor
    fd2_bytes = bytearray()
    fd2_bytes += struct.pack("<iiHHI", 0, 0, 2, 12, 2)
    r20_va = fd2_va + 16
    fd2_bytes += struct.pack("<Iii", 0, 0, s_field_ok_va - (r20_va + 8))
    r21_va = fd2_va + 28
    fd2_bytes += struct.pack("<Iii", 0, 0, s_field_denied_va - (r21_va + 8))
    buf[fd2_off : fd2_off + len(fd2_bytes)] = fd2_bytes
    text_cursor += len(fd2_bytes)
    fieldmd_size = text_cursor - fieldmd_start

    # Swift TypeContextDescriptors & ProtocolDescriptor in __TEXT,__const
    def write_swift_type_desc(kind_code: int, name_va: int, fd_va: int) -> int:
        nonlocal text_cursor
        text_cursor = (text_cursor + 3) & ~3
        d_va = _TEXT_VA + text_cursor
        fields_rel = (fd_va - (d_va + 16)) if fd_va else 0
        blob = struct.pack(
            "<Iiiii",
            kind_code,
            0,
            name_va - (d_va + 8),
            0,
            fields_rel,
        )
        buf[text_cursor : text_cursor + len(blob)] = blob
        text_cursor += len(blob)
        return d_va

    desc_class_va = write_swift_type_desc(16, s_name_mgr_va, fd1_va)
    desc_struct_va = write_swift_type_desc(17, s_name_cfg_va, 0)
    desc_enum_va = write_swift_type_desc(18, s_name_state_va, fd2_va)

    # Protocol descriptor (12 bytes)
    text_cursor = (text_cursor + 3) & ~3
    desc_proto_va = _TEXT_VA + text_cursor
    proto_blob = struct.pack("<Iii", 3, 0, s_name_proto_va - (desc_proto_va + 8))
    buf[text_cursor : text_cursor + len(proto_blob)] = proto_blob
    text_cursor += len(proto_blob)

    # __swift5_types (3 relative int32 entries)
    text_cursor = (text_cursor + 3) & ~3
    swift5_types_off = text_cursor
    swift5_types_va = _TEXT_VA + swift5_types_off
    for idx, target_va in enumerate((desc_class_va, desc_struct_va, desc_enum_va)):
        e_va = swift5_types_va + idx * 4
        struct.pack_into("<i", buf, swift5_types_off + idx * 4, target_va - e_va)
    swift5_types_size = 12
    text_cursor += swift5_types_size

    # __swift5_protos (1 relative int32 entry)
    swift5_protos_off = text_cursor
    swift5_protos_va = _TEXT_VA + swift5_protos_off
    struct.pack_into("<i", buf, swift5_protos_off, desc_proto_va - swift5_protos_va)
    swift5_protos_size = 4
    text_cursor += swift5_protos_size

    # ------------------------------------------------------------------
    # Populate __DATA payload starting at offset 0x4000
    # ------------------------------------------------------------------
    data_cursor = _DATA_FILEOFF

    def alloc_data(blob: bytes, align: int = 8) -> tuple[int, int]:
        nonlocal data_cursor
        rem = data_cursor % align
        if rem:
            data_cursor += align - rem
        off = data_cursor
        buf[off : off + len(blob)] = blob
        data_cursor += len(blob)
        return _DATA_VA + (off - _DATA_FILEOFF), off

    # __objc_selrefs (2 pointers: sel_verify_va via chained-fixup rebase tag, sel_unlock_va direct)
    selrefs_va, selrefs_off = alloc_data(
        struct.pack(
            "<QQ",
            (1 << 51) | (sel_verify_va - _IMAGE_BASE),  # DYLD_CHAINED_PTR_64_OFFSET style
            sel_unlock_va,
        ),
        8,
    )
    selrefs_size = 16

    # Modern relative method list (12-byte entries, 0x8000000c) for ChainedAuthService:
    # entry 0: name -> __objc_selrefs[0] (indirect selector "verifyToken:")
    # entry 1: name -> direct cstring "refreshSession"
    rel_ml_va = _DATA_VA + (((data_cursor + 7) & ~7) - _DATA_FILEOFF)
    e0_va = rel_ml_va + 8
    e1_va = rel_ml_va + 20
    rel_ml_blob = struct.pack(
        "<IIiiiiii",
        0x8000000C,  # METHOD_LIST_IS_SMALL | 12
        2,
        selrefs_va - e0_va,
        mtype_bool_va - (e0_va + 4),
        imp_verify_va - (e0_va + 8),
        sel_direct_va - e1_va,
        mtype_void_va - (e1_va + 4),
        imp_direct_va - (e1_va + 8),
    )
    rel_ml_va, _ = alloc_data(rel_ml_blob, 8)

    # Classic 24-byte method lists for VaultController (instance + class)
    classic_inst_ml_va, _ = alloc_data(
        struct.pack("<IIQQQ", 24, 1, sel_unlock_va, mtype_bool_va, imp_unlock_va),
        8,
    )
    classic_cls_ml_va, _ = alloc_data(
        struct.pack("<IIQQQ", 24, 1, sel_shared_va, mtype_id_va, imp_shared_va),
        8,
    )

    # Properties & Ivars for VaultController
    prop_list_va, _ = alloc_data(
        struct.pack("<IIQQ", 16, 1, prop_key_va, prop_attr_va),
        8,
    )
    ivar_offset_slot_va, _ = alloc_data(struct.pack("<I", 8), 4)
    ivar_list_va, _ = alloc_data(
        struct.pack("<IIQQQII", 32, 1, ivar_offset_slot_va, ivar_key_va, ivar_type_va, 3, 8),
        8,
    )

    # BaseController objc_class_t + class_ro_t
    base_ro_va, _ = alloc_data(
        struct.pack("<IIIIQQQQQQQ", 0, 8, 8, 0, 0, cname_base_va, 0, 0, 0, 0, 0),
        8,
    )
    base_cls_va, _ = alloc_data(struct.pack("<QQQQQ", 0, 0, 0, 0, base_ro_va), 8)

    # VaultController metaclass + class_ro_t + objc_class_t
    vault_meta_ro_va, _ = alloc_data(
        struct.pack("<IIIIQQQQQQQ", 1, 40, 40, 0, 0, cname_vault_va, classic_cls_ml_va, 0, 0, 0, 0),
        8,
    )
    vault_meta_va, _ = alloc_data(struct.pack("<QQQQQ", 0, 0, 0, 0, vault_meta_ro_va), 8)
    vault_ro_va, _ = alloc_data(
        struct.pack(
            "<IIIIQQQQQQQ",
            0,
            8,
            16,
            0,
            0,
            cname_vault_va,
            classic_inst_ml_va,
            0,
            ivar_list_va,
            0,
            prop_list_va,
        ),
        8,
    )
    vault_cls_va, _ = alloc_data(
        struct.pack("<QQQQQ", vault_meta_va, base_cls_va, 0, 0, vault_ro_va),
        8,
    )

    # ChainedAuthService class_ro_t + objc_class_t using arm64e auth-tagged pointers!
    auth_ro_va, _ = alloc_data(
        struct.pack(
            "<IIIIQQQQQQQ",
            0,
            8,
            8,
            0,
            0,
            (0x800D_6AE1_0000_0000) | (cname_auth_va - _IMAGE_BASE),
            (1 << 51) | (rel_ml_va - _IMAGE_BASE),
            0,
            0,
            0,
            0,
        ),
        8,
    )
    auth_cls_va, _ = alloc_data(
        struct.pack("<QQQQQ", 0, 0, 0, 0, auth_ro_va | 0x2),  # Swift-stable low bit set
        8,
    )

    # __objc_classlist (VaultController direct, ChainedAuthService chained-offset tagged)
    classlist_va, classlist_off = alloc_data(
        struct.pack(
            "<QQ",
            vault_cls_va,
            (1 << 51) | (auth_cls_va - _IMAGE_BASE),
        ),
        8,
    )
    classlist_size = 16

    # __cfstring (2 entries: UTF-8 + UTF-16LE)
    cfstring_va, cfstring_off = alloc_data(
        struct.pack(
            "<QQQQQQQQ",
            0,
            0x07C8,  # UTF-8 / ASCII
            cf_utf8_va,
            len(cf_utf8_bytes) - 1,
            0,
            0x07D0,  # UTF-16LE (bit 0x10 set)
            (1 << 51) | (cf_utf16_va - _IMAGE_BASE),
            len(cf_utf16_str.encode("utf-16-le")) // 2,
        ),
        8,
    )
    cfstring_size = 64

    # ------------------------------------------------------------------
    # Populate __LINKEDIT (LC_SYMTAB + LC_CODE_SIGNATURE)
    # ------------------------------------------------------------------
    sym_names = [
        "_main",
        "_$s7MyVault11AuthManagerC13validateTokenySbSSF",
        "_$s7MyVault11AuthManagerC5tokenSSvg",
    ]
    strtab = bytearray(b"\x00")
    nlists = bytearray()
    for idx, sname in enumerate(sym_names):
        strx = len(strtab)
        strtab += sname.encode("utf-8") + b"\x00"
        nlists += struct.pack("<IBBHQ", strx, 0x0F, 1, 0, imp_unlock_va + idx * 4)

    symoff = _LINKEDIT_FILEOFF
    stroff = symoff + len(nlists)
    strsize = len(strtab)
    cs_off = (stroff + strsize + 15) & ~15

    cs_blob = _build_code_signature(
        identifier="com.example.myvault",
        team_id="TEAM123456",
        flags=0x00010000,  # CS_RUNTIME (hardened runtime)
        entitlements={
            "com.apple.security.get-task-allow": True,
            "com.apple.private.security.storage": True,
            "com.apple.security.app-sandbox": False,
        },
    )

    linkedit_size = (cs_off - _LINKEDIT_FILEOFF) + len(cs_blob)
    buf.extend(b"\x00" * linkedit_size)
    buf[symoff : symoff + len(nlists)] = nlists
    buf[stroff : stroff + strsize] = strtab
    buf[cs_off : cs_off + len(cs_blob)] = cs_blob

    # ------------------------------------------------------------------
    # Assemble Load Commands & Mach-O 64 Header
    # ------------------------------------------------------------------
    text_sections = [
        _build_section_64("__text", "__TEXT", _TEXT_VA + 0x1000, 0x100, 0x1000),
    ]
    data_sections: list[bytes] = []
    if include_full_metadata:
        text_sections.extend(
            [
                _build_section_64(
                    "__objc_methname", "__TEXT", _TEXT_VA + methnames_start, methnames_size, methnames_start
                ),
                _build_section_64(
                    "__swift5_reflstr", "__TEXT", _TEXT_VA + refl_start, refl_size, refl_start
                ),
                _build_section_64(
                    "__swift5_fieldmd", "__TEXT", _TEXT_VA + fieldmd_start, fieldmd_size, fieldmd_start
                ),
                _build_section_64(
                    "__swift5_types", "__TEXT", swift5_types_va, swift5_types_size, swift5_types_off
                ),
                _build_section_64(
                    "__swift5_protos", "__TEXT", swift5_protos_va, swift5_protos_size, swift5_protos_off
                ),
            ]
        )
        data_sections.extend(
            [
                _build_section_64(
                    "__objc_selrefs", "__DATA", selrefs_va, selrefs_size, selrefs_off
                ),
                _build_section_64(
                    "__objc_classlist", "__DATA", classlist_va, classlist_size, classlist_off
                ),
                _build_section_64(
                    "__cfstring", "__DATA", cfstring_va, cfstring_size, cfstring_off
                ),
            ]
        )

    load_cmds: list[bytes] = [
        _build_segment_64("__PAGEZERO", 0, _IMAGE_BASE, 0, 0, 0, 0, []),
        _build_segment_64("__TEXT", _TEXT_VA, 0x4000, 0, 0x4000, 5, 5, text_sections),
        _build_segment_64(
            "__DATA", _DATA_VA, 0x4000, _DATA_FILEOFF, 0x4000, 3, 3, data_sections
        ),
        _build_segment_64(
            "__LINKEDIT",
            _LINKEDIT_VA,
            max(0x4000, linkedit_size),
            _LINKEDIT_FILEOFF,
            linkedit_size,
            1,
            1,
            [],
        ),
        _build_dylib_cmd(0x0C, "/System/Library/Frameworks/Foundation.framework/Foundation"),
        _build_dylib_cmd(0x80000018, "/usr/lib/libobjc.A.dylib"),
        # LC_BUILD_VERSION: macOS (1), minos 14.5.0 (0x000E0500), sdk 14.5.0
        struct.pack("<IIIIII", 0x32, 24, 1, 0x000E0500, 0x000E0500, 0),
        # LC_SYMTAB
        struct.pack("<IIIIII", 0x02, 24, symoff, len(sym_names), stroff, strsize),
        # LC_CODE_SIGNATURE
        struct.pack("<IIII", 0x1D, 16, cs_off, len(cs_blob)),
    ]

    lc_blob = b"".join(load_cmds)
    assert 32 + len(lc_blob) <= 0x1000, "Load commands overflowed synthetic header space"

    header = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,  # MH_MAGIC_64
        cputype,
        cpusubtype,
        2,  # MH_EXECUTE
        len(load_cmds),
        len(lc_blob),
        0x00200085,
        0,
    )
    buf[0:32] = header
    buf[32 : 32 + len(lc_blob)] = lc_blob
    return bytes(buf)


def _build_synthetic_fat(slices: list[tuple[int, int, bytes]]) -> bytes:
    """Wrap Mach-O slices into a big-endian 32-bit Universal Fat binary."""
    align = 14  # 16KB
    page = 1 << align
    cursor = page
    entries: list[bytes] = []
    chunks: list[tuple[int, bytes]] = []
    for ct, cst, payload in slices:
        entries.append(struct.pack(">iiIII", ct, cst, cursor, len(payload), align))
        chunks.append((cursor, payload))
        cursor = ((cursor + len(payload) + page - 1) // page) * page

    total = chunks[-1][0] + len(chunks[-1][1])
    out = bytearray(total)
    out[0:8] = struct.pack(">II", 0xCAFEBABE, len(slices))
    pos = 8
    for ent in entries:
        out[pos : pos + 20] = ent
        pos += 20
    for off, payload in chunks:
        out[off : off + len(payload)] = payload
    return bytes(out)


# ---------------------------------------------------------------------------
# Synthetic 64-bit Mach-O Tests
# ---------------------------------------------------------------------------


def test_synthetic_macho64_full_inspection(tmp_path: Path) -> None:
    bin_path = tmp_path / "synthetic_vault.macho"
    bin_path.write_bytes(_build_synthetic_macho64())

    report = inspect_macho_metadata(bin_path)
    assert isinstance(report, MachOMetadataReport)
    assert report.is_macho is True
    assert report.is_fat is False
    assert report.selected_arch == "arm64"
    assert report.available_arches == ["arm64"]
    assert report.min_os == "macOS 14.5"
    assert "/System/Library/Frameworks/Foundation.framework/Foundation" in report.dylibs
    assert "/usr/lib/libobjc.A.dylib" in report.dylibs

    # Objective-C 2.0 classes (classic + chained/relative)
    by_name = {c.name: c for c in report.objc_classes}
    assert "VaultController" in by_name
    assert "ChainedAuthService" in by_name

    vault = by_name["VaultController"]
    assert vault.superclass == "BaseController"
    assert [m.name for m in vault.instance_methods] == ["unlockVault:"]
    assert vault.instance_methods[0].types == "B24@0:8@16"
    assert vault.instance_methods[0].is_class_method is False
    assert vault.instance_methods[0].imp > _IMAGE_BASE
    assert [m.name for m in vault.class_methods] == ["sharedInstance"]
    assert vault.class_methods[0].is_class_method is True
    assert vault.properties == ["masterKey"]
    assert vault.ivars == ["_masterKey"]

    auth = by_name["ChainedAuthService"]
    assert [m.name for m in auth.instance_methods] == ["verifyToken:", "refreshSession"]
    assert auth.instance_methods[0].types == "B24@0:8@16"
    assert auth.instance_methods[1].types == "v16@0:8"

    # Selectors & CFStrings (UTF-8 + UTF-16LE)
    assert "unlockVault:" in report.objc_selectors
    assert "verifyToken:" in report.objc_selectors
    assert "https://vault.internal/api" in report.objc_cfstrings
    assert "Secret\U0001F511Unicode" in report.objc_cfstrings

    # Swift 5+ types, fields, protocols, reflection strings, demangled symbols
    swift_by_name = {t.name: t for t in report.swift_types}
    assert swift_by_name["AuthManager"].kind == "class"
    assert swift_by_name["AuthManager"].fields == ["authToken", "expiresAt"]
    assert swift_by_name["VaultConfig"].kind == "struct"
    assert swift_by_name["SessionState"].kind == "enum"
    assert swift_by_name["SessionState"].fields == ["authenticated", "denied"]
    assert swift_by_name["TokenValidating"].kind == "protocol"

    assert "authToken" in report.swift_reflection_strings
    assert "AuthManager" in report.swift_reflection_strings

    demangled_list = [entry["demangled"] for entry in report.swift_demangled_symbols]
    assert any("MyVault.AuthManager.validateToken" in d for d in demangled_list)
    assert any("MyVault.AuthManager.token.getter" in d for d in demangled_list)

    # Code Signature & Entitlements
    cs = report.code_signature
    assert cs is not None
    assert cs.signed is True
    assert cs.identifier == "com.example.myvault"
    assert cs.team_id == "TEAM123456"
    assert cs.is_adhoc is False
    assert cs.hardened_runtime is True
    assert cs.entitlements_xml is not None
    assert cs.entitlements["com.apple.security.get-task-allow"] is True
    assert cs.entitlements["com.apple.private.security.storage"] is True
    assert "com.apple.security.get-task-allow" in cs.notable_entitlements
    assert "com.apple.private.security.storage" in cs.notable_entitlements
    assert "com.apple.security.app-sandbox" not in cs.notable_entitlements
    assert any("TEAM123456" in line for line in report.summary)


def test_synthetic_universal_fat_slice_selection(tmp_path: Path) -> None:
    x86_slice = _build_synthetic_macho64(cputype=0x01000007, cpusubtype=3, include_full_metadata=False)
    arm_slice = _build_synthetic_macho64(cputype=0x0100000C, cpusubtype=0, include_full_metadata=True)
    fat_path = tmp_path / "universal_vault.macho"
    fat_path.write_bytes(_build_synthetic_fat([(0x01000007, 3, x86_slice), (0x0100000C, 0, arm_slice)]))

    default_rep = inspect_macho_metadata(fat_path)
    assert default_rep.is_macho is True
    assert default_rep.is_fat is True
    assert default_rep.available_arches == ["x86_64", "arm64"]
    assert default_rep.selected_arch == "arm64"
    assert len(default_rep.objc_classes) == 2

    x86_rep = inspect_macho_metadata(fat_path, arch="x86_64")
    assert x86_rep.is_macho is True
    assert x86_rep.is_fat is True
    assert x86_rep.selected_arch == "x86_64"
    assert x86_rep.objc_classes == []


# ---------------------------------------------------------------------------
# Swift 5+ Demangler Unit Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mangled", "expected_substrings"),
    [
        (
            "_$s7MyVault11AuthManagerC13validateTokenySbSSF",
            ["MyVault.AuthManager.validateToken", "String", "Bool"],
        ),
        (
            "$s7MyVault11AuthManagerC5tokenSSvg",
            ["MyVault.AuthManager.token.getter"],
        ),
        (
            "_$s7MyVault11AuthManagerCN",
            ["type metadata for MyVault.AuthManager"],
        ),
        (
            "_$s10Foundation13__DataStorageC5bytes6lengthACSVSg_Sitcfc",
            ["Foundation.__DataStorage.init(bytes:length:)"],
        ),
        (
            "_$s6plutil11LintCommandV3runyyKF",
            ["plutil.LintCommand.run()", "throws"],
        ),
    ],
)
def test_demangle_swift_symbol(mangled: str, expected_substrings: list[str]) -> None:
    demangled = demangle_swift_symbol(mangled)
    assert demangled is not None
    for sub in expected_substrings:
        assert sub in demangled


def test_demangle_swift_symbol_rejects_non_swift() -> None:
    assert demangle_swift_symbol("_main") is None
    assert demangle_swift_symbol("printf") is None
    assert demangle_swift_symbol("") is None
    assert demangle_swift_symbol("_Z3foov") is None


# ---------------------------------------------------------------------------
# Non-Mach-O Graceful Fallback Tests
# ---------------------------------------------------------------------------


def test_non_macho_files_graceful_fallback(tmp_path: Path) -> None:
    # ELF binary
    elf = tmp_path / "sample.elf"
    elf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 64)
    rep_elf = inspect_macho_metadata(elf)
    assert rep_elf.is_macho is False
    assert rep_elf.summary

    # PE binary
    pe = tmp_path / "sample.exe"
    pe.write_bytes(b"MZ" + b"\x00" * 128)
    rep_pe = inspect_macho_metadata(pe)
    assert rep_pe.is_macho is False

    # Java .class file (shares 0xCAFEBABE magic with Fat Mach-O!)
    java_cls = tmp_path / "Hello.class"
    java_cls.write_bytes(struct.pack(">IHH", 0xCAFEBABE, 0, 61) + b"\x00" * 64)
    rep_java = inspect_macho_metadata(java_cls)
    assert rep_java.is_macho is False

    # Too short / nonexistent
    tiny = tmp_path / "tiny.bin"
    tiny.write_bytes(b"abc")
    assert inspect_macho_metadata(tiny).is_macho is False
    assert inspect_macho_metadata(tmp_path / "does_not_exist.bin").is_macho is False


# ---------------------------------------------------------------------------
# Real Host macOS Binary Integration Test
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "darwin", reason="Requires macOS host binaries")
def test_real_macos_system_binaries() -> None:
    # /usr/bin/codesign: signed Apple binary with ObjC, Swift, dylibs, and private entitlement
    candidates = [Path("/usr/bin/codesign"), Path("/usr/bin/plutil"), Path("/bin/ls")]
    target = next((p for p in candidates if p.is_file()), None)
    assert target is not None, "No standard macOS system binary found"

    report = inspect_macho_metadata(target)
    assert report.is_macho is True
    assert report.selected_arch in ("arm64", "arm64e", "x86_64", "x86_64h")
    assert len(report.dylibs) > 0
    assert report.code_signature is not None
    assert report.code_signature.signed is True
    assert report.code_signature.identifier is not None

    if target == Path("/usr/bin/codesign"):
        assert report.code_signature.identifier == "com.apple.security.codesign"
        assert len(report.code_signature.entitlements) > 0
        assert len(report.objc_classes) > 0 or len(report.objc_cfstrings) > 0
