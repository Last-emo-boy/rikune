"""Pure-Python macOS / iOS Mach-O Objective-C 2.0, Swift 5+, and Code-Signature Inspector.

Zero external binary-parsing dependencies: parses 64-bit Mach-O and Universal Fat
binaries using stdlib ``struct`` and ``plistlib`` only, with full support for:
- Universal Fat (32-bit and 64-bit) slice discovery and architecture selection
- dyld4 chained fixups (arm64e / x86_64 rebase & external bind decoding) and PAC unmasking
- Objective-C 2.0 classes, metaclasses, classic & relative method lists, properties,
  ivars, selectors, and UTF-8 / UTF-16LE ``__cfstring`` literals
- Swift 5+ type & field descriptors (``__swift5_types``, ``__swift5_protos``,
  ``__swift5_fieldmd``), reflection strings, and pure-Python ``$s`` symbol demangling
- ``LC_CODE_SIGNATURE`` ``CodeDirectory`` flags/identifier/team_id and XML entitlements
"""

from __future__ import annotations

import plistlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Mach-O & Code-Signature Constants
# ---------------------------------------------------------------------------

_FAT_MAGIC_BE = 0xCAFEBABE
_FAT_CIGAM_LE = 0xBEBAFECA
_FAT_MAGIC_64_BE = 0xCAFEBABF
_FAT_CIGAM_64_LE = 0xBFBAFECA

_MH_MAGIC_64_BE = 0xFEEDFACF
_MH_MAGIC_64_LE = 0xCFFAEDFE
_MH_MAGIC_32_BE = 0xFEEDFACE
_MH_MAGIC_32_LE = 0xCEFAEDFE

_CPU_TYPE_X86 = 7
_CPU_TYPE_X86_64 = 0x01000007
_CPU_TYPE_ARM = 12
_CPU_TYPE_ARM64 = 0x0100000C
_CPU_TYPE_ARM64_32 = 0x0200000C
_CPU_TYPE_POWERPC = 18
_CPU_TYPE_POWERPC64 = 0x01000012

_LC_SYMTAB = 0x00000002
_LC_LOAD_DYLIB = 0x0000000C
_LC_LOAD_WEAK_DYLIB = 0x80000018
_LC_SEGMENT_64 = 0x00000019
_LC_CODE_SIGNATURE = 0x0000001D
_LC_REEXPORT_DYLIB = 0x8000001F
_LC_LAZY_LOAD_DYLIB = 0x00000020
_LC_LOAD_UPWARD_DYLIB = 0x80000023
_LC_VERSION_MIN_MACOSX = 0x00000024
_LC_VERSION_MIN_IPHONEOS = 0x00000025
_LC_VERSION_MIN_TVOS = 0x0000002F
_LC_VERSION_MIN_WATCHOS = 0x00000030
_LC_BUILD_VERSION = 0x00000032
_LC_DYLD_CHAINED_FIXUPS = 0x80000034

_DYLIB_LOAD_CMDS = frozenset(
    {
        _LC_LOAD_DYLIB,
        _LC_LOAD_WEAK_DYLIB,
        _LC_REEXPORT_DYLIB,
        _LC_LAZY_LOAD_DYLIB,
        _LC_LOAD_UPWARD_DYLIB,
    }
)

_BUILD_PLATFORMS: dict[int, str] = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    5: "bridgeOS",
    6: "MacCatalyst",
    7: "iOSSimulator",
    8: "tvOSSimulator",
    9: "watchOSSimulator",
    10: "DriverKit",
    11: "visionOS",
    12: "visionOSSimulator",
}

_VERSION_MIN_PLATFORMS: dict[int, str] = {
    _LC_VERSION_MIN_MACOSX: "macOS",
    _LC_VERSION_MIN_IPHONEOS: "iOS",
    _LC_VERSION_MIN_TVOS: "tvOS",
    _LC_VERSION_MIN_WATCHOS: "watchOS",
}

# dyld_chained_fixups pointer formats
_DYLD_CHAINED_PTR_ARM64E = 1
_DYLD_CHAINED_PTR_64 = 2
_DYLD_CHAINED_PTR_64_OFFSET = 6
_DYLD_CHAINED_PTR_ARM64E_KERNEL = 7
_DYLD_CHAINED_PTR_ARM64E_USERLAND = 9
_DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 12

_ARM64E_CHAINED_FORMATS = frozenset(
    {
        _DYLD_CHAINED_PTR_ARM64E,
        _DYLD_CHAINED_PTR_ARM64E_KERNEL,
        _DYLD_CHAINED_PTR_ARM64E_USERLAND,
        _DYLD_CHAINED_PTR_ARM64E_USERLAND24,
    }
)

# dyld_chained_import formats
_DYLD_CHAINED_IMPORT = 1
_DYLD_CHAINED_IMPORT_ADDEND = 2
_DYLD_CHAINED_IMPORT_ADDEND64 = 3

# Code Signature constants (big-endian)
_CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
_CSMAGIC_CODEDIRECTORY = 0xFADE0C02
_CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171

_CSSLOT_CODEDIRECTORY = 0x0
_CSSLOT_ENTITLEMENTS = 0x5
_CSSLOT_ALTERNATE_CD_MIN = 0x1000
_CSSLOT_ALTERNATE_CD_MAX = 0x1004

_CS_ADHOC = 0x00000002
_CS_RUNTIME = 0x00010000

# Objective-C 2.0 flags
_METHOD_LIST_IS_SMALL = 0x80000000
_METHOD_LIST_IS_DIRECT_SELECTOR = 0x40000000
_CFSTRING_IS_UNICODE = 0x00000010

# Swift 5 ContextDescriptorKind (flags & 0x1F)
_SWIFT_KIND_MAP: dict[int, str] = {
    3: "protocol",
    16: "class",
    17: "struct",
    18: "enum",
}

# Notable entitlements substrings / prefixes
_NOTABLE_ENTITLEMENT_TOKENS: tuple[str, ...] = (
    "get-task-allow",
    "disable-library-validation",
    "allow-unsigned-executable-memory",
    "allow-jit",
    "allow-dyld-environment-variables",
    "disable-executable-page-protection",
    "keychain-access-groups",
    "app-sandbox",
    "task_for_pid",
    "cs.debugger",
    "com.apple.security.hardened-process",
)

# Caps for bounded extraction
_MAX_SELECTORS = 256
_MAX_SWIFT_TYPES = 500
_MAX_SWIFT_REFLSTR = 512
_MAX_SWIFT_SYMBOLS = 200
_MAX_METHOD_COUNT = 8192
_MAX_IVAR_COUNT = 4096
_MAX_PROP_COUNT = 4096
_MAX_FIELD_COUNT = 4096
_MAX_CSTR_LEN = 512

_DEFAULT_ARCH_PREFERENCE: tuple[str, ...] = ("arm64", "arm64e", "x86_64", "x86_64h")

# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class ObjCMethodInfo(BaseModel):
    """Single Objective-C 2.0 instance or class method entry."""

    name: str
    types: str = ""
    imp: int = 0
    imp_hex: str = "0x0"
    is_class_method: bool = False


class ObjCClassInfo(BaseModel):
    """Recovered Objective-C 2.0 class definition."""

    name: str
    address: int
    address_hex: str
    superclass: str | None = None
    instance_methods: list[ObjCMethodInfo] = Field(default_factory=list)
    class_methods: list[ObjCMethodInfo] = Field(default_factory=list)
    properties: list[str] = Field(default_factory=list)
    ivars: list[str] = Field(default_factory=list)


class SwiftTypeInfo(BaseModel):
    """Recovered Swift 5+ nominal type or protocol descriptor."""

    kind: str
    name: str
    address: int
    address_hex: str
    fields: list[str] = Field(default_factory=list)


class CodeSignatureInfo(BaseModel):
    """Parsed Mach-O LC_CODE_SIGNATURE CodeDirectory and entitlements."""

    signed: bool = False
    identifier: str | None = None
    team_id: str | None = None
    flags: int = 0
    is_adhoc: bool = False
    hardened_runtime: bool = False
    entitlements_xml: str | None = None
    entitlements: dict[str, Any] = Field(default_factory=dict)
    notable_entitlements: list[str] = Field(default_factory=list)


class MachOMetadataReport(BaseModel):
    """Complete Mach-O Objective-C 2.0, Swift 5+, and code-signature inspection report."""

    is_macho: bool
    is_fat: bool = False
    selected_arch: str = "unknown"
    available_arches: list[str] = Field(default_factory=list)
    min_os: str | None = None
    dylibs: list[str] = Field(default_factory=list)
    objc_classes: list[ObjCClassInfo] = Field(default_factory=list)
    objc_selectors: list[str] = Field(default_factory=list)
    objc_cfstrings: list[str] = Field(default_factory=list)
    swift_types: list[SwiftTypeInfo] = Field(default_factory=list)
    swift_reflection_strings: list[str] = Field(default_factory=list)
    swift_demangled_symbols: list[dict[str, str]] = Field(default_factory=list)
    code_signature: CodeSignatureInfo | None = None
    summary: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Internal Mach-O Mapping Structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _FatSlice:
    arch: str
    cputype: int
    cpusubtype: int
    offset: int
    size: int


@dataclass(frozen=True)
class _SegmentInfo:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int


@dataclass(frozen=True)
class _SectionInfo:
    segname: str
    sectname: str
    addr: int
    size: int
    offset: int
    flags: int


class _MachOMapper:
    """Virtual-address to file-offset mapper with chained-fixup & PAC pointer resolution."""

    def __init__(
        self,
        data: bytes,
        endian: str,
        segments: list[_SegmentInfo],
        sections: list[_SectionInfo],
        chained_pointer_formats: list[int],
        chained_imports: list[str],
    ) -> None:
        self.data = data
        self.endian = endian
        self.file_len = len(data)
        self.file_segments: list[_SegmentInfo] = [s for s in segments if s.filesize > 0]
        self.sections = sections
        self.sections_by_name: dict[str, list[_SectionInfo]] = {}
        for sec in sections:
            self.sections_by_name.setdefault(sec.sectname, []).append(sec)

        text_seg = next((s for s in self.file_segments if s.name == "__TEXT"), None)
        if text_seg is not None:
            self.image_base = text_seg.vmaddr
        elif self.file_segments:
            self.image_base = min(s.vmaddr for s in self.file_segments)
        else:
            self.image_base = 0x100000000

        self.chained_pointer_formats = chained_pointer_formats
        self.chained_imports = chained_imports
        self.primary_chained_format: int | None = (
            chained_pointer_formats[0] if chained_pointer_formats else None
        )
        self._selrefs_ranges: list[tuple[int, int]] = [
            (s.addr, s.addr + s.size)
            for s in self.sections_by_name.get("__objc_selrefs", [])
            if s.size > 0
        ]

    def va_to_offset(self, va: int) -> int | None:
        for seg in self.file_segments:
            if seg.vmaddr <= va < seg.vmaddr + seg.filesize:
                off = seg.fileoff + (va - seg.vmaddr)
                if 0 <= off < self.file_len:
                    return off
        return None

    def contains(self, va: int) -> bool:
        return self.va_to_offset(va) is not None

    def in_selrefs(self, va: int) -> bool:
        return any(lo <= va < hi for lo, hi in self._selrefs_ranges)

    def read_bytes(self, va: int, size: int) -> bytes | None:
        if size <= 0:
            return b""
        off = self.va_to_offset(va)
        if off is None or off + size > self.file_len:
            return None
        return self.data[off : off + size]

    def read_u32(self, va: int) -> int | None:
        raw = self.read_bytes(va, 4)
        if raw is None:
            return None
        return int(struct.unpack(self.endian + "I", raw)[0])

    def read_u64(self, va: int) -> int | None:
        raw = self.read_bytes(va, 8)
        if raw is None:
            return None
        return int(struct.unpack(self.endian + "Q", raw)[0])

    def read_cstring(self, va: int, max_len: int = _MAX_CSTR_LEN) -> str | None:
        off = self.va_to_offset(va)
        if off is None:
            return None
        end = self.data.find(b"\x00", off, min(self.file_len, off + max_len))
        if end == -1 or end == off:
            return None
        raw = self.data[off:end]
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
        return text

    def read_cstring_offset(self, off: int, max_len: int = _MAX_CSTR_LEN) -> str | None:
        if off < 0 or off >= self.file_len:
            return None
        end = self.data.find(b"\x00", off, min(self.file_len, off + max_len))
        if end == -1 or end == off:
            return None
        return self.data[off:end].decode("utf-8", errors="replace")

    def resolve_bind_symbol(self, raw_val: int) -> str | None:
        """If raw_val is a dyld4 chained-fixup bind pointer, return its imported symbol name."""
        if raw_val == 0 or not self.chained_imports or self.primary_chained_format is None:
            return None
        fmt = self.primary_chained_format
        ordinal: int | None = None
        if fmt in _ARM64E_CHAINED_FORMATS:
            is_bind = (raw_val >> 62) & 1
            if not is_bind:
                return None
            if fmt == _DYLD_CHAINED_PTR_ARM64E_USERLAND24:
                ordinal = raw_val & 0xFFFFFF
            else:
                ordinal = raw_val & 0xFFFF
        elif fmt in (_DYLD_CHAINED_PTR_64, _DYLD_CHAINED_PTR_64_OFFSET):
            is_bind = (raw_val >> 63) & 1
            if not is_bind:
                return None
            ordinal = raw_val & 0xFFFFFF
        if ordinal is not None and 0 <= ordinal < len(self.chained_imports):
            return self.chained_imports[ordinal]
        return None

    def resolve_ptr(self, raw_val: int) -> int | None:
        """Resolve a 64-bit pointer, unmasking PAC / dyld4 chained-fixup rebase tags."""
        if raw_val == 0:
            return None
        # 1) Direct VA match in any file-backed segment
        if self.contains(raw_val):
            return raw_val

        # 2) Known chained-fixup format decode (distinguishes bind vs rebase accurately)
        fmt = self.primary_chained_format
        if fmt is not None:
            if fmt in _ARM64E_CHAINED_FORMATS:
                is_auth = (raw_val >> 63) & 1
                is_bind = (raw_val >> 62) & 1
                if is_bind:
                    return None
                if is_auth:
                    cand = self.image_base + (raw_val & 0xFFFFFFFF)
                    if self.contains(cand):
                        return cand
                else:
                    target43 = raw_val & 0x7FFFFFFFFFF
                    if fmt == _DYLD_CHAINED_PTR_ARM64E and self.contains(target43):
                        return target43
                    cand = self.image_base + target43
                    if self.contains(cand):
                        return cand
            elif fmt in (_DYLD_CHAINED_PTR_64, _DYLD_CHAINED_PTR_64_OFFSET):
                is_bind = (raw_val >> 63) & 1
                if is_bind:
                    return None
                target36 = raw_val & 0xFFFFFFFFF
                if fmt == _DYLD_CHAINED_PTR_64 and self.contains(target36):
                    return target36
                cand = self.image_base + target36
                if self.contains(cand):
                    return cand

        # 3) Generic PAC / chained-fixup fallback when LC_DYLD_CHAINED_FIXUPS is absent
        masked36 = raw_val & 0x0000_000F_FFFF_FFFF
        if masked36 != 0:
            if self.contains(masked36):
                return masked36
            cand36 = self.image_base + masked36
            if self.contains(cand36):
                return cand36

        masked32 = raw_val & 0xFFFF_FFFF
        if masked32 != 0:
            cand32 = self.image_base + masked32
            if self.contains(cand32):
                return cand32

        masked43 = raw_val & 0x0000_07FF_FFFF_FFFF
        if masked43 != 0 and masked43 != masked36:
            cand43 = self.image_base + masked43
            if self.contains(cand43):
                return cand43

        return None


def _resolve_ptr(raw_val: int, vm_mapper: _MachOMapper) -> int | None:
    """Module-level pointer resolution helper delegating to the VM mapper."""
    return vm_mapper.resolve_ptr(raw_val)


# ---------------------------------------------------------------------------
# Architecture & Version Helpers
# ---------------------------------------------------------------------------


def _arch_name(cputype: int, cpusubtype: int) -> str:
    subtype_lo = cpusubtype & 0x00FFFFFF
    if cputype == _CPU_TYPE_ARM64:
        # subtype 2 is CPU_SUBTYPE_ARM64E; bit 31 indicates ptrauth ABI (e.g. arm64e.x1)
        if subtype_lo == 2 or (cpusubtype & 0x80000000) != 0:
            return "arm64e"
        return "arm64"
    if cputype == _CPU_TYPE_X86_64:
        return "x86_64h" if subtype_lo == 8 else "x86_64"
    if cputype == _CPU_TYPE_X86:
        return "i386"
    if cputype == _CPU_TYPE_ARM:
        return "arm"
    if cputype == _CPU_TYPE_ARM64_32:
        return "arm64_32"
    if cputype == _CPU_TYPE_POWERPC:
        return "ppc"
    if cputype == _CPU_TYPE_POWERPC64:
        return "ppc64"
    return f"cpu_{cputype:#x}"


def _format_packed_version(ver: int) -> str:
    major = (ver >> 16) & 0xFFFF
    minor = (ver >> 8) & 0xFF
    patch = ver & 0xFF
    if patch:
        return f"{major}.{minor}.{patch}"
    return f"{major}.{minor}"


def _is_valid_macho_magic(buf: bytes) -> bool:
    if len(buf) < 4:
        return False
    m = struct.unpack(">I", buf[:4])[0]
    return m in (_MH_MAGIC_64_BE, _MH_MAGIC_64_LE, _MH_MAGIC_32_BE, _MH_MAGIC_32_LE)


def _is_printable_ascii(text: str) -> bool:
    return bool(text) and all(0x20 <= ord(ch) <= 0x7E for ch in text)


def _clean_cstr(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    return raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Universal Fat & Slice Selection
# ---------------------------------------------------------------------------


def _parse_fat_slices(data: bytes) -> list[_FatSlice] | None:
    """Return Fat slices if ``data`` is a valid Mach-O Universal binary, else None."""
    if len(data) < 8:
        return None
    magic_be = struct.unpack(">I", data[:4])[0]
    if magic_be == _FAT_MAGIC_BE:
        endian, is_64 = ">", False
    elif magic_be == _FAT_CIGAM_LE:
        endian, is_64 = "<", False
    elif magic_be == _FAT_MAGIC_64_BE:
        endian, is_64 = ">", True
    elif magic_be == _FAT_CIGAM_64_LE:
        endian, is_64 = "<", True
    else:
        return None

    nfat = struct.unpack(endian + "I", data[4:8])[0]
    # Guard against Java .class files (which also begin with 0xCAFEBABE and have major >= 45)
    if nfat == 0 or nfat > 32:
        return None

    entry_size = 32 if is_64 else 20
    if 8 + nfat * entry_size > len(data):
        return None

    slices: list[_FatSlice] = []
    valid_slice_found = False
    for i in range(nfat):
        base = 8 + i * entry_size
        if is_64:
            cputype, cpusubtype, offset, size, _align, _res = struct.unpack(
                endian + "iiQQII", data[base : base + 32]
            )
        else:
            cputype, cpusubtype, offset, size, _align = struct.unpack(
                endian + "iiIII", data[base : base + 20]
            )
        if offset + size > len(data) or size < 28:
            return None
        if _is_valid_macho_magic(data[offset : offset + 4]):
            valid_slice_found = True
        slices.append(
            _FatSlice(
                arch=_arch_name(cputype, cpusubtype),
                cputype=cputype,
                cpusubtype=cpusubtype,
                offset=offset,
                size=size,
            )
        )

    return slices if valid_slice_found else None


def _select_fat_slice(slices: list[_FatSlice], arch: str | None) -> _FatSlice:
    if arch:
        req = arch.strip().lower()
        for sl in slices:
            if sl.arch.lower() == req:
                return sl
        # Soft match: arm64 <-> arm64e or x86_64 <-> x86_64h
        for sl in slices:
            if sl.arch.lower().startswith(req) or req.startswith(sl.arch.lower()):
                return sl

    for preferred in _DEFAULT_ARCH_PREFERENCE:
        for sl in slices:
            if sl.arch == preferred:
                # Prefer canonical arm64e (subtype 2) over newer variant subtypes when both exist
                if preferred == "arm64e" and (sl.cpusubtype & 0x00FFFFFF) != 2:
                    continue
                return sl
    for preferred in _DEFAULT_ARCH_PREFERENCE:
        for sl in slices:
            if sl.arch == preferred:
                return sl
    return slices[0]


# ---------------------------------------------------------------------------
# LC_DYLD_CHAINED_FIXUPS Parser
# ---------------------------------------------------------------------------


def _parse_chained_fixups(
    slice_data: bytes, endian: str, dataoff: int, datasize: int
) -> tuple[list[int], list[str]]:
    """Extract segment pointer formats and import symbol names from LC_DYLD_CHAINED_FIXUPS."""
    pointer_formats: list[int] = []
    imports: list[str] = []

    if dataoff == 0 or datasize < 28 or dataoff + datasize > len(slice_data):
        return pointer_formats, imports

    (
        _fixups_version,
        starts_offset,
        imports_offset,
        symbols_offset,
        imports_count,
        imports_format,
        symbols_format,
    ) = struct.unpack(endian + "IIIIIII", slice_data[dataoff : dataoff + 28])

    # Parse dyld_chained_starts_in_image -> pointer_format per segment
    starts_base = dataoff + starts_offset
    if starts_offset > 0 and starts_base + 4 <= dataoff + datasize:
        seg_count = struct.unpack(endian + "I", slice_data[starts_base : starts_base + 4])[0]
        if seg_count <= 64 and starts_base + 4 + seg_count * 4 <= dataoff + datasize:
            for idx in range(seg_count):
                seg_rel = struct.unpack(
                    endian + "I",
                    slice_data[starts_base + 4 + idx * 4 : starts_base + 8 + idx * 4],
                )[0]
                if seg_rel == 0:
                    continue
                seg_off = starts_base + seg_rel
                if seg_off + 16 <= dataoff + datasize:
                    _sz, _page_sz, ptr_fmt, _seg_vm_off = struct.unpack(
                        endian + "IHHQ", slice_data[seg_off : seg_off + 16]
                    )
                    if ptr_fmt != 0 and ptr_fmt not in pointer_formats:
                        pointer_formats.append(ptr_fmt)

    # Parse uncompressed imports table (symbols_format == 0)
    if symbols_format == 0 and 0 < imports_count <= 200_000:
        imp_base = dataoff + imports_offset
        sym_base = dataoff + symbols_offset
        blob_end = dataoff + datasize
        for idx in range(imports_count):
            name_off = -1
            if imports_format == _DYLD_CHAINED_IMPORT:
                pos = imp_base + idx * 4
                if pos + 4 > blob_end:
                    break
                val = struct.unpack(endian + "I", slice_data[pos : pos + 4])[0]
                name_off = (val >> 9) & 0x7FFFFF
            elif imports_format == _DYLD_CHAINED_IMPORT_ADDEND:
                pos = imp_base + idx * 8
                if pos + 8 > blob_end:
                    break
                val = struct.unpack(endian + "I", slice_data[pos : pos + 4])[0]
                name_off = (val >> 9) & 0x7FFFFF
            elif imports_format == _DYLD_CHAINED_IMPORT_ADDEND64:
                pos = imp_base + idx * 16
                if pos + 16 > blob_end:
                    break
                val = struct.unpack(endian + "Q", slice_data[pos : pos + 8])[0]
                name_off = (val >> 32) & 0xFFFFFFFF
            else:
                break

            sym_pos = sym_base + name_off
            if sym_pos < blob_end:
                end = slice_data.find(b"\x00", sym_pos, min(blob_end, sym_pos + _MAX_CSTR_LEN))
                if end != -1:
                    imports.append(slice_data[sym_pos:end].decode("utf-8", errors="replace"))
                else:
                    imports.append("")
            else:
                imports.append("")

    return pointer_formats, imports


# ---------------------------------------------------------------------------
# Objective-C 2.0 Recovery
# ---------------------------------------------------------------------------


def _parse_objc_method_list(
    mapper: _MachOMapper,
    list_va: int,
    *,
    is_class_method: bool = False,
) -> list[ObjCMethodInfo]:
    hdr = mapper.read_bytes(list_va, 8)
    if hdr is None:
        return []
    entsize_and_flags, count = struct.unpack(mapper.endian + "II", hdr)
    if count == 0 or count > _MAX_METHOD_COUNT:
        return []

    is_relative = bool(entsize_and_flags & _METHOD_LIST_IS_SMALL)
    is_direct_sel = bool(entsize_and_flags & _METHOD_LIST_IS_DIRECT_SELECTOR)
    entsize = entsize_and_flags & 0xFFFF

    methods: list[ObjCMethodInfo] = []
    if is_relative:
        if entsize < 12:
            return []
        for idx in range(count):
            entry_va = list_va + 8 + idx * entsize
            raw = mapper.read_bytes(entry_va, 12)
            if raw is None:
                break
            name_rel, types_rel, imp_rel = struct.unpack(mapper.endian + "iii", raw)

            name_target = entry_va + name_rel
            sel_name: str | None = None
            if is_direct_sel:
                sel_name = mapper.read_cstring(name_target)
            elif mapper.in_selrefs(name_target):
                sel_ptr_raw = mapper.read_u64(name_target)
                if sel_ptr_raw is not None:
                    sel_va = mapper.resolve_ptr(sel_ptr_raw)
                    if sel_va is not None:
                        sel_name = mapper.read_cstring(sel_va)
            else:
                # Try indirect pointer first if it resolves to a printable string, else direct cstring
                sel_ptr_raw = mapper.read_u64(name_target)
                if sel_ptr_raw is not None:
                    sel_va = mapper.resolve_ptr(sel_ptr_raw)
                    if sel_va is not None:
                        cand = mapper.read_cstring(sel_va)
                        if cand and _is_printable_ascii(cand):
                            sel_name = cand
                if sel_name is None:
                    sel_name = mapper.read_cstring(name_target)

            if not sel_name:
                continue

            types_str = ""
            if types_rel != 0:
                t_val = mapper.read_cstring((entry_va + 4) + types_rel)
                if t_val:
                    types_str = t_val

            imp_va = ((entry_va + 8) + imp_rel) if imp_rel != 0 else 0
            if imp_va < 0:
                imp_va = 0

            methods.append(
                ObjCMethodInfo(
                    name=sel_name,
                    types=types_str,
                    imp=imp_va,
                    imp_hex=hex(imp_va),
                    is_class_method=is_class_method,
                )
            )
    else:
        if entsize < 24:
            return []
        for idx in range(count):
            entry_va = list_va + 8 + idx * entsize
            raw = mapper.read_bytes(entry_va, 24)
            if raw is None:
                break
            name_raw, types_raw, imp_raw = struct.unpack(mapper.endian + "QQQ", raw)

            name_va = mapper.resolve_ptr(name_raw)
            sel_name = mapper.read_cstring(name_va) if name_va is not None else None
            if not sel_name:
                continue

            types_str = ""
            types_va = mapper.resolve_ptr(types_raw)
            if types_va is not None:
                t_val = mapper.read_cstring(types_va)
                if t_val:
                    types_str = t_val

            imp_va = mapper.resolve_ptr(imp_raw) or 0
            methods.append(
                ObjCMethodInfo(
                    name=sel_name,
                    types=types_str,
                    imp=imp_va,
                    imp_hex=hex(imp_va),
                    is_class_method=is_class_method,
                )
            )

    return methods


def _parse_objc_properties(mapper: _MachOMapper, list_va: int) -> list[str]:
    hdr = mapper.read_bytes(list_va, 8)
    if hdr is None:
        return []
    entsize, count = struct.unpack(mapper.endian + "II", hdr)
    if entsize < 16 or count == 0 or count > _MAX_PROP_COUNT:
        return []

    props: list[str] = []
    for idx in range(count):
        entry_va = list_va + 8 + idx * entsize
        raw = mapper.read_bytes(entry_va, 16)
        if raw is None:
            break
        name_raw, _attrs_raw = struct.unpack(mapper.endian + "QQ", raw)
        name_va = mapper.resolve_ptr(name_raw)
        if name_va is not None:
            pname = mapper.read_cstring(name_va)
            if pname:
                props.append(pname)
    return props


def _parse_objc_ivars(mapper: _MachOMapper, list_va: int) -> list[str]:
    hdr = mapper.read_bytes(list_va, 8)
    if hdr is None:
        return []
    entsize, count = struct.unpack(mapper.endian + "II", hdr)
    if entsize < 32 or count == 0 or count > _MAX_IVAR_COUNT:
        return []

    ivars: list[str] = []
    for idx in range(count):
        entry_va = list_va + 8 + idx * entsize
        raw = mapper.read_bytes(entry_va, 32)
        if raw is None:
            break
        _offset_ptr, name_raw, _type_raw, _align, _size = struct.unpack(
            mapper.endian + "QQQII", raw
        )
        name_va = mapper.resolve_ptr(name_raw)
        if name_va is not None:
            iname = mapper.read_cstring(name_va)
            if iname:
                ivars.append(iname)
    return ivars


def _read_objc_class_ro(mapper: _MachOMapper, cls_va: int) -> tuple[int, int, int] | None:
    """Read (isa_raw, superclass_raw, class_ro_va) from an objc_class_t."""
    raw = mapper.read_bytes(cls_va, 40)
    if raw is None:
        return None
    isa_raw, super_raw, _cache, _vtable, data_raw = struct.unpack(mapper.endian + "QQQQQ", raw)
    # Swift classes set bits 0..2 on data_raw; resolve both masked and post-masked
    ro_va = mapper.resolve_ptr(data_raw & ~0x7)
    if ro_va is None:
        resolved = mapper.resolve_ptr(data_raw)
        if resolved is not None:
            ro_va = resolved & ~0x7
    if ro_va is None or not mapper.contains(ro_va):
        return None
    return isa_raw, super_raw, ro_va


def _read_objc_class_name(mapper: _MachOMapper, cls_va: int) -> str | None:
    info = _read_objc_class_ro(mapper, cls_va)
    if info is None:
        return None
    _, _, ro_va = info
    ro_raw = mapper.read_bytes(ro_va, 32)
    if ro_raw is None:
        return None
    name_raw = struct.unpack(mapper.endian + "Q", ro_raw[24:32])[0]
    name_va = mapper.resolve_ptr(name_raw)
    if name_va is None:
        return None
    return mapper.read_cstring(name_va)


def _strip_objc_class_symbol(sym: str) -> str | None:
    s = sym.lstrip("_")
    for prefix in ("OBJC_CLASS_$_", "OBJC_METACLASS_$_"):
        if s.startswith(prefix):
            return s[len(prefix) :]
    return None


def _parse_objc_classes(mapper: _MachOMapper, max_classes: int) -> list[ObjCClassInfo]:
    class_vas: list[int] = []
    seen_vas: set[int] = set()

    for sect_name in ("__objc_classlist", "__objc_nlclslist"):
        for sec in mapper.sections_by_name.get(sect_name, []):
            count = sec.size // 8
            for idx in range(count):
                if len(class_vas) >= max_classes:
                    break
                ptr_off = sec.offset + idx * 8
                if ptr_off + 8 > mapper.file_len:
                    break
                raw_ptr = struct.unpack(
                    mapper.endian + "Q", mapper.data[ptr_off : ptr_off + 8]
                )[0]
                cls_va = mapper.resolve_ptr(raw_ptr)
                if cls_va is not None and cls_va not in seen_vas:
                    seen_vas.add(cls_va)
                    class_vas.append(cls_va)

    classes: list[ObjCClassInfo] = []
    for cls_va in class_vas:
        cls_tuple = _read_objc_class_ro(mapper, cls_va)
        if cls_tuple is None:
            continue
        isa_raw, super_raw, ro_va = cls_tuple
        ro_bytes = mapper.read_bytes(ro_va, 72)
        if ro_bytes is None:
            continue

        (
            _flags,
            _inst_start,
            _inst_size,
            _reserved,
            _ivar_layout,
            name_raw,
            base_methods_raw,
            _base_protocols_raw,
            ivars_raw,
            _weak_ivar_layout,
            base_props_raw,
        ) = struct.unpack(mapper.endian + "IIIIQQQQQQQ", ro_bytes)

        name_va = mapper.resolve_ptr(name_raw)
        cls_name = mapper.read_cstring(name_va) if name_va is not None else None
        if not cls_name:
            continue

        # Superclass: external chained-fixup bind OR internal objc_class_t
        superclass: str | None = None
        bind_sym = mapper.resolve_bind_symbol(super_raw)
        if bind_sym:
            superclass = _strip_objc_class_symbol(bind_sym) or bind_sym
        else:
            super_va = mapper.resolve_ptr(super_raw)
            if super_va is not None and super_va != cls_va:
                superclass = _read_objc_class_name(mapper, super_va)

        # Instance methods, properties, ivars
        inst_methods: list[ObjCMethodInfo] = []
        meths_va = mapper.resolve_ptr(base_methods_raw)
        if meths_va is not None:
            inst_methods = _parse_objc_method_list(mapper, meths_va, is_class_method=False)

        props: list[str] = []
        props_va = mapper.resolve_ptr(base_props_raw)
        if props_va is not None:
            props = _parse_objc_properties(mapper, props_va)

        ivars: list[str] = []
        ivars_va = mapper.resolve_ptr(ivars_raw)
        if ivars_va is not None:
            ivars = _parse_objc_ivars(mapper, ivars_va)

        # Class methods via metaclass (isa)
        class_methods: list[ObjCMethodInfo] = []
        meta_va = mapper.resolve_ptr(isa_raw)
        if meta_va is not None and meta_va != cls_va:
            meta_tuple = _read_objc_class_ro(mapper, meta_va)
            if meta_tuple is not None:
                _, _, meta_ro_va = meta_tuple
                meta_ro_bytes = mapper.read_bytes(meta_ro_va, 40)
                if meta_ro_bytes is not None:
                    meta_meths_raw = struct.unpack(mapper.endian + "Q", meta_ro_bytes[32:40])[0]
                    meta_meths_va = mapper.resolve_ptr(meta_meths_raw)
                    if meta_meths_va is not None:
                        class_methods = _parse_objc_method_list(
                            mapper, meta_meths_va, is_class_method=True
                        )

        classes.append(
            ObjCClassInfo(
                name=cls_name,
                address=cls_va,
                address_hex=hex(cls_va),
                superclass=superclass,
                instance_methods=inst_methods,
                class_methods=class_methods,
                properties=props,
                ivars=ivars,
            )
        )

    return classes


def _parse_objc_selectors(mapper: _MachOMapper, max_selectors: int = _MAX_SELECTORS) -> list[str]:
    selectors: list[str] = []
    seen: set[str] = set()

    # 1) __objc_selrefs pointers
    for sec in mapper.sections_by_name.get("__objc_selrefs", []):
        count = sec.size // 8
        for idx in range(count):
            if len(selectors) >= max_selectors:
                return selectors
            off = sec.offset + idx * 8
            if off + 8 > mapper.file_len:
                break
            raw_ptr = struct.unpack(mapper.endian + "Q", mapper.data[off : off + 8])[0]
            sel_va = mapper.resolve_ptr(raw_ptr)
            if sel_va is not None:
                sel = mapper.read_cstring(sel_va)
                if sel and _is_printable_ascii(sel) and sel not in seen:
                    seen.add(sel)
                    selectors.append(sel)

    # 2) __objc_methname NUL-separated string table
    for sec in mapper.sections_by_name.get("__objc_methname", []):
        end = min(mapper.file_len, sec.offset + sec.size)
        pos = sec.offset
        while pos < end and len(selectors) < max_selectors:
            nul = mapper.data.find(b"\x00", pos, end)
            if nul == -1:
                break
            if nul > pos:
                raw_s = mapper.data[pos:nul]
                try:
                    sel = raw_s.decode("ascii")
                except UnicodeDecodeError:
                    sel = ""
                if sel and _is_printable_ascii(sel) and sel not in seen:
                    seen.add(sel)
                    selectors.append(sel)
            pos = nul + 1

    return selectors


def _parse_cfstrings(mapper: _MachOMapper, max_cfstrings: int) -> list[str]:
    results: list[str] = []
    seen: set[str] = set()

    for sec in mapper.sections_by_name.get("__cfstring", []):
        count = sec.size // 32
        for idx in range(count):
            if len(results) >= max_cfstrings:
                return results
            off = sec.offset + idx * 32
            if off + 32 > mapper.file_len:
                break
            _isa, flags, data_ptr_raw, length = struct.unpack(
                mapper.endian + "QQQQ", mapper.data[off : off + 32]
            )
            if length == 0 or length > 65536:
                continue
            data_va = mapper.resolve_ptr(data_ptr_raw)
            if data_va is None:
                continue

            is_unicode = bool(flags & _CFSTRING_IS_UNICODE)
            byte_len = length * 2 if is_unicode else length
            raw_str = mapper.read_bytes(data_va, byte_len)
            if raw_str is None:
                continue

            if is_unicode:
                text = raw_str.decode("utf-16-le", errors="replace")
            else:
                text = raw_str.decode("utf-8", errors="replace")
            text = text.rstrip("\x00")
            if text and text not in seen:
                seen.add(text)
                results.append(text)

    return results


# ---------------------------------------------------------------------------
# Swift 5+ Metadata & Lightweight Pure-Python Demangler
# ---------------------------------------------------------------------------


def _parse_swift_fields(mapper: _MachOMapper, field_desc_va: int) -> list[str]:
    hdr = mapper.read_bytes(field_desc_va, 16)
    if hdr is None:
        return []
    _mangled_rel, _super_rel, _kind, record_size, num_fields = struct.unpack(
        mapper.endian + "iiHHI", hdr
    )
    if record_size < 12 or num_fields == 0 or num_fields > _MAX_FIELD_COUNT:
        return []

    fields: list[str] = []
    for idx in range(num_fields):
        rec_va = field_desc_va + 16 + idx * record_size
        raw = mapper.read_bytes(rec_va, 12)
        if raw is None:
            break
        _flags, _mangled_type_rel, field_name_rel = struct.unpack(mapper.endian + "Iii", raw)
        if field_name_rel == 0:
            continue
        fname = mapper.read_cstring((rec_va + 8) + field_name_rel)
        if fname:
            fields.append(fname)
    return fields


def _parse_swift_types(mapper: _MachOMapper) -> list[SwiftTypeInfo]:
    types: list[SwiftTypeInfo] = []
    seen_vas: set[int] = set()

    # __swift5_types: nominal type context descriptors (class / struct / enum)
    for sec in mapper.sections_by_name.get("__swift5_types", []):
        count = sec.size // 4
        for idx in range(count):
            if len(types) >= _MAX_SWIFT_TYPES:
                return types
            off = sec.offset + idx * 4
            if off + 4 > mapper.file_len:
                break
            entry_va = sec.addr + idx * 4
            rel = struct.unpack(mapper.endian + "i", mapper.data[off : off + 4])[0]
            if rel == 0:
                continue
            desc_va = entry_va + rel
            if desc_va in seen_vas:
                continue
            desc_raw = mapper.read_bytes(desc_va, 20)
            if desc_raw is None:
                continue

            flags, _parent_rel, name_rel, _access_rel, fields_rel = struct.unpack(
                mapper.endian + "Iiiii", desc_raw
            )
            kind = _SWIFT_KIND_MAP.get(flags & 0x1F, "other")
            name = mapper.read_cstring((desc_va + 8) + name_rel) if name_rel != 0 else None
            if not name:
                continue

            fields: list[str] = []
            if fields_rel != 0:
                field_desc_va = (desc_va + 16) + fields_rel
                fields = _parse_swift_fields(mapper, field_desc_va)

            seen_vas.add(desc_va)
            types.append(
                SwiftTypeInfo(
                    kind=kind,
                    name=name,
                    address=desc_va,
                    address_hex=hex(desc_va),
                    fields=fields,
                )
            )

    # __swift5_protos: protocol descriptors
    for sec in mapper.sections_by_name.get("__swift5_protos", []):
        count = sec.size // 4
        for idx in range(count):
            if len(types) >= _MAX_SWIFT_TYPES:
                return types
            off = sec.offset + idx * 4
            if off + 4 > mapper.file_len:
                break
            entry_va = sec.addr + idx * 4
            rel = struct.unpack(mapper.endian + "i", mapper.data[off : off + 4])[0]
            if rel == 0:
                continue
            desc_va = entry_va + rel
            if desc_va in seen_vas:
                continue
            desc_raw = mapper.read_bytes(desc_va, 12)
            if desc_raw is None:
                continue
            flags, _parent_rel, name_rel = struct.unpack(mapper.endian + "Iii", desc_raw)
            kind = _SWIFT_KIND_MAP.get(flags & 0x1F, "protocol")
            name = mapper.read_cstring((desc_va + 8) + name_rel) if name_rel != 0 else None
            if not name:
                continue
            seen_vas.add(desc_va)
            types.append(
                SwiftTypeInfo(
                    kind=kind,
                    name=name,
                    address=desc_va,
                    address_hex=hex(desc_va),
                    fields=[],
                )
            )

    return types


def _parse_swift_reflection_strings(mapper: _MachOMapper) -> list[str]:
    strings: list[str] = []
    seen: set[str] = set()

    for sec in mapper.sections_by_name.get("__swift5_reflstr", []):
        end = min(mapper.file_len, sec.offset + sec.size)
        pos = sec.offset
        while pos < end and len(strings) < _MAX_SWIFT_REFLSTR:
            nul = mapper.data.find(b"\x00", pos, end)
            if nul == -1:
                break
            if nul > pos:
                raw_s = mapper.data[pos:nul]
                try:
                    text = raw_s.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    text = ""
                if text and _is_printable_ascii(text) and text not in seen:
                    seen.add(text)
                    strings.append(text)
            pos = nul + 1

    return strings


# Swift 5+ lightweight pure-Python demangler
_SWIFT_STD_TYPES: dict[str, str] = {
    "Sb": "Bool",
    "Si": "Int",
    "Su": "UInt",
    "Sd": "Double",
    "Sf": "Float",
    "SS": "String",
    "Sa": "Array",
    "SD": "Dictionary",
    "Sg": "Optional",
    "Sp": "UnsafeMutablePointer",
    "SP": "UnsafePointer",
    "Sv": "UnsafeMutableRawPointer",
    "SV": "UnsafeRawPointer",
    "yp": "Any",
    "yXl": "AnyObject",
}

_SWIFT_NOMINAL_TAGS = frozenset({"C", "V", "O", "P", "a"})


def _read_swift_ident(s: str, pos: int) -> tuple[str | None, int]:
    """Read a length-prefixed Swift identifier `<digits><chars>` starting at ``pos``."""
    n = len(s)
    if pos >= n or not s[pos].isdigit() or s[pos] == "0":
        return None, pos
    d_end = pos
    while d_end < n and s[d_end].isdigit():
        d_end += 1
    length = int(s[pos:d_end])
    if length <= 0 or d_end + length > n:
        return None, pos
    ident = s[d_end : d_end + length]
    return ident, d_end + length


def _parse_swift_simple_types(sig: str) -> tuple[list[str], bool]:
    """Decode common Swift mangled type tokens in a function signature body."""
    types: list[str] = []
    pos = 0
    n = len(sig)
    complete = True

    while pos < n:
        ch = sig[pos]
        if ch in ("_", "t"):
            pos += 1
            continue
        if ch == "y":
            if sig[pos : pos + 3] == "yXl":
                types.append("AnyObject")
                pos += 3
            elif sig[pos : pos + 2] == "yp":
                types.append("Any")
                pos += 2
            else:
                types.append("Void")
                pos += 1
            continue
        if pos + 2 <= n and sig[pos : pos + 2] in _SWIFT_STD_TYPES:
            types.append(_SWIFT_STD_TYPES[sig[pos : pos + 2]])
            pos += 2
            continue
        if ch == "s":
            # Swift stdlib nominal type, e.g. s5Int32V
            ident, next_pos = _read_swift_ident(sig, pos + 1)
            if ident is not None:
                if next_pos < n and sig[next_pos] in _SWIFT_NOMINAL_TAGS:
                    next_pos += 1
                types.append(ident)
                pos = next_pos
                continue
        if ch.isdigit() and ch != "0":
            ident, next_pos = _read_swift_ident(sig, pos)
            if ident is not None:
                # Could be Module + Type + tag
                if next_pos < n and sig[next_pos].isdigit() and sig[next_pos] != "0":
                    ident2, next_pos2 = _read_swift_ident(sig, next_pos)
                    if ident2 is not None:
                        if next_pos2 < n and sig[next_pos2] in _SWIFT_NOMINAL_TAGS:
                            next_pos2 += 1
                        types.append(f"{ident}.{ident2}")
                        pos = next_pos2
                        continue
                if next_pos < n and sig[next_pos] in _SWIFT_NOMINAL_TAGS:
                    next_pos += 1
                types.append(ident)
                pos = next_pos
                continue
        complete = False
        break

    return types, complete


def demangle_swift_symbol(sym: str) -> str | None:
    """Lightweight pure-Python demangler for Swift 5+ ``$s`` / ``_$s`` mangled symbols.

    Examples:
        ``_$s7MyVault11AuthManagerC13validateTokenySbSSF``
        -> ``MyVault.AuthManager.validateToken(String) -> Bool``
    """
    s = sym.strip()
    for pfx in ("sym.imp.", "sym."):
        if s.startswith(pfx):
            s = s[len(pfx) :]
            break

    if s.startswith(("_$s", "_$S")):
        body = s[3:]
    elif s.startswith(("$s", "$S")):
        body = s[2:]
    else:
        return None

    if not body:
        return None

    pos = 0
    n = len(body)
    segments: list[str] = []

    # Module prefix: stdlib shortcuts or length-prefixed module name
    if body.startswith("SC"):
        segments.append("C")
        pos = 2
    elif body.startswith("So"):
        segments.append("ObjectiveC")
        pos = 2
    elif body.startswith("s") and n > 1 and body[1].isdigit():
        segments.append("Swift")
        pos = 1
    else:
        mod, pos = _read_swift_ident(body, pos)
        if mod is None:
            return None
        segments.append(mod)

    # Parse type & member identifiers
    arg_labels: list[str] = []
    seen_member = False

    while pos < n:
        ch = body[pos]
        if ch.isdigit() and ch != "0":
            ident, next_pos = _read_swift_ident(body, pos)
            if ident is None:
                break
            if next_pos < n and body[next_pos] in _SWIFT_NOMINAL_TAGS:
                segments.append(ident)
                pos = next_pos + 1
                seen_member = False
                continue
            if not seen_member:
                segments.append(ident)
                seen_member = True
                pos = next_pos
                continue
            # Additional length-prefixed identifiers after member name are parameter labels
            arg_labels.append(ident)
            pos = next_pos
            continue
        if ch == "_" and seen_member:
            arg_labels.append("_")
            pos += 1
            continue
        break

    if not segments:
        return None

    qual_name = ".".join(segments)
    rest = body[pos:]
    if not rest:
        return qual_name

    # Common Swift entity suffixes
    if rest == "N":
        return f"type metadata for {qual_name}"
    if rest == "Mn":
        return f"nominal type descriptor for {qual_name}"
    if rest == "Mf":
        return f"full type metadata for {qual_name}"
    if rest in ("Ma", "CMa"):
        return f"type metadata accessor for {qual_name}"
    if rest == "WV":
        return f"value witness table for {qual_name}"
    if rest == "WP":
        return f"protocol witness table for {qual_name}"
    if rest.endswith("fD"):
        return f"{qual_name}.__deallocating_deinit"
    if rest.endswith("fd"):
        return f"{qual_name}.deinit"
    if rest.endswith(("fC", "fc")):
        # For Swift initializers, bare identifiers after the nominal type are init parameter labels
        init_labels = list(arg_labels)
        init_segments = list(segments)
        if seen_member and len(init_segments) >= 2 and init_segments[-1] != "init":
            init_labels.insert(0, init_segments.pop())
        base_qual = ".".join(init_segments)
        if not init_segments or init_segments[-1] != "init":
            base_qual = f"{base_qual}.init"
        if init_labels:
            labels_rendered = "".join(f"{lbl}:" for lbl in init_labels)
            return f"{base_qual}({labels_rendered})"
        return f"{base_qual}()"

    # Property accessors: e.g. SSvg, Sbvs, Si_vp
    for suffix, label in (
        ("vgZ", ".getter"),
        ("vsZ", ".setter"),
        ("vMZ", ".modify"),
        ("vg", ".getter"),
        ("vs", ".setter"),
        ("vM", ".modify"),
        ("vp", ""),
        ("vP", ""),
    ):
        if rest.endswith(suffix):
            return f"{qual_name}{label}"

    # Function / method signature: y <ret> <params> [K] F[Z]
    is_func = rest.endswith(("F", "FZ"))
    if is_func:
        sig = rest[:-2] if rest.endswith("FZ") else rest[:-1]
        throws = False
        if sig.endswith("K"):
            throws = True
            sig = sig[:-1]

        throws_str = " throws" if throws else ""
        if sig.startswith("y"):
            parsed, complete = _parse_swift_simple_types(sig[1:])
            if complete and parsed:
                ret_type = parsed[0]
                param_types = parsed[1:]
                if param_types == ["Void"]:
                    param_types = []
                if arg_labels and len(arg_labels) == len(param_types):
                    params_rendered = ", ".join(
                        f"{lbl}: {ptype}" for lbl, ptype in zip(arg_labels, param_types, strict=False)
                    )
                else:
                    params_rendered = ", ".join(param_types)
                return f"{qual_name}({params_rendered}){throws_str} -> {ret_type}"
            if arg_labels:
                labels_rendered = "".join(f"{lbl}:" for lbl in arg_labels)
                return f"{qual_name}({labels_rendered}){throws_str}"
            return f"{qual_name}(...){throws_str}"
        return f"{qual_name}(...){throws_str}"

    # Fallback: return clean dotted path if we recovered >= 2 segments
    if len(segments) >= 2:
        return qual_name
    return qual_name


def _scan_swift_symtab_symbols(
    slice_data: bytes,
    endian: str,
    symoff: int,
    nsyms: int,
    stroff: int,
    strsize: int,
    chained_imports: list[str],
) -> list[dict[str, str]]:
    """Scan LC_SYMTAB (and chained imports fallback) for Swift 5 ``$s`` symbols and demangle."""
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    file_len = len(slice_data)

    if (
        symoff > 0
        and stroff > 0
        and strsize > 0
        and stroff + strsize <= file_len
        and 0 < nsyms <= 500_000
    ):
        str_end_limit = stroff + strsize
        for idx in range(nsyms):
            if len(results) >= _MAX_SWIFT_SYMBOLS:
                return results
            entry_off = symoff + idx * 16
            if entry_off + 16 > file_len:
                break
            n_strx, _n_type, _n_sect, _n_desc, n_value = struct.unpack(
                endian + "IBBHQ", slice_data[entry_off : entry_off + 16]
            )
            if n_strx == 0 or n_strx >= strsize:
                continue
            s_off = stroff + n_strx
            s_end = slice_data.find(b"\x00", s_off, min(str_end_limit, s_off + _MAX_CSTR_LEN))
            if s_end == -1 or s_end <= s_off:
                continue
            raw_bytes = slice_data[s_off:s_end]
            if b"$s" not in raw_bytes and b"$S" not in raw_bytes:
                continue
            sym = raw_bytes.decode("utf-8", errors="replace")
            if sym in seen:
                continue
            demangled = demangle_swift_symbol(sym)
            if demangled:
                seen.add(sym)
                entry: dict[str, str] = {"mangled": sym, "demangled": demangled}
                if n_value:
                    entry["address"] = hex(n_value)
                results.append(entry)

    # Supplement with chained-fixup imported Swift symbols if space remains
    for sym in chained_imports:
        if len(results) >= _MAX_SWIFT_SYMBOLS:
            break
        if ("$s" not in sym and "$S" not in sym) or sym in seen:
            continue
        demangled = demangle_swift_symbol(sym)
        if demangled:
            seen.add(sym)
            results.append({"mangled": sym, "demangled": demangled})

    return results


# ---------------------------------------------------------------------------
# LC_CODE_SIGNATURE (CodeDirectory + Entitlements)
# ---------------------------------------------------------------------------


def _sanitize_plist_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _sanitize_plist_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_plist_value(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (bool, int, float, str)) or value is None:
        return value
    return str(value)


def _find_notable_entitlements(entitlements: dict[str, Any]) -> list[str]:
    notable: list[str] = []
    for key, val in entitlements.items():
        if not val:
            continue
        key_lower = key.lower()
        if key_lower.startswith("com.apple.private.") or any(
            tok in key_lower for tok in _NOTABLE_ENTITLEMENT_TOKENS
        ):
            notable.append(key)
    return notable


def _parse_code_directory(blob: bytes, info: CodeSignatureInfo) -> None:
    if len(blob) < 40:
        return
    magic, length, version, flags, _hash_off, ident_off = struct.unpack(">IIIIII", blob[:24])
    if magic != _CSMAGIC_CODEDIRECTORY:
        return

    blob_end = min(len(blob), length) if length >= 40 else len(blob)
    info.signed = True
    info.flags = flags
    info.is_adhoc = bool(flags & _CS_ADHOC)
    info.hardened_runtime = bool(flags & _CS_RUNTIME)

    if 0 < ident_off < blob_end:
        end = blob.find(b"\x00", ident_off, blob_end)
        if end != -1 and end > ident_off:
            info.identifier = blob[ident_off:end].decode("utf-8", errors="replace")

    if version >= 0x20200 and blob_end >= 52:
        team_off = struct.unpack(">I", blob[48:52])[0]
        if 0 < team_off < blob_end:
            end = blob.find(b"\x00", team_off, blob_end)
            if end != -1 and end > team_off:
                info.team_id = blob[team_off:end].decode("utf-8", errors="replace")


def _parse_entitlements_blob(blob: bytes, info: CodeSignatureInfo) -> None:
    if len(blob) < 8:
        return
    magic, length = struct.unpack(">II", blob[:8])
    if magic != _CSMAGIC_EMBEDDED_ENTITLEMENTS or length <= 8:
        return
    xml_bytes = blob[8 : min(len(blob), length)]
    xml_text = xml_bytes.decode("utf-8", errors="replace").strip("\x00")
    info.entitlements_xml = xml_text
    try:
        parsed = plistlib.loads(xml_bytes)
        if isinstance(parsed, dict):
            sanitized = _sanitize_plist_value(parsed)
            info.entitlements = sanitized
            info.notable_entitlements = _find_notable_entitlements(sanitized)
    except Exception:
        pass


def _parse_code_signature(slice_data: bytes, dataoff: int, datasize: int) -> CodeSignatureInfo:
    info = CodeSignatureInfo(signed=False)
    if dataoff == 0 or datasize < 12 or dataoff + datasize > len(slice_data):
        return info

    cs = slice_data[dataoff : dataoff + datasize]
    magic, _length, count = struct.unpack(">III", cs[:12])

    if magic == _CSMAGIC_CODEDIRECTORY:
        _parse_code_directory(cs, info)
        return info

    if magic != _CSMAGIC_EMBEDDED_SIGNATURE:
        return info

    info.signed = True
    if count > 256 or 12 + count * 8 > len(cs):
        return info

    cd_parsed = False
    alt_cd_offset: int | None = None

    for idx in range(count):
        slot_type, blob_off = struct.unpack(">II", cs[12 + idx * 8 : 20 + idx * 8])
        if blob_off >= len(cs) or blob_off + 8 > len(cs):
            continue
        if slot_type == _CSSLOT_CODEDIRECTORY:
            _parse_code_directory(cs[blob_off:], info)
            cd_parsed = True
        elif _CSSLOT_ALTERNATE_CD_MIN <= slot_type <= _CSSLOT_ALTERNATE_CD_MAX:
            if alt_cd_offset is None:
                alt_cd_offset = blob_off
        elif slot_type == _CSSLOT_ENTITLEMENTS:
            _parse_entitlements_blob(cs[blob_off:], info)

    if not cd_parsed and alt_cd_offset is not None:
        _parse_code_directory(cs[alt_cd_offset:], info)

    return info


# ---------------------------------------------------------------------------
# Summary Builder & Public Entrypoint
# ---------------------------------------------------------------------------


def _build_summary(report: MachOMetadataReport) -> list[str]:
    lines: list[str] = []
    if report.is_fat:
        arches = ", ".join(report.available_arches)
        lines.append(f"Mach-O Universal Fat ({report.selected_arch}; slices: {arches})")
    else:
        lines.append(f"Mach-O 64-bit ({report.selected_arch})")

    if report.min_os:
        lines.append(f"Minimum OS: {report.min_os}")
    if report.dylibs:
        lines.append(f"Linked dylibs: {len(report.dylibs)}")
    if report.objc_classes or report.objc_selectors or report.objc_cfstrings:
        lines.append(
            f"Objective-C 2.0: {len(report.objc_classes)} classes, "
            f"{len(report.objc_selectors)} selectors, {len(report.objc_cfstrings)} CFStrings"
        )
    if report.swift_types or report.swift_reflection_strings or report.swift_demangled_symbols:
        lines.append(
            f"Swift 5+: {len(report.swift_types)} types, "
            f"{len(report.swift_reflection_strings)} reflection strings, "
            f"{len(report.swift_demangled_symbols)} demangled symbols"
        )
    if report.code_signature is not None:
        cs = report.code_signature
        if cs.signed:
            parts = [f"id={cs.identifier or 'unknown'}"]
            if cs.team_id:
                parts.append(f"team={cs.team_id}")
            if cs.is_adhoc:
                parts.append("adhoc")
            if cs.hardened_runtime:
                parts.append("hardened_runtime")
            if cs.entitlements:
                parts.append(f"entitlements={len(cs.entitlements)}")
            lines.append(f"Code signature: signed ({', '.join(parts)})")
            if cs.notable_entitlements:
                lines.append(
                    f"Notable entitlements: {', '.join(cs.notable_entitlements[:10])}"
                )
        else:
            lines.append("Code signature: unsigned")
    return lines


def inspect_macho_metadata(
    path: Path,
    *,
    arch: str | None = None,
    max_classes: int = 200,
    max_cfstrings: int = 200,
) -> MachOMetadataReport:
    """Inspect a macOS / iOS Mach-O binary for ObjC 2.0, Swift 5+, and code-signature metadata.

    Returns ``MachOMetadataReport(is_macho=False, ...)`` gracefully on non-Mach-O files.
    """
    try:
        file_path = Path(path)
        if not file_path.is_file():
            return MachOMetadataReport(is_macho=False, summary=["Not a Mach-O binary."])
        data = file_path.read_bytes()
    except OSError:
        return MachOMetadataReport(is_macho=False, summary=["Not a Mach-O binary."])

    if len(data) < 28:
        return MachOMetadataReport(is_macho=False, summary=["Not a Mach-O binary."])

    is_fat = False
    available_arches: list[str] = []
    slice_data = data

    fat_slices = _parse_fat_slices(data)
    if fat_slices is not None:
        is_fat = True
        available_arches = [sl.arch for sl in fat_slices]
        chosen = _select_fat_slice(fat_slices, arch)
        slice_data = data[chosen.offset : chosen.offset + chosen.size]

    if len(slice_data) < 28:
        return MachOMetadataReport(is_macho=False, summary=["Not a Mach-O binary."])

    magic_be = struct.unpack(">I", slice_data[:4])[0]
    if magic_be == _MH_MAGIC_64_LE:
        endian = "<"
    elif magic_be == _MH_MAGIC_64_BE:
        endian = ">"
    elif magic_be in (_MH_MAGIC_32_LE, _MH_MAGIC_32_BE):
        endian32 = "<" if magic_be == _MH_MAGIC_32_LE else ">"
        _m, ct, cst = struct.unpack(endian32 + "Iii", slice_data[:12])
        sel_arch = _arch_name(ct, cst)
        if not available_arches:
            available_arches = [sel_arch]
        return MachOMetadataReport(
            is_macho=True,
            is_fat=is_fat,
            selected_arch=sel_arch,
            available_arches=available_arches,
            summary=[f"Mach-O 32-bit ({sel_arch}); 64-bit metadata recovery skipped."],
        )
    else:
        return MachOMetadataReport(is_macho=False, summary=["Not a Mach-O binary."])

    if len(slice_data) < 32:
        return MachOMetadataReport(is_macho=False, summary=["Not a Mach-O binary."])

    _magic, cputype, cpusubtype, _filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack(
        endian + "IiiIIIII", slice_data[:32]
    )
    selected_arch = _arch_name(cputype, cpusubtype)
    if not available_arches:
        available_arches = [selected_arch]

    # Parse load commands
    segments: list[_SegmentInfo] = []
    sections: list[_SectionInfo] = []
    dylibs: list[str] = []
    min_os: str | None = None
    cs_off = cs_size = 0
    cf_off = cf_size = 0
    symoff = nsyms = stroff = strsize = 0

    pos = 32
    cmd_end_limit = min(len(slice_data), 32 + sizeofcmds)
    for _ in range(min(ncmds, 4096)):
        if pos + 8 > cmd_end_limit:
            break
        cmd, cmdsize = struct.unpack(endian + "II", slice_data[pos : pos + 8])
        if cmdsize < 8 or pos + cmdsize > len(slice_data):
            break

        if cmd == _LC_SEGMENT_64 and cmdsize >= 72:
            (
                segname_raw,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                _maxprot,
                _initprot,
                nsects,
                _segflags,
            ) = struct.unpack(endian + "16sQQQQiiII", slice_data[pos + 8 : pos + 72])
            segname = _clean_cstr(segname_raw)
            segments.append(
                _SegmentInfo(
                    name=segname,
                    vmaddr=vmaddr,
                    vmsize=vmsize,
                    fileoff=fileoff,
                    filesize=filesize,
                )
            )
            sect_pos = pos + 72
            for _sidx in range(min(nsects, 4096)):
                if sect_pos + 80 > pos + cmdsize:
                    break
                (
                    sectname_raw,
                    s_segname_raw,
                    s_addr,
                    s_size,
                    s_offset,
                    _s_align,
                    _s_reloff,
                    _s_nreloc,
                    s_flags,
                    _r1,
                    _r2,
                    _r3,
                ) = struct.unpack(endian + "16s16sQQIIIIIIII", slice_data[sect_pos : sect_pos + 80])
                sections.append(
                    _SectionInfo(
                        segname=_clean_cstr(s_segname_raw),
                        sectname=_clean_cstr(sectname_raw),
                        addr=s_addr,
                        size=s_size,
                        offset=s_offset,
                        flags=s_flags,
                    )
                )
                sect_pos += 80

        elif cmd in _DYLIB_LOAD_CMDS and cmdsize >= 24:
            name_off = struct.unpack(endian + "I", slice_data[pos + 8 : pos + 12])[0]
            if 24 <= name_off < cmdsize:
                dname = _clean_cstr(slice_data[pos + name_off : pos + cmdsize])
                if dname and dname not in dylibs:
                    dylibs.append(dname)

        elif cmd == _LC_BUILD_VERSION and cmdsize >= 24:
            platform_id, minos_ver, _sdk, _ntools = struct.unpack(
                endian + "IIII", slice_data[pos + 8 : pos + 24]
            )
            plat = _BUILD_PLATFORMS.get(platform_id, f"platform_{platform_id}")
            min_os = f"{plat} {_format_packed_version(minos_ver)}"

        elif cmd in _VERSION_MIN_PLATFORMS and cmdsize >= 16 and min_os is None:
            ver, _sdk = struct.unpack(endian + "II", slice_data[pos + 8 : pos + 16])
            min_os = f"{_VERSION_MIN_PLATFORMS[cmd]} {_format_packed_version(ver)}"

        elif cmd == _LC_CODE_SIGNATURE and cmdsize >= 16:
            cs_off, cs_size = struct.unpack(endian + "II", slice_data[pos + 8 : pos + 16])

        elif cmd == _LC_DYLD_CHAINED_FIXUPS and cmdsize >= 16:
            cf_off, cf_size = struct.unpack(endian + "II", slice_data[pos + 8 : pos + 16])

        elif cmd == _LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack(
                endian + "IIII", slice_data[pos + 8 : pos + 24]
            )

        pos += cmdsize

    chained_formats, chained_imports = _parse_chained_fixups(slice_data, endian, cf_off, cf_size)
    mapper = _MachOMapper(
        data=slice_data,
        endian=endian,
        segments=segments,
        sections=sections,
        chained_pointer_formats=chained_formats,
        chained_imports=chained_imports,
    )

    objc_classes = _parse_objc_classes(mapper, max_classes=max_classes)
    objc_selectors = _parse_objc_selectors(mapper, max_selectors=_MAX_SELECTORS)
    objc_cfstrings = _parse_cfstrings(mapper, max_cfstrings=max_cfstrings)
    swift_types = _parse_swift_types(mapper)
    swift_reflstr = _parse_swift_reflection_strings(mapper)
    swift_symbols = _scan_swift_symtab_symbols(
        slice_data, endian, symoff, nsyms, stroff, strsize, chained_imports
    )
    code_sig = _parse_code_signature(slice_data, cs_off, cs_size) if cs_off > 0 else None

    report = MachOMetadataReport(
        is_macho=True,
        is_fat=is_fat,
        selected_arch=selected_arch,
        available_arches=available_arches,
        min_os=min_os,
        dylibs=dylibs,
        objc_classes=objc_classes,
        objc_selectors=objc_selectors,
        objc_cfstrings=objc_cfstrings,
        swift_types=swift_types,
        swift_reflection_strings=swift_reflstr,
        swift_demangled_symbols=swift_symbols,
        code_signature=code_sig,
    )
    report.summary = _build_summary(report)
    return report
