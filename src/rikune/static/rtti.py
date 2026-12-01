"""Pure-Python C++ RTTI and vtable recovery for Itanium (ELF/Mach-O) and MSVC (PE)."""

from __future__ import annotations

import platform
import re
import struct
import warnings
from bisect import bisect_right
from pathlib import Path
from typing import Any, Literal

import lief
from pydantic import BaseModel, Field

from rikune.core.models import BinaryMetadata
from rikune.static.lang_symbols import demangle_symbol

lief.logging.disable()

_MAX_VTABLE_SLOTS = 256
_MAX_BASE_CLASSES = 64
_MAX_TYPE_NAME_LEN = 256
_MAX_COL_OFFSET = 0x100000

_MSVC_TD_PATTERN = re.compile(rb"\.\?A[VUT]([A-Za-z0-9_?$@<>`\-]{1,240})@@\x00")
_ITANIUM_RTTI_PREFIXES: dict[str, Literal["vtable", "typeinfo", "typeinfo_name"]] = {
    "_ZTV": "vtable",
    "_ZTI": "typeinfo",
    "_ZTS": "typeinfo_name",
}


class CppVtableEntry(BaseModel):
    """Single virtual function slot recovered from a C++ vtable."""

    slot: int
    address: int
    name: str | None = None


class CppClassInfo(BaseModel):
    """Recovered C++ class metadata, hierarchy, and virtual method table."""

    name: str
    mangled_name: str | None = None
    abi: Literal["itanium", "msvc"]
    vtable_address: int | None = None
    typeinfo_address: int | None = None
    base_classes: list[str] = Field(default_factory=list)
    methods: list[CppVtableEntry] = Field(default_factory=list)


class CppRttiReport(BaseModel):
    """Summary of C++ RTTI classes and vtables recovered from a binary."""

    classes: list[CppClassInfo] = Field(default_factory=list)
    vtable_count: int = 0


# ---------------------------------------------------------------------------
# Demangling helpers
# ---------------------------------------------------------------------------


def _as_str(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")
    return value.rstrip("\x00")


def demangle_itanium_rtti_symbol(
    sym_name: str,
) -> tuple[Literal["vtable", "typeinfo", "typeinfo_name"] | None, str | None]:
    """Identify and demangle an Itanium `_ZTV`/`_ZTI`/`_ZTS` symbol name."""
    s = sym_name.strip()
    for prefix in ("sym.imp.", "sym."):
        if s.startswith(prefix):
            s = s[len(prefix) :]
            break
    if "@" in s:
        s = s.split("@", 1)[0]
    if s.startswith("__Z"):
        s = s[1:]

    kind: Literal["vtable", "typeinfo", "typeinfo_name"] | None = None
    for pfx, mapped in _ITANIUM_RTTI_PREFIXES.items():
        if s.startswith(pfx) and len(s) > len(pfx):
            kind = mapped
            break
    if kind is None:
        return None, None

    body = s[4:]
    return kind, _demangle_itanium_type_body(body)


def _demangle_itanium_type_body(body: str) -> str | None:
    if not body:
        return None
    cand = f"_ZN{body}E" if body.startswith("St") else f"_Z{body}"
    dem = demangle_symbol(cand)
    if dem != cand:
        return dem
    # Fallback for simple unnested length-prefixed names
    i = 0
    while i < len(body) and body[i].isdigit():
        i += 1
    if i > 0:
        length = int(body[:i])
        if 0 < length <= len(body) - i:
            return body[i : i + length]
    return body


def _parse_msvc_qualified_name(s: str, pos: int, depth: int = 0) -> tuple[list[str], int]:
    """Parse an MSVC '@'-delimited qualified name terminated by an empty '@' segment."""
    if depth > 12:
        return [], len(s)
    parts: list[str] = []
    n = len(s)
    while pos < n:
        if s[pos] == "@":
            return parts, pos + 1
        if s.startswith("?$", pos):
            name_start = pos + 2
            at_idx = s.find("@", name_start)
            if at_idx < 0:
                tail = s[name_start:]
                if tail:
                    parts.append(f"{tail}<...>")
                return parts, n
            tpl_name = s[name_start:at_idx]
            parts.append(f"{tpl_name}<...>" if tpl_name else "<template>")
            pos = at_idx + 1
            # Consume template argument list up to its closing '@'
            while pos < n and s[pos] != "@":
                if s[pos] in ("V", "U", "T") and pos + 1 < n and (
                    s[pos + 1].isalpha() or s[pos + 1] in ("_", "?")
                ):
                    _, pos = _parse_msvc_qualified_name(s, pos + 1, depth + 1)
                else:
                    pos += 1
            if pos < n and s[pos] == "@":
                pos += 1
            continue

        at_idx = s.find("@", pos)
        if at_idx < 0:
            tail = s[pos:]
            if tail:
                parts.append(tail)
            return parts, n
        parts.append(s[pos:at_idx])
        pos = at_idx + 1
    return parts, pos


def demangle_msvc_type_name(mangled: str) -> str:
    """Demangle an MSVC TypeDescriptor name like `.?AVAuthHandler@App@@` -> `App::AuthHandler`."""
    s = mangled.strip()
    if s.startswith(".?AW4"):
        body = s[5:]
    elif len(s) > 4 and s.startswith(".?A") and s[3] in ("V", "U", "T"):
        body = s[4:]
    else:
        return s

    if not body:
        return s
    parts, _ = _parse_msvc_qualified_name(body, 0)
    if not parts:
        return s
    return "::".join(reversed(parts))


# ---------------------------------------------------------------------------
# Unified section address-space reader
# ---------------------------------------------------------------------------


class _MappedSection:
    __slots__ = ("name", "va_start", "va_end", "data", "is_exec", "is_readable")

    def __init__(
        self,
        name: str,
        va_start: int,
        data: bytes,
        *,
        is_exec: bool,
        is_readable: bool,
    ) -> None:
        self.name = name
        self.va_start = va_start
        self.va_end = va_start + len(data)
        self.data = data
        self.is_exec = is_exec
        self.is_readable = is_readable


class _SectionSpace:
    def __init__(self, sections: list[_MappedSection]) -> None:
        self.sections = sorted(sections, key=lambda s: s.va_start)
        self._starts = [s.va_start for s in self.sections]
        self._exec_ranges: list[tuple[int, int]] = [
            (s.va_start, s.va_end) for s in self.sections if s.is_exec and s.va_end > s.va_start
        ]

    def find_section(self, va: int) -> _MappedSection | None:
        idx = bisect_right(self._starts, va) - 1
        if idx < 0:
            return None
        sec = self.sections[idx]
        if sec.va_start <= va < sec.va_end:
            return sec
        return None

    def is_executable(self, va: int) -> bool:
        if va <= 0:
            return False
        return any(lo <= va < hi for lo, hi in self._exec_ranges)

    def read_bytes(self, va: int, size: int) -> bytes | None:
        if size <= 0 or va < 0:
            return None
        sec = self.find_section(va)
        if sec is None:
            return None
        off = va - sec.va_start
        if off + size > len(sec.data):
            return None
        return sec.data[off : off + size]

    def read_ptr(self, va: int, ptr_size: int, endian: str) -> int | None:
        buf = self.read_bytes(va, ptr_size)
        if buf is None:
            return None
        fmt = f"{endian}{'Q' if ptr_size == 8 else 'I'}"
        return int(struct.unpack(fmt, buf)[0])

    def read_u32(self, va: int, endian: str) -> int | None:
        buf = self.read_bytes(va, 4)
        if buf is None:
            return None
        return int(struct.unpack(f"{endian}I", buf)[0])

    def read_cstr(self, va: int, max_len: int = _MAX_TYPE_NAME_LEN) -> str | None:
        sec = self.find_section(va)
        if sec is None:
            return None
        off = va - sec.va_start
        end = sec.data.find(b"\x00", off, min(len(sec.data), off + max_len))
        if end <= off:
            return None
        raw = sec.data[off:end]
        if any(b < 0x20 or b >= 0x7F for b in raw):
            return None
        return raw.decode("ascii", errors="ignore")


def _safe_slice(raw_bytes: bytes, offset: int, size: int) -> bytes:
    if offset < 0 or size <= 0 or offset >= len(raw_bytes):
        return b""
    return raw_bytes[offset : min(len(raw_bytes), offset + size)]


# ---------------------------------------------------------------------------
# Itanium C++ ABI extraction (ELF & Mach-O)
# ---------------------------------------------------------------------------


def _build_elf_space(binary: lief.ELF.Binary, raw_bytes: bytes) -> _SectionSpace:
    mapped: list[_MappedSection] = []
    for sec in binary.sections:
        va = int(sec.virtual_address)
        size = int(sec.size)
        if va <= 0 or size <= 0 or sec.type == lief.ELF.Section.TYPE.NOBITS:
            continue
        flags = int(sec.flags)
        is_exec = bool(flags & 0x4)  # SHF_EXECINSTR
        data = _safe_slice(raw_bytes, int(sec.file_offset), size)
        if not data:
            try:
                data = bytes(sec.content)
            except Exception:
                data = b""
        if data:
            mapped.append(
                _MappedSection(
                    _as_str(sec.name),
                    va,
                    data,
                    is_exec=is_exec,
                    is_readable=True,
                )
            )
    return _SectionSpace(mapped)


def _build_macho_space(binary: lief.MachO.Binary, raw_bytes: bytes) -> _SectionSpace:
    mapped: list[_MappedSection] = []
    for sec in binary.sections:
        va = int(sec.virtual_address)
        size = int(sec.size)
        if va <= 0 or size <= 0:
            continue
        seg = sec.segment
        init_prot = int(seg.init_protection) if seg is not None else 0
        is_exec = bool(init_prot & 4)
        is_readable = bool(init_prot & 1) or init_prot == 0
        try:
            data = bytes(sec.content)
        except Exception:
            data = _safe_slice(raw_bytes, int(sec.offset), size)
        if data:
            sec_name = f"{_as_str(sec.segment_name)}.{_as_str(sec.name)}"
            mapped.append(
                _MappedSection(
                    sec_name,
                    va,
                    data,
                    is_exec=is_exec,
                    is_readable=is_readable,
                )
            )
    return _SectionSpace(mapped)


def _collect_elf_relocs(
    binary: lief.ELF.Binary,
) -> tuple[dict[int, int], dict[int, str]]:
    reloc_ptr: dict[int, int] = {}
    reloc_sym: dict[int, str] = {}
    image_base = int(binary.imagebase)
    try:
        rels = list(binary.relocations)
    except Exception:
        rels = []

    for rel in rels:
        addr = int(rel.address)
        if addr <= 0:
            continue
        addend = int(getattr(rel, "addend", 0) or 0)
        rel_type_name = str(getattr(rel, "type", "")).upper()
        if "RELATIVE" in rel_type_name:
            target = addend if (image_base == 0 or addend >= image_base) else image_base + addend
            if target > 0:
                reloc_ptr[addr] = target
            continue
        sym = rel.symbol if getattr(rel, "has_symbol", False) else None
        if sym is not None:
            sym_name = _as_str(sym.name)
            sym_val = int(sym.value)
            if sym_name:
                reloc_sym[addr] = sym_name
            if sym_val > 0:
                reloc_ptr[addr] = sym_val + addend
    return reloc_ptr, reloc_sym


def _collect_macho_relocs(
    binary: lief.MachO.Binary,
) -> tuple[dict[int, int], dict[int, str]]:
    reloc_ptr: dict[int, int] = {}
    reloc_sym: dict[int, str] = {}

    try:
        for rel in binary.relocations:
            addr = int(rel.address)
            if addr <= 0:
                continue
            target = int(getattr(rel, "target", 0) or 0)
            if target > 0:
                # Strip high-bit non-unique pointer tag occasionally set on Mach-O RTTI pointers
                if target >= (1 << 63):
                    target &= (1 << 56) - 1
                reloc_ptr[addr] = target
            sym = getattr(rel, "symbol", None)
            if sym is not None:
                s_name = _as_str(sym.name)
                if s_name:
                    reloc_sym[addr] = s_name
    except Exception:
        pass

    if getattr(binary, "has_dyld_chained_fixups", False):
        try:
            cf = binary.dyld_chained_fixups
            if cf is not None:
                for bnd in cf.bindings:
                    addr = int(bnd.address)
                    sym = bnd.symbol
                    if addr > 0 and sym is not None:
                        s_name = _as_str(sym.name)
                        if s_name:
                            reloc_sym[addr] = s_name
        except Exception:
            pass

    try:
        for dyld_bnd in binary.bindings:
            addr = int(dyld_bnd.address)
            sym = getattr(dyld_bnd, "symbol", None)
            if addr > 0 and sym is not None:
                s_name = _as_str(sym.name)
                if s_name and addr not in reloc_sym:
                    reloc_sym[addr] = s_name
    except Exception:
        pass

    return reloc_ptr, reloc_sym


def _extract_itanium_rtti(
    binary: lief.ELF.Binary | lief.MachO.Binary,
    raw_bytes: bytes,
    *,
    max_classes: int,
) -> CppRttiReport:
    if isinstance(binary, lief.ELF.Binary):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            is_64 = binary.header.identity_class == lief.ELF.Header.CLASS.ELF64
            endian = ">" if binary.header.identity_data == lief.ELF.Header.ELF_DATA.MSB else "<"
        ptr_size = 8 if is_64 else 4
        space = _build_elf_space(binary, raw_bytes)
        reloc_ptr, reloc_sym = _collect_elf_relocs(binary)
        raw_syms: list[tuple[str, int, int]] = []
        seen_sym_keys: set[tuple[str, int]] = set()
        for sym_iter in (binary.symtab_symbols, binary.dynamic_symbols):
            try:
                for sym in sym_iter:
                    name = _as_str(sym.name)
                    val = int(sym.value)
                    sz = int(getattr(sym, "size", 0) or 0)
                    if name and (name, val) not in seen_sym_keys:
                        seen_sym_keys.add((name, val))
                        raw_syms.append((name, val, sz))
            except Exception:
                continue
    else:
        cpu_str = str(binary.header.cpu_type).lower()
        ptr_size = 8 if ("64" in cpu_str or "arm64" in cpu_str or "x86_64" in cpu_str) else 4
        endian = "<"
        space = _build_macho_space(binary, raw_bytes)
        reloc_ptr, reloc_sym = _collect_macho_relocs(binary)
        raw_syms = []
        try:
            for macho_sym in binary.symbols:
                name = _as_str(macho_sym.name)
                val = int(macho_sym.value)
                if name:
                    raw_syms.append((name, val, 0))
        except Exception:
            pass

    addr_to_sym: dict[int, str] = {}
    defined_addrs_set: set[int] = set()
    vtable_syms: dict[str, tuple[int, str, int]] = {}
    typeinfo_syms: dict[str, tuple[int, str]] = {}
    typeinfo_addr_to_class: dict[int, str] = {}

    for sym_name, sym_val, sym_size in raw_syms:
        if sym_val <= 0:
            continue
        defined_addrs_set.add(sym_val)
        # Prefer mangled C++ names over generic aliases when multiple symbols share an address
        if sym_val not in addr_to_sym or sym_name.startswith(("_Z", "__Z")):
            addr_to_sym[sym_val] = sym_name

        kind, cls_name = demangle_itanium_rtti_symbol(sym_name)
        if kind is None or not cls_name:
            continue
        if kind == "vtable":
            vtable_syms.setdefault(cls_name, (sym_val, sym_name, sym_size))
        elif kind == "typeinfo":
            typeinfo_syms.setdefault(cls_name, (sym_val, sym_name))
            typeinfo_addr_to_class[sym_val] = cls_name

    defined_addrs = sorted(defined_addrs_set)

    def _next_sym_after(addr: int) -> int | None:
        idx = bisect_right(defined_addrs, addr)
        return defined_addrs[idx] if idx < len(defined_addrs) else None

    def _resolve_ptr(va: int) -> tuple[int, str | None]:
        if va in reloc_ptr:
            target = reloc_ptr[va]
            return target, reloc_sym.get(va) or addr_to_sym.get(target)
        if va in reloc_sym:
            return 0, reloc_sym[va]
        val = space.read_ptr(va, ptr_size, endian)
        if val is None:
            return 0, None
        return val, addr_to_sym.get(val)

    def _resolve_typeinfo_class(ti_va: int) -> str | None:
        if ti_va in typeinfo_addr_to_class:
            return typeinfo_addr_to_class[ti_va]
        # Try reading _ZTS type name string at ti_va + ptr_size
        name_ptr, _ = _resolve_ptr(ti_va + ptr_size)
        if name_ptr > 0:
            raw_zts = space.read_cstr(name_ptr)
            if raw_zts:
                return _demangle_itanium_type_body(raw_zts)
        return None

    def _extract_bases(ti_va: int, own_name: str) -> list[str]:
        bases: list[str] = []
        _, ti_vtable_sym = _resolve_ptr(ti_va)
        ti_kind = ti_vtable_sym or ""
        next_after_ti = _next_sym_after(ti_va)

        if "vmi_class_type_info" in ti_kind:
            base_count = space.read_u32(ti_va + 2 * ptr_size + 4, endian)
            if base_count is not None and 0 < base_count <= _MAX_BASE_CLASSES:
                arr_start = ti_va + 2 * ptr_size + 8
                for i in range(base_count):
                    entry_va = arr_start + i * (2 * ptr_size)
                    if next_after_ti is not None and entry_va >= next_after_ti:
                        break
                    base_ti, _ = _resolve_ptr(entry_va)
                    if base_ti > 0:
                        base_name = _resolve_typeinfo_class(base_ti)
                        if base_name and base_name != own_name and base_name not in bases:
                            bases.append(base_name)
        elif "si_class_type_info" in ti_kind:
            base_ti, _ = _resolve_ptr(ti_va + 2 * ptr_size)
            if base_ti > 0:
                base_name = _resolve_typeinfo_class(base_ti)
                if base_name and base_name != own_name:
                    bases.append(base_name)
        else:
            # Heuristic fallback for synthetic/static typeinfo without external cxxabi symbol:
            # if word[2] lies within this typeinfo and directly points to a known _ZTI symbol.
            slot2_va = ti_va + 2 * ptr_size
            if next_after_ti is None or slot2_va + ptr_size <= next_after_ti:
                base_ti, _ = _resolve_ptr(slot2_va)
                if base_ti in typeinfo_addr_to_class:
                    base_name = typeinfo_addr_to_class[base_ti]
                    if base_name != own_name:
                        bases.append(base_name)

        return bases

    all_class_names = list(dict.fromkeys([*vtable_syms.keys(), *typeinfo_syms.keys()]))
    classes: list[CppClassInfo] = []

    for cls_name in all_class_names:
        vt_entry = vtable_syms.get(cls_name)
        ti_entry = typeinfo_syms.get(cls_name)

        vt_addr: int | None = vt_entry[0] if vt_entry else None
        ti_addr: int | None = ti_entry[0] if ti_entry else None
        mangled = vt_entry[1] if vt_entry else (ti_entry[1] if ti_entry else None)
        methods: list[CppVtableEntry] = []

        if vt_entry is not None:
            vt_sym_addr, _vt_raw, vt_sym_size = vt_entry
            # Backfill typeinfo address from vtable[1] if no matching _ZTI symbol was found by name
            if ti_addr is None:
                ti_ptr, _ = _resolve_ptr(vt_sym_addr + ptr_size)
                if ti_ptr > 0 and space.find_section(ti_ptr) is not None:
                    ti_addr = ti_ptr

            slots_start = vt_sym_addr + 2 * ptr_size
            limit_addr = slots_start + _MAX_VTABLE_SLOTS * ptr_size
            next_sym = _next_sym_after(vt_sym_addr)
            if next_sym is not None and next_sym > vt_sym_addr:
                limit_addr = min(limit_addr, next_sym)
            if vt_sym_size >= 2 * ptr_size:
                limit_addr = min(limit_addr, vt_sym_addr + vt_sym_size)

            for slot in range(_MAX_VTABLE_SLOTS):
                slot_va = slots_start + slot * ptr_size
                if slot_va + ptr_size > limit_addr:
                    break
                fn_addr, fn_sym = _resolve_ptr(slot_va)
                if fn_sym and "cxa_pure_virtual" in fn_sym:
                    methods.append(
                        CppVtableEntry(slot=slot, address=fn_addr, name="__cxa_pure_virtual")
                    )
                    continue
                if fn_addr <= 0:
                    break
                check_addr = fn_addr & ~1 if ptr_size == 4 else fn_addr
                if not space.is_executable(check_addr):
                    break
                dem_fn = demangle_symbol(fn_sym) if fn_sym else None
                methods.append(CppVtableEntry(slot=slot, address=fn_addr, name=dem_fn))

        base_classes = _extract_bases(ti_addr, cls_name) if ti_addr is not None else []

        classes.append(
            CppClassInfo(
                name=cls_name,
                mangled_name=mangled,
                abi="itanium",
                vtable_address=vt_addr,
                typeinfo_address=ti_addr,
                base_classes=base_classes,
                methods=methods,
            )
        )

    # Sort vtable-bearing classes first (by address), then typeinfo-only classes
    classes.sort(
        key=lambda c: (
            0 if c.vtable_address is not None else 1,
            c.vtable_address if c.vtable_address is not None else (c.typeinfo_address or 0),
            c.name,
        )
    )
    classes = classes[: max(0, max_classes)]
    vtable_count = sum(1 for c in classes if c.vtable_address is not None)
    return CppRttiReport(classes=classes, vtable_count=vtable_count)


# ---------------------------------------------------------------------------
# MSVC C++ RTTI extraction (PE x64 & x86)
# ---------------------------------------------------------------------------


def _build_pe_space(
    binary: lief.PE.Binary,
    raw_bytes: bytes,
    image_base: int,
) -> tuple[_SectionSpace, list[_MappedSection]]:
    mapped: list[_MappedSection] = []
    data_sections: list[_MappedSection] = []

    for sec in binary.sections:
        sec_name = _as_str(sec.name)
        va = image_base + int(sec.virtual_address)
        raw_size = int(sec.size)
        raw_off = int(sec.offset)
        vsize = int(sec.virtual_size)
        read_len = min(vsize, raw_size) if vsize > 0 and raw_size > 0 else raw_size
        data = _safe_slice(raw_bytes, raw_off, read_len)
        if not data:
            try:
                data = bytes(sec.content)
            except Exception:
                data = b""
        if not data:
            continue
        chars = int(sec.characteristics)
        is_exec = bool(chars & 0x20000020)  # IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE
        is_readable = bool(chars & 0x40000000) or not is_exec
        ms = _MappedSection(sec_name, va, data, is_exec=is_exec, is_readable=is_readable)
        mapped.append(ms)
        if not is_exec:
            data_sections.append(ms)

    return _SectionSpace(mapped), data_sections


def _extract_msvc_rtti(
    binary: lief.PE.Binary,
    raw_bytes: bytes,
    *,
    max_classes: int,
) -> CppRttiReport:
    is_64 = binary.optional_header.magic == lief.PE.PE_TYPE.PE32_PLUS
    ptr_size = 8 if is_64 else 4
    ptr_fmt = "<Q" if is_64 else "<I"
    image_base = int(binary.optional_header.imagebase)

    space, data_sections = _build_pe_space(binary, raw_bytes, image_base)
    if not data_sections:
        data_sections = [s for s in space.sections if s.is_readable]
    if not data_sections:
        return CppRttiReport()

    # Export symbol map for naming exported virtual methods if present
    export_map: dict[int, str] = {}
    if binary.has_exports:
        try:
            exp = binary.get_export()
            if exp is not None:
                for e in exp.entries:
                    e_name = _as_str(e.name)
                    if e_name and e.address > 0:
                        export_map[image_base + int(e.address)] = e_name
        except Exception:
            pass

    # 1. Scan data sections for MSVC TypeDescriptor strings (`.?AV...@@` / `.?AU...@@`)
    td_header_size = 2 * ptr_size
    td_by_va: dict[int, tuple[str, str]] = {}
    td_key_to_va: dict[int, int] = {}

    for sec in data_sections:
        for m in _MSVC_TD_PATTERN.finditer(sec.data):
            name_off = m.start()
            if name_off < td_header_size:
                continue
            td_va = sec.va_start + name_off - td_header_size
            mangled = m.group(0)[:-1].decode("ascii", errors="ignore")
            if not mangled:
                continue
            demangled = demangle_msvc_type_name(mangled)
            td_by_va[td_va] = (mangled, demangled)
            lookup_key = (td_va - image_base) if is_64 else td_va
            if 0 < lookup_key <= 0xFFFFFFFF:
                td_key_to_va[lookup_key] = td_va

    if not td_by_va:
        return CppRttiReport()

    # 2. Locate RTTICompleteObjectLocator records referencing discovered TypeDescriptors
    # Tuple: (col_va, vtable_offset, td_va, chd_ref)
    cols: list[tuple[int, int, int, int]] = []
    seen_col_vas: set[int] = set()
    col_struct_size = 24 if is_64 else 20

    for td_key, td_va in td_key_to_va.items():
        needle = struct.pack("<I", td_key)
        for sec in data_sections:
            data = sec.data
            search_pos = 0
            while True:
                hit = data.find(needle, search_pos)
                if hit < 0:
                    break
                search_pos = hit + 1
                col_off = hit - 0x0C
                if col_off < 0 or (col_off & 3) != 0 or col_off + col_struct_size > len(data):
                    continue
                col_va = sec.va_start + col_off
                if col_va in seen_col_vas:
                    continue

                if is_64:
                    sig, v_off, cd_off, p_td, p_chd, p_self = struct.unpack_from(
                        "<IIIIII", data, col_off
                    )
                    col_rva = col_va - image_base
                    if (
                        sig != 1
                        or p_td != td_key
                        or p_self != col_rva
                        or v_off > _MAX_COL_OFFSET
                        or cd_off > _MAX_COL_OFFSET
                    ):
                        continue
                else:
                    sig, v_off, cd_off, p_td, p_chd = struct.unpack_from(
                        "<IIIII", data, col_off
                    )
                    if (
                        sig != 0
                        or p_td != td_key
                        or v_off > _MAX_COL_OFFSET
                        or cd_off > _MAX_COL_OFFSET
                    ):
                        continue
                    if p_chd != 0 and space.find_section(p_chd) is None:
                        continue

                seen_col_vas.add(col_va)
                cols.append((col_va, v_off, td_va, p_chd))

    # 3. Locate vtables pointing back to each COL (`col_va` stored at `vtable - ptr_size`)
    # First find all ptr-aligned occurrences of every COL VA so we can also bound adjacent vtables
    col_meta_locs: dict[int, list[int]] = {}
    all_meta_vas: set[int] = set()
    for col_va, _v_off, _td_va, _p_chd in cols:
        needle = struct.pack(ptr_fmt, col_va)
        hits: list[int] = []
        for sec in data_sections:
            data = sec.data
            search_pos = 0
            while True:
                hit = data.find(needle, search_pos)
                if hit < 0:
                    break
                search_pos = hit + 1
                if (hit & (ptr_size - 1)) != 0:
                    continue
                meta_va = sec.va_start + hit
                first_slot = space.read_ptr(meta_va + ptr_size, ptr_size, "<")
                if first_slot is not None and space.is_executable(first_slot):
                    hits.append(meta_va)
                    all_meta_vas.add(meta_va)
        if hits:
            col_meta_locs[col_va] = hits

    def _extract_msvc_bases(chd_ref: int, own_name: str) -> list[str]:
        if chd_ref <= 0:
            return []
        chd_va = (image_base + chd_ref) if is_64 else chd_ref
        hdr = space.read_bytes(chd_va, 16)
        if hdr is None:
            return []
        chd_sig, _attrs, num_bases, p_base_arr = struct.unpack("<IIII", hdr)
        if chd_sig != 0 or num_bases == 0 or num_bases > _MAX_BASE_CLASSES or p_base_arr == 0:
            return []
        arr_va = (image_base + p_base_arr) if is_64 else p_base_arr
        bases: list[str] = []
        for i in range(num_bases):
            bcd_ref = space.read_u32(arr_va + i * 4, "<")
            if bcd_ref is None or bcd_ref == 0:
                continue
            bcd_va = (image_base + bcd_ref) if is_64 else bcd_ref
            base_td_ref = space.read_u32(bcd_va, "<")
            if base_td_ref is None or base_td_ref == 0:
                continue
            base_td_va = (image_base + base_td_ref) if is_64 else base_td_ref
            if base_td_va in td_by_va:
                base_name = td_by_va[base_td_va][1]
            else:
                raw_mangled = space.read_cstr(base_td_va + td_header_size)
                base_name = demangle_msvc_type_name(raw_mangled) if raw_mangled else ""
            if base_name and base_name != own_name and base_name not in bases:
                bases.append(base_name)
        return bases

    # 4. Assemble CppClassInfo records, preferring primary vtables (offset == 0)
    best_by_td: dict[int, tuple[int, CppClassInfo]] = {}

    for col_va, v_off, td_va, p_chd in cols:
        mangled, cls_name = td_by_va[td_va]
        base_classes = _extract_msvc_bases(p_chd, cls_name)

        meta_hits = col_meta_locs.get(col_va, [])
        if not meta_hits:
            info = CppClassInfo(
                name=cls_name,
                mangled_name=mangled,
                abi="msvc",
                vtable_address=None,
                typeinfo_address=td_va,
                base_classes=base_classes,
                methods=[],
            )
            prev = best_by_td.get(td_va)
            if prev is None:
                best_by_td[td_va] = (v_off + 1_000_000, info)
            continue

        for meta_va in meta_hits:
            vtable_va = meta_va + ptr_size
            methods: list[CppVtableEntry] = []
            for slot in range(_MAX_VTABLE_SLOTS):
                slot_va = vtable_va + slot * ptr_size
                if slot > 0 and slot_va in all_meta_vas:
                    break
                fn_va = space.read_ptr(slot_va, ptr_size, "<")
                if fn_va is None or fn_va == 0 or not space.is_executable(fn_va):
                    break
                methods.append(
                    CppVtableEntry(slot=slot, address=fn_va, name=export_map.get(fn_va))
                )

            info = CppClassInfo(
                name=cls_name,
                mangled_name=mangled,
                abi="msvc",
                vtable_address=vtable_va,
                typeinfo_address=td_va,
                base_classes=base_classes,
                methods=methods,
            )
            rank = (0 if v_off == 0 else 1) * 100_000 - len(methods)
            prev = best_by_td.get(td_va)
            if prev is None or rank < prev[0]:
                best_by_td[td_va] = (rank, info)

    # Also surface TypeDescriptors without a resolved COL/vtable (e.g. non-polymorphic classes)
    for td_va, (mangled, cls_name) in td_by_va.items():
        if td_va not in best_by_td:
            best_by_td[td_va] = (
                2_000_000,
                CppClassInfo(
                    name=cls_name,
                    mangled_name=mangled,
                    abi="msvc",
                    vtable_address=None,
                    typeinfo_address=td_va,
                    base_classes=[],
                    methods=[],
                ),
            )

    classes = [info for _rank, info in best_by_td.values()]
    classes.sort(
        key=lambda c: (
            0 if c.vtable_address is not None else 1,
            c.vtable_address if c.vtable_address is not None else (c.typeinfo_address or 0),
            c.name,
        )
    )
    classes = classes[: max(0, max_classes)]
    vtable_count = sum(1 for c in classes if c.vtable_address is not None)
    return CppRttiReport(classes=classes, vtable_count=vtable_count)


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------


def _select_macho_binary(path: Path) -> tuple[Any, lief.MachO.Binary | None]:
    fat = lief.MachO.parse(str(path))
    if fat is None or len(fat) == 0:
        return None, None
    host = platform.machine().lower()
    want_arm64 = "arm64" in host or "aarch64" in host
    for candidate in fat:
        cpu = str(candidate.header.cpu_type).lower()
        if want_arm64 and "arm64" in cpu:
            return fat, candidate
        if not want_arm64 and "x86_64" in cpu:
            return fat, candidate
    return fat, fat[0]


def extract_cpp_rtti(
    path: Path,
    *,
    metadata: BinaryMetadata | None = None,
    max_classes: int = 128,
) -> CppRttiReport:
    """Extract C++ RTTI classes, inheritance hierarchies, and vtable method pointers."""
    if max_classes <= 0 or not path.is_file():
        return CppRttiReport()
    if metadata is not None and metadata.file_format in ("wasm", "raw"):
        return CppRttiReport()

    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return CppRttiReport()

    if len(raw_bytes) < 16:
        return CppRttiReport()

    header = raw_bytes[:4]

    # Mach-O (thin or universal/fat)
    if header in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    ):
        try:
            _fat_owner, macho = _select_macho_binary(path)
            if macho is not None:
                return _extract_itanium_rtti(macho, raw_bytes, max_classes=max_classes)
        except Exception:
            return CppRttiReport()
        return CppRttiReport()

    # Guard against truncated ELF headers before handing off to LIEF
    if header == b"\x7fELF":
        ei_class = raw_bytes[4] if len(raw_bytes) > 4 else 0
        min_len = 64 if ei_class == 2 else 52
        if len(raw_bytes) < min_len:
            return CppRttiReport()

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            parsed = lief.parse(str(path))
    except Exception:
        return CppRttiReport()

    if isinstance(parsed, lief.PE.Binary):
        try:
            return _extract_msvc_rtti(parsed, raw_bytes, max_classes=max_classes)
        except Exception:
            return CppRttiReport()

    if isinstance(parsed, (lief.ELF.Binary, lief.MachO.Binary)):
        try:
            return _extract_itanium_rtti(parsed, raw_bytes, max_classes=max_classes)
        except Exception:
            return CppRttiReport()

    return CppRttiReport()
