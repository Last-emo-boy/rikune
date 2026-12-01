"""Unified PE / ELF / Mach-O / WebAssembly static metadata parser."""

from __future__ import annotations

import math
import platform
import struct
import warnings
from pathlib import Path
from typing import Any, Literal

import lief

from rikune.core.models import BinaryMetadata, ExportEntry, ImportEntry, SectionInfo
from rikune.static.wasm_parser import parse_wasm_bytes

lief.logging.disable()


def _as_str(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")
    return value.rstrip("\x00")


def _calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 4)


def _normalize_arch(raw_name: str) -> tuple[str, int]:
    s = raw_name.lower()
    if "aarch64" in s or "arm64" in s:
        return "arm64", 64
    if "x86_64" in s or "amd64" in s or "x64" in s:
        return "x86_64", 64
    if "i386" in s or "x86" in s:
        return "x86", 32
    if "arm" in s:
        return "arm", 32
    if "riscv64" in s:
        return "riscv64", 64
    if "riscv" in s:
        return "riscv32", 32
    if "mips" in s:
        return "mips", 32
    if not s or s.isdigit():
        return "unknown", 0
    return s, 0


def _detect_compiler_hints(raw_bytes: bytes, section_names: list[str]) -> list[str]:
    hints: list[str] = []
    markers = [
        (b"Go build ID:", "go"),
        (b"runtime.main", "go"),
        (b"rustc/", "rust"),
        (b".rustc", "rust"),
        (b"GCC: (", "gcc"),
        (b"Mingw-w64", "mingw-w64"),
        (b"__getmainargs", "mingw-w64"),
        (b"__setusermatherr", "mingw-w64"),
        (b"Apple clang version", "clang"),
        (b"clang version", "clang"),
        (b"Rich", "msvc"),
        (b"UPX!", "upx"),
        (b"PyInstaller", "pyinstaller"),
        (b"mscoree.dll", "dotnet"),
        (b"BSJB", "dotnet"),
    ]
    sample = raw_bytes[: 4 * 1024 * 1024]
    for needle, label in markers:
        if needle in sample and label not in hints:
            hints.append(label)
    lower_secs = {n.lower() for n in section_names}
    if any(n.startswith("upx") for n in lower_secs) and "upx" not in hints:
        hints.append("upx")
    if ".gopclntab" in lower_secs and "go" not in hints:
        hints.append("go")
    if ".crt" in lower_secs and "mingw-w64" not in hints:
        hints.append("mingw-w64")
    return hints


_MAX_PDATA_FUNCTIONS = 10_000
_MAX_PDATA_FUNC_SIZE = 0x1000000
_INLINE_PDATA_LIMIT = 32


def _extract_pe64_pdata(
    binary: lief.PE.Binary,
    raw_bytes: bytes,
    image_base: int,
    *,
    max_entries: int = _MAX_PDATA_FUNCTIONS,
) -> list[dict[str, Any]]:
    """Parse PE32+ .pdata RUNTIME_FUNCTION records (12-byte begin/end/unwind RVAs)."""
    if binary.optional_header.magic != lief.PE.PE_TYPE.PE32_PLUS:
        return []

    pdata_bytes = b""
    try:
        exc_dir = binary.data_directory(lief.PE.DataDirectory.TYPES.EXCEPTION_TABLE)
    except Exception:
        exc_dir = None

    if exc_dir is not None and exc_dir.rva > 0 and exc_dir.size >= 12:
        try:
            file_off = binary.rva_to_offset(int(exc_dir.rva))
        except Exception:
            file_off = -1
        if isinstance(file_off, int) and 0 <= file_off < len(raw_bytes):
            end_off = min(len(raw_bytes), file_off + int(exc_dir.size))
            pdata_bytes = raw_bytes[file_off:end_off]

    if len(pdata_bytes) < 12:
        for sec in binary.sections:
            if _as_str(sec.name).lower() == ".pdata":
                sec_off = int(sec.offset)
                sec_raw_size = int(sec.size)
                sec_vsize = int(sec.virtual_size)
                read_len = min(sec_vsize, sec_raw_size) if sec_vsize > 0 else sec_raw_size
                if 0 <= sec_off < len(raw_bytes) and read_len >= 12:
                    pdata_bytes = raw_bytes[sec_off : min(len(raw_bytes), sec_off + read_len)]
                break

    if len(pdata_bytes) < 12:
        return []

    entries: list[dict[str, Any]] = []
    seen_addrs: set[int] = set()
    limit_bytes = (len(pdata_bytes) // 12) * 12
    for off in range(0, limit_bytes, 12):
        begin_rva, end_rva, _unwind_rva = struct.unpack_from("<III", pdata_bytes, off)
        if not (0 < begin_rva < end_rva):
            continue
        func_size = end_rva - begin_rva
        if func_size > _MAX_PDATA_FUNC_SIZE:
            continue
        va = image_base + begin_rva
        if va in seen_addrs:
            continue
        seen_addrs.add(va)
        entries.append(
            {
                "address": va,
                "size": func_size,
                "name": f"pdata_{va:x}",
            }
        )
        if len(entries) >= max_entries:
            break

    return entries


def extract_pe64_pdata(
    path: Path,
    metadata: BinaryMetadata | None = None,
    *,
    max_entries: int = _MAX_PDATA_FUNCTIONS,
) -> list[dict[str, Any]]:
    """On-demand parser for PE32+ .pdata RUNTIME_FUNCTION entries."""
    if metadata is not None:
        if metadata.file_format != "pe":
            return []
        if metadata.bits and metadata.bits != 64:
            return []

    raw_bytes = path.read_bytes()
    if not raw_bytes.startswith(b"MZ"):
        return []

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        parsed = lief.parse(str(path))
    if not isinstance(parsed, lief.PE.Binary):
        return []

    image_base = (
        int(metadata.image_base)
        if metadata is not None and metadata.image_base
        else int(parsed.optional_header.imagebase)
    )
    return _extract_pe64_pdata(parsed, raw_bytes, image_base, max_entries=max_entries)


def _parse_pe(binary: lief.PE.Binary, raw_bytes: bytes) -> BinaryMetadata:
    machine = str(binary.header.machine)
    arch, bits = _normalize_arch(machine)
    if bits == 0:
        bits = 64 if binary.optional_header.magic == lief.PE.PE_TYPE.PE32_PLUS else 32

    image_base = int(binary.optional_header.imagebase)

    sections: list[SectionInfo] = []
    for sec in binary.sections:
        chars = sec.characteristics
        perms = ""
        perms += "r" if chars & 0x40000000 else "-"
        perms += "w" if chars & 0x80000000 else "-"
        perms += "x" if chars & 0x20000000 else "-"
        sections.append(
            SectionInfo(
                name=_as_str(sec.name),
                virtual_address=int(image_base + sec.virtual_address),
                virtual_size=int(sec.virtual_size),
                raw_offset=int(sec.offset),
                raw_size=int(sec.size),
                entropy=round(float(sec.entropy), 4),
                permissions=perms,
            )
        )

    imports: list[ImportEntry] = []
    libraries: list[str] = []
    for imp in binary.imports:
        lib_name = _as_str(imp.name)
        libraries.append(lib_name)
        for entry in imp.entries:
            fn_name = _as_str(entry.name) or f"ordinal_{entry.ordinal}"
            raw_iat = int(getattr(entry, "iat_address", 0) or 0)
            if raw_iat > 0:
                iat_va: int | None = raw_iat if raw_iat >= image_base else image_base + raw_iat
            else:
                iat_va = None
            imports.append(
                ImportEntry(
                    library=lib_name,
                    name=fn_name,
                    address=iat_va,
                )
            )

    exports: list[ExportEntry] = []
    if binary.has_exports:
        exp = binary.get_export()
        if exp is not None:
            for e in exp.entries:
                exports.append(
                    ExportEntry(
                        name=_as_str(e.name) or f"ordinal_{e.ordinal}",
                        address=int(image_base + e.address),
                        ordinal=int(e.ordinal),
                    )
                )

    dll_chars = int(binary.optional_header.dll_characteristics)
    is_pie = bool(dll_chars & 0x0040)
    is_nx = bool(dll_chars & 0x0100)
    has_canary = bool(binary.has_configuration and getattr(binary.load_configuration, "security_cookie", 0))

    pdata_functions = _extract_pe64_pdata(binary, raw_bytes, image_base)

    tls_callbacks: list[int] = []
    if binary.has_tls:
        try:
            tls_obj = binary.tls
            raw_cbs = getattr(tls_obj, "callbacks", None) or []
            tls_callbacks = [int(cb) for cb in list(raw_cbs)[:16] if int(cb) > 0]
        except Exception:
            tls_callbacks = []

    extra: dict[str, Any] = {
        "subsystem": str(binary.optional_header.subsystem),
        "has_signature": bool(getattr(binary, "has_signatures", False)),
        "has_tls": bool(binary.has_tls),
        "has_debug": bool(binary.has_debug),
        "timestamp": int(binary.header.time_date_stamps),
        "pdata_function_count": len(pdata_functions),
        "pdata_sample": pdata_functions[:16],
    }
    if len(pdata_functions) <= _INLINE_PDATA_LIMIT:
        extra["pdata_functions"] = pdata_functions
    if tls_callbacks:
        extra["tls_callbacks"] = tls_callbacks

    return BinaryMetadata(
        file_format="pe",
        arch=arch,
        bits=bits,
        endianness="little",
        entry_point=int(image_base + binary.optional_header.addressof_entrypoint),
        image_base=image_base,
        is_pie=is_pie,
        is_nx=is_nx,
        has_canary=has_canary,
        is_stripped=not bool(binary.has_debug),
        compiler_hints=_detect_compiler_hints(raw_bytes, [s.name for s in sections]),
        sections=sections,
        imports=imports,
        exports=exports,
        libraries=libraries,
        extra=extra,
    )


def _parse_truncated_elf(raw_bytes: bytes) -> BinaryMetadata:
    ei_class = raw_bytes[4] if len(raw_bytes) > 4 else 0
    ei_data = raw_bytes[5] if len(raw_bytes) > 5 else 1
    bits = 64 if ei_class == 2 else (32 if ei_class == 1 else 0)
    endianness: Literal["little", "big"] = "big" if ei_data == 2 else "little"
    return BinaryMetadata(
        file_format="elf",
        arch="unknown",
        bits=bits,
        endianness=endianness,
        compiler_hints=_detect_compiler_hints(raw_bytes, []),
        extra={"raw_entropy": _calc_entropy(raw_bytes), "truncated": True},
    )


def _parse_elf(binary: lief.ELF.Binary, raw_bytes: bytes) -> BinaryMetadata:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        raw_machine = str(binary.header.machine_type)
        identity_class = binary.header.identity_class
        identity_data = binary.header.identity_data
        raw_file_type = str(binary.header.file_type)

    arch, bits = _normalize_arch(raw_machine)
    if bits == 0:
        bits = 64 if identity_class == lief.ELF.Header.CLASS.ELF64 else 32
    endianness: Literal["little", "big"] = (
        "big" if identity_data == lief.ELF.Header.ELF_DATA.MSB else "little"
    )

    sections: list[SectionInfo] = []
    for sec in binary.sections:
        sec_name = _as_str(sec.name)
        if not sec_name and sec.size == 0:
            continue
        flags = int(sec.flags)
        perms = "r"
        perms += "w" if flags & 0x1 else "-"
        perms += "x" if flags & 0x4 else "-"
        is_nobits = sec.type == lief.ELF.Section.TYPE.NOBITS
        sections.append(
            SectionInfo(
                name=sec_name,
                virtual_address=int(sec.virtual_address),
                virtual_size=int(sec.size),
                raw_offset=0 if is_nobits else int(sec.file_offset),
                raw_size=0 if is_nobits else int(sec.size),
                entropy=0.0 if is_nobits else round(float(sec.entropy), 4),
                permissions=perms,
            )
        )

    imports = [
        ImportEntry(library="", name=_as_str(sym.name), address=int(sym.value) if sym.value else None)
        for sym in binary.imported_functions
        if _as_str(sym.name)
    ]
    exports = [
        ExportEntry(name=_as_str(sym.name), address=int(sym.value))
        for sym in binary.exported_functions
        if _as_str(sym.name)
    ]
    libraries = [str(lib) for lib in binary.libraries]
    all_import_names = {i.name for i in imports}
    has_canary = "__stack_chk_fail" in all_import_names
    is_stripped = not any(s.name == ".symtab" for s in sections)

    return BinaryMetadata(
        file_format="elf",
        arch=arch,
        bits=bits,
        endianness=endianness,
        entry_point=int(binary.entrypoint),
        image_base=int(binary.imagebase),
        is_pie=bool(binary.is_pie),
        is_nx=bool(binary.has_nx),
        has_canary=has_canary,
        is_stripped=is_stripped,
        compiler_hints=_detect_compiler_hints(raw_bytes, [s.name for s in sections]),
        sections=sections,
        imports=imports,
        exports=exports,
        libraries=libraries,
        extra={
            "file_type": raw_file_type,
            "interpreter": str(binary.interpreter) if binary.has_interpreter else None,
        },
    )


def _select_macho_slice(
    path: Path,
) -> tuple[lief.MachO.FatBinary | None, lief.MachO.Binary | None, list[str]]:
    fat = lief.MachO.parse(str(path))
    if fat is None or len(fat) == 0:
        return None, None, []
    slices = [str(b.header.cpu_type) for b in fat]
    host_machine = platform.machine().lower()
    want_arm64 = "arm64" in host_machine or "aarch64" in host_machine
    for candidate in fat:
        cpu = str(candidate.header.cpu_type).lower()
        if want_arm64 and "arm64" in cpu:
            return fat, candidate, slices
        if not want_arm64 and "x86_64" in cpu:
            return fat, candidate, slices
    return fat, fat[0], slices


def _parse_macho(binary: lief.MachO.Binary, raw_bytes: bytes, slices: list[str]) -> BinaryMetadata:
    arch, bits = _normalize_arch(str(binary.header.cpu_type))
    if bits == 0:
        bits = 64

    sections: list[SectionInfo] = []
    for sec in binary.sections:
        seg = sec.segment
        init_prot = int(seg.init_protection) if seg is not None else 0
        perms = ""
        perms += "r" if init_prot & 1 else "-"
        perms += "w" if init_prot & 2 else "-"
        perms += "x" if init_prot & 4 else "-"
        seg_name = _as_str(sec.segment_name)
        sec_name = _as_str(sec.name)
        sections.append(
            SectionInfo(
                name=f"{seg_name}.{sec_name}" if seg_name else sec_name,
                virtual_address=int(sec.virtual_address),
                virtual_size=int(sec.size),
                raw_offset=int(sec.offset),
                raw_size=int(sec.size),
                entropy=round(float(sec.entropy), 4),
                permissions=perms,
            )
        )

    imports = [
        ImportEntry(library="", name=_as_str(sym.name), address=int(sym.value) if sym.value else None)
        for sym in binary.imported_functions
        if _as_str(sym.name)
    ]
    exports = [
        ExportEntry(name=_as_str(sym.name), address=int(sym.value))
        for sym in binary.exported_functions
        if _as_str(sym.name)
    ]
    libraries = [getattr(lib, "name", str(lib)) for lib in binary.libraries]
    import_names = {i.name for i in imports}
    has_canary = "___stack_chk_fail" in import_names or "__stack_chk_fail" in import_names
    has_symtab = bool(getattr(binary, "has_symbol_command", False)) and len(list(binary.symbols)) > len(imports)

    return BinaryMetadata(
        file_format="macho",
        arch=arch,
        bits=bits,
        endianness="little",
        entry_point=int(binary.entrypoint),
        image_base=int(binary.imagebase),
        is_pie=bool(binary.is_pie),
        is_nx=bool(binary.has_nx),
        has_canary=has_canary,
        is_stripped=not has_symtab,
        compiler_hints=_detect_compiler_hints(raw_bytes, [s.name for s in sections]),
        sections=sections,
        imports=imports,
        exports=exports,
        libraries=libraries,
        extra={
            "file_type": str(binary.header.file_type),
            "has_code_signature": bool(binary.has_code_signature),
            "slices": slices,
        },
    )


def parse_binary_metadata(path: Path) -> BinaryMetadata:
    """Parse PE, ELF, Mach-O, or WebAssembly metadata; gracefully fall back to raw metadata."""
    raw_bytes = path.read_bytes()
    header = raw_bytes[:16]

    if header.startswith(b"\x00asm"):
        try:
            return parse_wasm_bytes(raw_bytes)
        except ValueError:
            pass

    if header[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    ):
        _fat_owner, macho, slices = _select_macho_slice(path)
        if macho is not None:
            return _parse_macho(macho, raw_bytes, slices)

    if header[:4] == b"\x7fELF":
        ei_class = raw_bytes[4] if len(raw_bytes) > 4 else 0
        min_elf_len = 64 if ei_class == 2 else 52
        if len(raw_bytes) < min_elf_len:
            return _parse_truncated_elf(raw_bytes)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        parsed = lief.parse(str(path))
    if isinstance(parsed, lief.PE.Binary):
        return _parse_pe(parsed, raw_bytes)
    if isinstance(parsed, lief.ELF.Binary):
        return _parse_elf(parsed, raw_bytes)
    if isinstance(parsed, lief.MachO.Binary):
        return _parse_macho(parsed, raw_bytes, [str(parsed.header.cpu_type)])
    if header[:4] == b"\x7fELF":
        return _parse_truncated_elf(raw_bytes)

    return BinaryMetadata(
        file_format="raw",
        arch="unknown",
        bits=0,
        endianness="little",
        compiler_hints=_detect_compiler_hints(raw_bytes, []),
        extra={"raw_entropy": _calc_entropy(raw_bytes)},
    )
