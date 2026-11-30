"""Zero-dependency WebAssembly (.wasm) binary static metadata parser."""

from __future__ import annotations

import math
import struct
from pathlib import Path
from typing import Any

from rikune.core.models import BinaryMetadata, ExportEntry, ImportEntry, SectionInfo

WASM_MAGIC = b"\x00asm"
WASM_SUPPORTED_VERSION = 1

_SECTION_NAMES: dict[int, str] = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data_count",
}

_VALTYPES: dict[int, str] = {
    0x7F: "i32",
    0x7E: "i64",
    0x7D: "f32",
    0x7C: "f64",
    0x7B: "v128",
    0x70: "funcref",
    0x6F: "externref",
}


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


def _read_uleb128(data: bytes, offset: int, end: int, *, max_bits: int = 32) -> tuple[int, int]:
    result = 0
    shift = 0
    max_bytes = (max_bits + 6) // 7
    for _ in range(max_bytes):
        if offset >= end:
            raise ValueError(f"Truncated ULEB128 at offset 0x{offset:x}")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7
    raise ValueError(f"Overlong ULEB128 exceeding {max_bits} bits at offset 0x{offset:x}")


def _read_name(data: bytes, offset: int, end: int) -> tuple[str, int]:
    length, offset = _read_uleb128(data, offset, end)
    if offset + length > end:
        raise ValueError(f"Truncated UTF-8 name of {length} bytes at offset 0x{offset:x}")
    return data[offset : offset + length].decode("utf-8", errors="replace"), offset + length


def _skip_limits(data: bytes, offset: int, end: int) -> int:
    if offset >= end:
        raise ValueError("Truncated WebAssembly limits")
    flags = data[offset]
    offset += 1
    _, offset = _read_uleb128(data, offset, end)
    if flags & 0x01:
        _, offset = _read_uleb128(data, offset, end)
    return offset


def _parse_type_section(data: bytes, start: int, end: int) -> list[str]:
    count, pos = _read_uleb128(data, start, end)
    signatures: list[str] = []
    for _ in range(count):
        if pos >= end or data[pos] != 0x60:
            break
        pos += 1
        param_count, pos = _read_uleb128(data, pos, end)
        if pos + param_count > end:
            break
        params = [_VALTYPES.get(b, f"0x{b:02x}") for b in data[pos : pos + param_count]]
        pos += param_count

        result_count, pos = _read_uleb128(data, pos, end)
        if pos + result_count > end:
            break
        results = [_VALTYPES.get(b, f"0x{b:02x}") for b in data[pos : pos + result_count]]
        pos += result_count

        signatures.append(f"({', '.join(params)}) -> ({', '.join(results)})")
    return signatures


def _parse_import_section(
    data: bytes,
    start: int,
    end: int,
) -> tuple[list[ImportEntry], list[str], int]:
    count, pos = _read_uleb128(data, start, end)
    imports: list[ImportEntry] = []
    libraries: list[str] = []
    seen_libs: set[str] = set()
    imported_func_count = 0

    for _ in range(count):
        if pos >= end:
            break
        module, pos = _read_name(data, pos, end)
        field, pos = _read_name(data, pos, end)
        if pos >= end:
            break
        kind = data[pos]
        pos += 1

        if module and module not in seen_libs:
            seen_libs.add(module)
            libraries.append(module)

        if kind == 0x00:  # func
            _, pos = _read_uleb128(data, pos, end)
            imported_func_count += 1
            imports.append(ImportEntry(library=module, name=field, address=None))
        elif kind == 0x01:  # table
            if pos >= end:
                break
            pos += 1  # elemtype
            pos = _skip_limits(data, pos, end)
        elif kind == 0x02:  # memory
            pos = _skip_limits(data, pos, end)
        elif kind == 0x03:  # global
            if pos + 2 > end:
                break
            pos += 2  # valtype + mutability
        elif kind == 0x04:  # tag (exception handling)
            if pos >= end:
                break
            pos += 1  # attribute
            _, pos = _read_uleb128(data, pos, end)
        else:
            break

    return imports, libraries, imported_func_count


def _parse_function_section(data: bytes, start: int, end: int) -> list[int]:
    count, pos = _read_uleb128(data, start, end)
    type_indices: list[int] = []
    for _ in range(count):
        if pos >= end:
            break
        type_idx, pos = _read_uleb128(data, pos, end)
        type_indices.append(type_idx)
    return type_indices


def _parse_export_section(data: bytes, start: int, end: int) -> list[tuple[str, int]]:
    count, pos = _read_uleb128(data, start, end)
    func_exports: list[tuple[str, int]] = []
    for _ in range(count):
        if pos >= end:
            break
        name, pos = _read_name(data, pos, end)
        if pos >= end:
            break
        kind = data[pos]
        pos += 1
        index, pos = _read_uleb128(data, pos, end)
        if kind == 0x00:
            func_exports.append((name, index))
    return func_exports


def _parse_code_section(data: bytes, start: int, end: int) -> list[tuple[int, int]]:
    count, pos = _read_uleb128(data, start, end)
    bodies: list[tuple[int, int]] = []
    for _ in range(count):
        if pos >= end:
            break
        body_size, body_offset = _read_uleb128(data, pos, end)
        body_end = min(end, body_offset + body_size)
        # Advance past vec(locals) so address aligns with the first executable instruction (matching Rizin).
        code_start = body_offset
        try:
            local_decl_count, lpos = _read_uleb128(data, body_offset, body_end)
            for _ in range(local_decl_count):
                _, lpos = _read_uleb128(data, lpos, body_end)
                if lpos >= body_end:
                    raise ValueError("Truncated local type")
                lpos += 1  # valtype byte
            if body_offset <= lpos < body_end:
                code_start = lpos
        except ValueError:
            code_start = body_offset
        bodies.append((code_start, body_end - code_start))
        pos = body_end
    return bodies


def _detect_wasm_compiler_hints(raw_bytes: bytes, custom_sections: list[str]) -> list[str]:
    hints: list[str] = []
    sample = raw_bytes[: 4 * 1024 * 1024]
    markers = (
        (b"rustc", "rust"),
        (b"clang", "clang"),
        (b"emscripten", "emscripten"),
        (b"wasm-bindgen", "rust"),
        (b"TinyGo", "go"),
    )
    for needle, label in markers:
        if needle in sample and label not in hints:
            hints.append(label)
    if any("rust" in name.lower() for name in custom_sections) and "rust" not in hints:
        hints.append("rust")
    return hints


def parse_wasm_bytes(raw_bytes: bytes) -> BinaryMetadata:
    """Parse a WebAssembly binary buffer into BinaryMetadata."""
    if len(raw_bytes) < 8 or raw_bytes[:4] != WASM_MAGIC:
        raise ValueError("Invalid WebAssembly binary: missing \\x00asm magic header.")

    (version,) = struct.unpack_from("<I", raw_bytes, 4)
    if version != WASM_SUPPORTED_VERSION:
        raise ValueError(
            f"Unsupported WebAssembly version {version} (expected {WASM_SUPPORTED_VERSION})."
        )

    sections: list[SectionInfo] = []
    custom_sections: list[str] = []
    type_signatures: list[str] = []
    imports: list[ImportEntry] = []
    libraries: list[str] = []
    imported_func_count = 0
    func_type_indices: list[int] = []
    raw_func_exports: list[tuple[str, int]] = []
    code_bodies: list[tuple[int, int]] = []

    pos = 8
    total_len = len(raw_bytes)
    while pos < total_len:
        sec_id = raw_bytes[pos]
        pos += 1
        try:
            sec_size, payload_offset = _read_uleb128(raw_bytes, pos, total_len)
        except ValueError:
            break

        payload_end = min(total_len, payload_offset + sec_size)
        payload = raw_bytes[payload_offset:payload_end]

        if sec_id == 0:
            try:
                custom_name, _ = _read_name(raw_bytes, payload_offset, payload_end)
            except ValueError:
                custom_name = ""
            if custom_name:
                custom_sections.append(custom_name)
                sec_name = f"custom:{custom_name}"
            else:
                sec_name = "custom"
        else:
            sec_name = _SECTION_NAMES.get(sec_id, f"section_{sec_id}")

        perms = "r-x" if sec_id == 10 else ("rw-" if sec_id == 11 else "r--")
        sections.append(
            SectionInfo(
                name=sec_name,
                virtual_address=payload_offset,
                virtual_size=len(payload),
                raw_offset=payload_offset,
                raw_size=len(payload),
                entropy=_calc_entropy(payload),
                permissions=perms,
            )
        )

        try:
            if sec_id == 1:
                type_signatures.extend(_parse_type_section(raw_bytes, payload_offset, payload_end))
            elif sec_id == 2:
                sec_imports, sec_libs, sec_imp_funcs = _parse_import_section(
                    raw_bytes, payload_offset, payload_end
                )
                imports.extend(sec_imports)
                for lib in sec_libs:
                    if lib not in libraries:
                        libraries.append(lib)
                imported_func_count += sec_imp_funcs
            elif sec_id == 3:
                func_type_indices.extend(
                    _parse_function_section(raw_bytes, payload_offset, payload_end)
                )
            elif sec_id == 7:
                raw_func_exports.extend(
                    _parse_export_section(raw_bytes, payload_offset, payload_end)
                )
            elif sec_id == 10:
                code_bodies.extend(_parse_code_section(raw_bytes, payload_offset, payload_end))
        except ValueError:
            pass

        pos = payload_end

    exported_func_names: dict[int, str] = {}
    exports: list[ExportEntry] = []
    for exp_name, func_idx in raw_func_exports:
        exported_func_names.setdefault(func_idx, exp_name)
        def_idx = func_idx - imported_func_count
        body_offset = code_bodies[def_idx][0] if 0 <= def_idx < len(code_bodies) else 0
        exports.append(ExportEntry(name=exp_name, address=body_offset, ordinal=func_idx))

    wasm_functions: list[dict[str, Any]] = []
    for def_idx, (body_offset, body_size) in enumerate(code_bodies):
        func_idx = imported_func_count + def_idx
        signature: str | None = None
        if def_idx < len(func_type_indices):
            type_idx = func_type_indices[def_idx]
            if 0 <= type_idx < len(type_signatures):
                signature = type_signatures[type_idx]
        wasm_functions.append(
            {
                "index": func_idx,
                "name": exported_func_names.get(func_idx, f"func_{func_idx}"),
                "address": body_offset,
                "size": body_size,
                "signature": signature,
            }
        )

    entry_point = 0
    for exp in exports:
        if exp.address > 0:
            entry_point = exp.address
            break
    if entry_point == 0 and code_bodies:
        entry_point = code_bodies[0][0]

    return BinaryMetadata(
        file_format="wasm",
        arch="wasm32",
        bits=32,
        endianness="little",
        entry_point=entry_point,
        image_base=0,
        is_pie=False,
        is_nx=True,
        has_canary=False,
        is_stripped="name" not in custom_sections,
        compiler_hints=_detect_wasm_compiler_hints(raw_bytes, custom_sections),
        sections=sections,
        imports=imports,
        exports=exports,
        libraries=libraries,
        extra={
            "wasm_version": version,
            "custom_sections": custom_sections,
            "imported_function_count": imported_func_count,
            "defined_function_count": len(code_bodies),
            "wasm_functions": wasm_functions,
        },
    )


def parse_wasm_file(path: Path) -> BinaryMetadata:
    """Read a WebAssembly file from disk and parse its static metadata."""
    return parse_wasm_bytes(path.read_bytes())
