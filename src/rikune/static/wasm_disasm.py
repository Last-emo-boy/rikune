"""Pure-Python WebAssembly 1.0 disassembler and offline stack-machine micro-interpreter."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from rikune.static.wasm_parser import (
    _VALTYPES,
    WASM_MAGIC,
    WASM_SUPPORTED_VERSION,
    _read_name,
    _read_uleb128,
)

_WASM_PAGE_SIZE = 65536
_MAX_MEMORY_PAGES = 256  # 16 MiB safety cap for offline emulation
_MAX_CALL_DEPTH = 128

_MASK32 = 0xFFFFFFFF
_MASK64 = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# Public Pydantic Models
# ---------------------------------------------------------------------------


class WasmDisasmInsn(BaseModel):
    offset: int
    opcode: int
    mnemonic: str
    operands: str
    comment: str | None = None


class WasmFunctionDisasm(BaseModel):
    func_index: int
    name: str
    signature: str
    locals: list[str] = Field(default_factory=list)
    instructions: list[WasmDisasmInsn] = Field(default_factory=list)


class WasmEmulationResult(BaseModel):
    ok: bool
    func_name: str
    func_index: int
    return_values: list[int] = Field(default_factory=list)
    steps_executed: int = 0
    memory_reads: dict[str, dict[str, Any]] = Field(default_factory=dict)
    memory_writes_count: int = 0
    error: str | None = None


# ---------------------------------------------------------------------------
# Internal Module & Instruction Structures
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _WasmFuncType:
    params: list[str]
    results: list[str]

    @property
    def signature(self) -> str:
        return f"({', '.join(self.params)}) -> ({', '.join(self.results)})"


@dataclass(slots=True)
class _WasmGlobal:
    valtype: str
    mutable: bool
    init_value: int


@dataclass(slots=True)
class _WasmDataSegment:
    mem_index: int
    offset: int
    data: bytes


@dataclass(slots=True)
class _WasmCodeBody:
    locals: list[str]
    code_offset: int
    bytecode: bytes


@dataclass(slots=True)
class _WasmModule:
    types: list[_WasmFuncType] = field(default_factory=list)
    imported_func_count: int = 0
    imported_func_names: dict[int, str] = field(default_factory=dict)
    imported_func_types: list[int] = field(default_factory=list)
    func_type_indices: list[int] = field(default_factory=list)
    memory_min_pages: int = 0
    memory_max_pages: int | None = None
    has_memory: bool = False
    globals: list[_WasmGlobal] = field(default_factory=list)
    func_exports: dict[str, int] = field(default_factory=dict)
    func_names: dict[int, str] = field(default_factory=dict)
    code_bodies: list[_WasmCodeBody] = field(default_factory=list)
    data_segments: list[_WasmDataSegment] = field(default_factory=list)

    def get_func_name(self, func_idx: int) -> str:
        if func_idx in self.func_names:
            return self.func_names[func_idx]
        if func_idx in self.imported_func_names:
            return self.imported_func_names[func_idx]
        return f"func_{func_idx}"

    def get_func_type(self, func_idx: int) -> _WasmFuncType:
        if func_idx < self.imported_func_count:
            t_idx = self.imported_func_types[func_idx]
        else:
            def_idx = func_idx - self.imported_func_count
            if def_idx < 0 or def_idx >= len(self.func_type_indices):
                raise ValueError(f"Function index {func_idx} out of range")
            t_idx = self.func_type_indices[def_idx]
        if t_idx < 0 or t_idx >= len(self.types):
            raise ValueError(f"Type index {t_idx} out of range for function {func_idx}")
        return self.types[t_idx]


@dataclass(slots=True)
class _DecodedInsn:
    offset: int
    opcode: int
    mnemonic: str
    operands: str
    comment: str | None = None
    imm_a: int = 0
    imm_b: int = 0
    br_targets: tuple[int, ...] = ()
    block_params: int = 0
    block_results: int = 0
    end_idx: int = -1
    else_idx: int = -1


@dataclass(slots=True)
class _Label:
    kind: str  # "func" | "block" | "loop" | "if"
    start_pc: int
    end_pc: int
    stack_height: int
    param_arity: int
    result_arity: int


@dataclass(slots=True)
class _CallFrame:
    func_idx: int
    insns: list[_DecodedInsn]
    locals: list[int]
    labels: list[_Label]
    pc: int
    result_types: list[str]
    return_stack_height: int


# ---------------------------------------------------------------------------
# LEB128 & Bit Helpers
# ---------------------------------------------------------------------------


def _read_sleb128(data: bytes, offset: int, end: int, *, max_bits: int = 32) -> tuple[int, int]:
    result = 0
    shift = 0
    max_bytes = (max_bits + 6) // 7
    for _ in range(max_bytes):
        if offset >= end:
            raise ValueError(f"Truncated SLEB128 at offset 0x{offset:x}")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if (byte & 0x80) == 0:
            if byte & 0x40:
                result |= -(1 << shift)
            return result, offset
    raise ValueError(f"Overlong SLEB128 exceeding {max_bits} bits at offset 0x{offset:x}")


def _u32(v: int) -> int:
    return v & _MASK32


def _s32(v: int) -> int:
    v &= _MASK32
    return v - 0x100000000 if (v & 0x80000000) else v


def _u64(v: int) -> int:
    return v & _MASK64


def _s64(v: int) -> int:
    v &= _MASK64
    return v - 0x10000000000000000 if (v & 0x8000000000000000) else v


def _trunc_div_s(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def _trunc_rem_s(a: int, b: int) -> int:
    r = abs(a) % abs(b)
    return -r if a < 0 else r


def _clz(v: int, bits: int) -> int:
    mask = (1 << bits) - 1
    u = v & mask
    return bits - u.bit_length()


def _ctz(v: int, bits: int) -> int:
    mask = (1 << bits) - 1
    u = v & mask
    if u == 0:
        return bits
    return (u & -u).bit_length() - 1


def _popcnt(v: int, bits: int) -> int:
    mask = (1 << bits) - 1
    return (v & mask).bit_count()


def _rotl(v: int, shift: int, bits: int) -> int:
    mask = (1 << bits) - 1
    u = v & mask
    s = shift & (bits - 1)
    if s == 0:
        return u
    return ((u << s) | (u >> (bits - s))) & mask


def _rotr(v: int, shift: int, bits: int) -> int:
    mask = (1 << bits) - 1
    u = v & mask
    s = shift & (bits - 1)
    if s == 0:
        return u
    return ((u >> s) | (u << (bits - s))) & mask


# ---------------------------------------------------------------------------
# Module Section Parser
# ---------------------------------------------------------------------------


def _read_limits(data: bytes, offset: int, end: int) -> tuple[int, int | None, int]:
    if offset >= end:
        raise ValueError("Truncated WebAssembly limits")
    flags = data[offset]
    offset += 1
    min_val, offset = _read_uleb128(data, offset, end)
    max_val: int | None = None
    if flags & 0x01:
        max_val, offset = _read_uleb128(data, offset, end)
    return min_val, max_val, offset


def _eval_const_expr(
    data: bytes,
    offset: int,
    end: int,
    globals_list: list[_WasmGlobal],
) -> tuple[int, int]:
    """Parse and evaluate a WASM constant expression (used in Global and Data sections)."""
    value = 0
    pos = offset
    while pos < end:
        op = data[pos]
        pos += 1
        if op == 0x0B:  # end
            return value, pos
        if op == 0x41:  # i32.const
            v, pos = _read_sleb128(data, pos, end, max_bits=32)
            value = _u32(v)
        elif op == 0x42:  # i64.const
            v, pos = _read_sleb128(data, pos, end, max_bits=64)
            value = _u64(v)
        elif op == 0x43:  # f32.const
            if pos + 4 > end:
                raise ValueError("Truncated f32.const in init expr")
            (value,) = struct.unpack_from("<I", data, pos)
            pos += 4
        elif op == 0x44:  # f64.const
            if pos + 8 > end:
                raise ValueError("Truncated f64.const in init expr")
            (value,) = struct.unpack_from("<Q", data, pos)
            pos += 8
        elif op == 0x23:  # global.get
            g_idx, pos = _read_uleb128(data, pos, end)
            value = globals_list[g_idx].init_value if 0 <= g_idx < len(globals_list) else 0
        elif op == 0xD0:  # ref.null
            if pos >= end:
                raise ValueError("Truncated ref.null in init expr")
            pos += 1
            value = 0
        elif op == 0xD2:  # ref.func
            value, pos = _read_uleb128(data, pos, end)
        else:
            raise ValueError(f"Unsupported opcode 0x{op:02x} in constant expression")
    raise ValueError("Unterminated constant expression (missing 0x0b end)")


def _parse_name_custom_section(data: bytes, start: int, end: int) -> dict[int, str]:
    """Best-effort parse of function names from the `name` custom section (subsection 1)."""
    names: dict[int, str] = {}
    try:
        sec_name, pos = _read_name(data, start, end)
        if sec_name != "name":
            return names
        while pos < end:
            sub_id = data[pos]
            pos += 1
            sub_size, sub_start = _read_uleb128(data, pos, end)
            sub_end = min(end, sub_start + sub_size)
            if sub_id == 1:  # function names
                count, p = _read_uleb128(data, sub_start, sub_end)
                for _ in range(count):
                    if p >= sub_end:
                        break
                    idx, p = _read_uleb128(data, p, sub_end)
                    fname, p = _read_name(data, p, sub_end)
                    if fname:
                        names[idx] = fname
            pos = sub_end
    except ValueError:
        pass
    return names


def _parse_wasm_module(data: bytes) -> _WasmModule:
    """Parse a WebAssembly 1.0 binary into an executable/disassemblable `_WasmModule`."""
    if len(data) < 8 or data[:4] != WASM_MAGIC:
        raise ValueError("Invalid WebAssembly binary: missing \\x00asm magic header.")
    (version,) = struct.unpack_from("<I", data, 4)
    if version != WASM_SUPPORTED_VERSION:
        raise ValueError(
            f"Unsupported WebAssembly version {version} (expected {WASM_SUPPORTED_VERSION})."
        )

    mod = _WasmModule()
    custom_func_names: dict[int, str] = {}
    pos = 8
    total = len(data)

    while pos < total:
        sec_id = data[pos]
        pos += 1
        sec_size, payload_start = _read_uleb128(data, pos, total)
        payload_end = min(total, payload_start + sec_size)

        if sec_id == 0:  # custom
            custom_func_names.update(_parse_name_custom_section(data, payload_start, payload_end))

        elif sec_id == 1:  # type
            count, p = _read_uleb128(data, payload_start, payload_end)
            for _ in range(count):
                if p >= payload_end or data[p] != 0x60:
                    raise ValueError(f"Expected 0x60 functype tag at 0x{p:x}")
                p += 1
                p_count, p = _read_uleb128(data, p, payload_end)
                if p + p_count > payload_end:
                    raise ValueError("Truncated functype params")
                params = [_VALTYPES.get(b, f"0x{b:02x}") for b in data[p : p + p_count]]
                p += p_count
                r_count, p = _read_uleb128(data, p, payload_end)
                if p + r_count > payload_end:
                    raise ValueError("Truncated functype results")
                results = [_VALTYPES.get(b, f"0x{b:02x}") for b in data[p : p + r_count]]
                p += r_count
                mod.types.append(_WasmFuncType(params=params, results=results))

        elif sec_id == 2:  # import
            count, p = _read_uleb128(data, payload_start, payload_end)
            for _ in range(count):
                if p >= payload_end:
                    break
                imp_mod, p = _read_name(data, p, payload_end)
                imp_field, p = _read_name(data, p, payload_end)
                if p >= payload_end:
                    break
                kind = data[p]
                p += 1
                if kind == 0x00:  # func
                    t_idx, p = _read_uleb128(data, p, payload_end)
                    f_idx = mod.imported_func_count
                    mod.imported_func_count += 1
                    mod.imported_func_types.append(t_idx)
                    mod.imported_func_names[f_idx] = f"{imp_mod}.{imp_field}" if imp_mod else imp_field
                elif kind == 0x01:  # table
                    p += 1  # reftype
                    _, _, p = _read_limits(data, p, payload_end)
                elif kind == 0x02:  # memory
                    min_p, max_p, p = _read_limits(data, p, payload_end)
                    if not mod.has_memory:
                        mod.has_memory = True
                        mod.memory_min_pages = min_p
                        mod.memory_max_pages = max_p
                elif kind == 0x03:  # global
                    if p + 2 > payload_end:
                        break
                    vtype = _VALTYPES.get(data[p], "i32")
                    mut = data[p + 1] != 0
                    p += 2
                    mod.globals.append(_WasmGlobal(valtype=vtype, mutable=mut, init_value=0))
                elif kind == 0x04:  # tag
                    p += 1
                    _, p = _read_uleb128(data, p, payload_end)
                else:
                    break

        elif sec_id == 3:  # function
            count, p = _read_uleb128(data, payload_start, payload_end)
            for _ in range(count):
                t_idx, p = _read_uleb128(data, p, payload_end)
                mod.func_type_indices.append(t_idx)

        elif sec_id == 5:  # memory
            count, p = _read_uleb128(data, payload_start, payload_end)
            for _ in range(count):
                min_p, max_p, p = _read_limits(data, p, payload_end)
                if not mod.has_memory:
                    mod.has_memory = True
                    mod.memory_min_pages = min_p
                    mod.memory_max_pages = max_p

        elif sec_id == 6:  # global
            count, p = _read_uleb128(data, payload_start, payload_end)
            for _ in range(count):
                if p + 2 > payload_end:
                    break
                vtype = _VALTYPES.get(data[p], "i32")
                mut = data[p + 1] != 0
                p += 2
                init_val, p = _eval_const_expr(data, p, payload_end, mod.globals)
                mod.globals.append(_WasmGlobal(valtype=vtype, mutable=mut, init_value=init_val))

        elif sec_id == 7:  # export
            count, p = _read_uleb128(data, payload_start, payload_end)
            for _ in range(count):
                if p >= payload_end:
                    break
                exp_name, p = _read_name(data, p, payload_end)
                if p >= payload_end:
                    break
                kind = data[p]
                p += 1
                idx, p = _read_uleb128(data, p, payload_end)
                if kind == 0x00:  # func
                    mod.func_exports[exp_name] = idx
                    mod.func_names.setdefault(idx, exp_name)

        elif sec_id == 10:  # code
            count, p = _read_uleb128(data, payload_start, payload_end)
            for _ in range(count):
                body_size, body_start = _read_uleb128(data, p, payload_end)
                body_end = min(payload_end, body_start + body_size)
                local_decl_count, lp = _read_uleb128(data, body_start, body_end)
                func_locals: list[str] = []
                for _ in range(local_decl_count):
                    n_loc, lp = _read_uleb128(data, lp, body_end)
                    if lp >= body_end:
                        raise ValueError("Truncated local valtype")
                    vtype = _VALTYPES.get(data[lp], f"0x{data[lp]:02x}")
                    lp += 1
                    func_locals.extend([vtype] * n_loc)
                mod.code_bodies.append(
                    _WasmCodeBody(
                        locals=func_locals,
                        code_offset=lp,
                        bytecode=data[lp:body_end],
                    )
                )
                p = body_end

        elif sec_id == 11:  # data
            count, p = _read_uleb128(data, payload_start, payload_end)
            for _ in range(count):
                if p >= payload_end:
                    break
                mode, p = _read_uleb128(data, p, payload_end)
                if mode == 0:  # active, memory 0
                    seg_off, p = _eval_const_expr(data, p, payload_end, mod.globals)
                    seg_len, p = _read_uleb128(data, p, payload_end)
                    if p + seg_len > payload_end:
                        raise ValueError("Truncated active data segment")
                    mod.data_segments.append(
                        _WasmDataSegment(mem_index=0, offset=seg_off, data=data[p : p + seg_len])
                    )
                    p += seg_len
                elif mode == 1:  # passive
                    seg_len, p = _read_uleb128(data, p, payload_end)
                    p = min(payload_end, p + seg_len)
                elif mode == 2:  # active with explicit memidx
                    mem_idx, p = _read_uleb128(data, p, payload_end)
                    seg_off, p = _eval_const_expr(data, p, payload_end, mod.globals)
                    seg_len, p = _read_uleb128(data, p, payload_end)
                    if p + seg_len > payload_end:
                        raise ValueError("Truncated active data segment")
                    mod.data_segments.append(
                        _WasmDataSegment(
                            mem_index=mem_idx, offset=seg_off, data=data[p : p + seg_len]
                        )
                    )
                    p += seg_len
                else:
                    raise ValueError(f"Unsupported data segment mode {mode}")

        pos = payload_end

    # Fill fallback names from custom `name` section without overriding exports
    for f_idx, cname in custom_func_names.items():
        mod.func_names.setdefault(f_idx, cname)

    return mod


def _resolve_target_func(mod: _WasmModule, target: str | int) -> int:
    total_funcs = mod.imported_func_count + len(mod.code_bodies)
    func_idx: int | None = None

    if isinstance(target, int) and not isinstance(target, bool):
        func_idx = target
    elif isinstance(target, str):
        key = target.strip()
        if key in mod.func_exports:
            func_idx = mod.func_exports[key]
        else:
            # Check custom function names
            for idx, fname in mod.func_names.items():
                if fname == key:
                    func_idx = idx
                    break
        if func_idx is None and key.startswith("func_") and key[5:].isdigit():
            func_idx = int(key[5:])
        if func_idx is None:
            if key.isdigit():
                func_idx = int(key)
            elif key.lower().startswith("0x"):
                try:
                    func_idx = int(key, 16)
                except ValueError:
                    func_idx = None

    if func_idx is None:
        raise ValueError(f"WASM function target not found: {target!r}")
    if func_idx < 0 or func_idx >= total_funcs:
        raise ValueError(
            f"WASM function index {func_idx} out of range (total functions: {total_funcs})"
        )
    if func_idx < mod.imported_func_count:
        raise ValueError(
            f"WASM function {func_idx} ({mod.get_func_name(func_idx)}) is an imported function with no bytecode body"
        )
    return func_idx


# ---------------------------------------------------------------------------
# Instruction Decoder & Control-Flow Linker
# ---------------------------------------------------------------------------

_SIMPLE_OPCODES: dict[int, str] = {
    0x00: "unreachable",
    0x01: "nop",
    0x05: "else",
    0x0B: "end",
    0x0F: "return",
    0x1A: "drop",
    0x1B: "select",
    # i32 comparisons
    0x45: "i32.eqz",
    0x46: "i32.eq",
    0x47: "i32.ne",
    0x48: "i32.lt_s",
    0x49: "i32.lt_u",
    0x4A: "i32.gt_s",
    0x4B: "i32.gt_u",
    0x4C: "i32.le_s",
    0x4D: "i32.le_u",
    0x4E: "i32.ge_s",
    0x4F: "i32.ge_u",
    # i64 comparisons
    0x50: "i64.eqz",
    0x51: "i64.eq",
    0x52: "i64.ne",
    0x53: "i64.lt_s",
    0x54: "i64.lt_u",
    0x55: "i64.gt_s",
    0x56: "i64.gt_u",
    0x57: "i64.le_s",
    0x58: "i64.le_u",
    0x59: "i64.ge_s",
    0x5A: "i64.ge_u",
    # i32 arithmetic & bitwise
    0x67: "i32.clz",
    0x68: "i32.ctz",
    0x69: "i32.popcnt",
    0x6A: "i32.add",
    0x6B: "i32.sub",
    0x6C: "i32.mul",
    0x6D: "i32.div_s",
    0x6E: "i32.div_u",
    0x6F: "i32.rem_s",
    0x70: "i32.rem_u",
    0x71: "i32.and",
    0x72: "i32.or",
    0x73: "i32.xor",
    0x74: "i32.shl",
    0x75: "i32.shr_s",
    0x76: "i32.shr_u",
    0x77: "i32.rotl",
    0x78: "i32.rotr",
    # i64 arithmetic & bitwise
    0x79: "i64.clz",
    0x7A: "i64.ctz",
    0x7B: "i64.popcnt",
    0x7C: "i64.add",
    0x7D: "i64.sub",
    0x7E: "i64.mul",
    0x7F: "i64.div_s",
    0x80: "i64.div_u",
    0x81: "i64.rem_s",
    0x82: "i64.rem_u",
    0x83: "i64.and",
    0x84: "i64.or",
    0x85: "i64.xor",
    0x86: "i64.shl",
    0x87: "i64.shr_s",
    0x88: "i64.shr_u",
    0x89: "i64.rotl",
    0x8A: "i64.rotr",
    # Conversions & sign-extensions
    0xA7: "i32.wrap_i64",
    0xAC: "i64.extend_i32_s",
    0xAD: "i64.extend_i32_u",
    0xC0: "i32.extend8_s",
    0xC1: "i32.extend16_s",
    0xC2: "i64.extend8_s",
    0xC3: "i64.extend16_s",
    0xC4: "i64.extend32_s",
}

_MEM_OPCODES: dict[int, str] = {
    0x28: "i32.load",
    0x29: "i64.load",
    0x2A: "f32.load",
    0x2B: "f64.load",
    0x2C: "i32.load8_s",
    0x2D: "i32.load8_u",
    0x2E: "i32.load16_s",
    0x2F: "i32.load16_u",
    0x30: "i64.load8_s",
    0x31: "i64.load8_u",
    0x32: "i64.load16_s",
    0x33: "i64.load16_u",
    0x34: "i64.load32_s",
    0x35: "i64.load32_u",
    0x36: "i32.store",
    0x37: "i64.store",
    0x38: "f32.store",
    0x39: "f64.store",
    0x3A: "i32.store8",
    0x3B: "i32.store16",
    0x3C: "i64.store8",
    0x3D: "i64.store16",
    0x3E: "i64.store32",
}

_ULEB_INDEX_OPCODES: dict[int, str] = {
    0x0C: "br",
    0x0D: "br_if",
    0x20: "local.get",
    0x21: "local.set",
    0x22: "local.tee",
    0x23: "global.get",
    0x24: "global.set",
}

_BLOCK_OPCODES: dict[int, str] = {
    0x02: "block",
    0x03: "loop",
    0x04: "if",
}


def _decode_blocktype(
    code: bytes,
    pos: int,
    end: int,
    mod: _WasmModule,
) -> tuple[str, int, int, int]:
    """Decode a blocktype immediate. Returns `(operands_str, param_arity, result_arity, next_pos)`."""
    if pos >= end:
        raise ValueError("Truncated blocktype")
    b = code[pos]
    if b == 0x40:
        return "", 0, 0, pos + 1
    if b in _VALTYPES:
        return f"(result {_VALTYPES[b]})", 0, 1, pos + 1
    type_idx, next_pos = _read_sleb128(code, pos, end, max_bits=33)
    if 0 <= type_idx < len(mod.types):
        ft = mod.types[type_idx]
        return f"(type {type_idx})", len(ft.params), len(ft.results), next_pos
    return f"(type {type_idx})", 0, 0, next_pos


def _decode_function_body(
    mod: _WasmModule,
    body: _WasmCodeBody,
    *,
    max_instructions: int | None = None,
) -> list[_DecodedInsn]:
    """Decode a function's bytecode into `_DecodedInsn` entries and link structured blocks."""
    code = body.bytecode
    base_off = body.code_offset
    end = len(code)
    pos = 0
    insns: list[_DecodedInsn] = []

    while pos < end:
        if max_instructions is not None and len(insns) >= max_instructions:
            break
        insn_off = base_off + pos
        op = code[pos]
        pos += 1

        if op in _SIMPLE_OPCODES:
            insns.append(
                _DecodedInsn(offset=insn_off, opcode=op, mnemonic=_SIMPLE_OPCODES[op], operands="")
            )
            continue

        if op in _BLOCK_OPCODES:
            bt_str, p_arity, r_arity, pos = _decode_blocktype(code, pos, end, mod)
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic=_BLOCK_OPCODES[op],
                    operands=bt_str,
                    block_params=p_arity,
                    block_results=r_arity,
                )
            )
            continue

        if op in _ULEB_INDEX_OPCODES:
            idx_val, pos = _read_uleb128(code, pos, end)
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic=_ULEB_INDEX_OPCODES[op],
                    operands=str(idx_val),
                    imm_a=idx_val,
                )
            )
            continue

        if op == 0x0E:  # br_table
            t_count, pos = _read_uleb128(code, pos, end)
            targets: list[int] = []
            for _ in range(t_count):
                lbl, pos = _read_uleb128(code, pos, end)
                targets.append(lbl)
            default_lbl, pos = _read_uleb128(code, pos, end)
            op_str = " ".join(str(t) for t in targets)
            op_str = f"{op_str} default={default_lbl}".strip()
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic="br_table",
                    operands=op_str,
                    imm_a=default_lbl,
                    br_targets=tuple(targets),
                )
            )
            continue

        if op == 0x10:  # call
            f_idx, pos = _read_uleb128(code, pos, end)
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic="call",
                    operands=str(f_idx),
                    comment=mod.get_func_name(f_idx),
                    imm_a=f_idx,
                )
            )
            continue

        if op == 0x11:  # call_indirect
            t_idx, pos = _read_uleb128(code, pos, end)
            tbl_idx, pos = _read_uleb128(code, pos, end)
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic="call_indirect",
                    operands=f"(type {t_idx}) (table {tbl_idx})",
                    imm_a=t_idx,
                    imm_b=tbl_idx,
                )
            )
            continue

        if op in _MEM_OPCODES:
            align, pos = _read_uleb128(code, pos, end)
            mem_off, pos = _read_uleb128(code, pos, end)
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic=_MEM_OPCODES[op],
                    operands=f"offset={mem_off} align={align}",
                    imm_a=align,
                    imm_b=mem_off,
                )
            )
            continue

        if op in (0x3F, 0x40):  # memory.size / memory.grow
            mem_idx, pos = _read_uleb128(code, pos, end)
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic="memory.size" if op == 0x3F else "memory.grow",
                    operands=str(mem_idx),
                    imm_a=mem_idx,
                )
            )
            continue

        if op == 0x41:  # i32.const
            val, pos = _read_sleb128(code, pos, end, max_bits=32)
            signed_v = _s32(val)
            comment = f"0x{_u32(val):x}" if abs(signed_v) >= 16 else None
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic="i32.const",
                    operands=str(signed_v),
                    comment=comment,
                    imm_a=_u32(val),
                )
            )
            continue

        if op == 0x42:  # i64.const
            val, pos = _read_sleb128(code, pos, end, max_bits=64)
            signed_v = _s64(val)
            comment = f"0x{_u64(val):x}" if abs(signed_v) >= 16 else None
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic="i64.const",
                    operands=str(signed_v),
                    comment=comment,
                    imm_a=_u64(val),
                )
            )
            continue

        if op == 0x43:  # f32.const
            if pos + 4 > end:
                raise ValueError(f"Truncated f32.const at 0x{insn_off:x}")
            (fval,) = struct.unpack_from("<f", code, pos)
            (bits,) = struct.unpack_from("<I", code, pos)
            pos += 4
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic="f32.const",
                    operands=f"{fval:g}",
                    imm_a=bits,
                )
            )
            continue

        if op == 0x44:  # f64.const
            if pos + 8 > end:
                raise ValueError(f"Truncated f64.const at 0x{insn_off:x}")
            (fval,) = struct.unpack_from("<d", code, pos)
            (bits,) = struct.unpack_from("<Q", code, pos)
            pos += 8
            insns.append(
                _DecodedInsn(
                    offset=insn_off,
                    opcode=op,
                    mnemonic="f64.const",
                    operands=f"{fval:g}",
                    imm_a=bits,
                )
            )
            continue

        # Unknown opcode: emit placeholder and stop decoding this body cleanly
        insns.append(
            _DecodedInsn(
                offset=insn_off,
                opcode=op,
                mnemonic=f"unknown_0x{op:02x}",
                operands="",
            )
        )
        break

    # Link structured control-flow pairs (block/loop/if <-> else <-> end)
    ctrl_stack: list[int] = []
    for idx, insn in enumerate(insns):
        op = insn.opcode
        if op in (0x02, 0x03, 0x04):  # block, loop, if
            ctrl_stack.append(idx)
        elif op == 0x05 and ctrl_stack:  # else
            if_idx = ctrl_stack[-1]
            insns[if_idx].else_idx = idx
            insn.imm_a = if_idx
        elif op == 0x0B and ctrl_stack:  # end
            open_idx = ctrl_stack.pop()
            insns[open_idx].end_idx = idx
            if insns[open_idx].else_idx != -1:
                insns[insns[open_idx].else_idx].end_idx = idx

    return insns


# ---------------------------------------------------------------------------
# Public Disassembler API
# ---------------------------------------------------------------------------


def disassemble_wasm_function(
    data: bytes,
    target: str | int,
    *,
    max_instructions: int = 512,
) -> WasmFunctionDisasm:
    """Disassemble a WebAssembly 1.0 function by export name, `func_N`, or numeric index."""
    mod = _parse_wasm_module(data)
    func_idx = _resolve_target_func(mod, target)
    def_idx = func_idx - mod.imported_func_count
    body = mod.code_bodies[def_idx]
    ft = mod.get_func_type(func_idx)

    limit = max(0, max_instructions)
    decoded = _decode_function_body(mod, body, max_instructions=limit)
    disasm_insns = [
        WasmDisasmInsn(
            offset=d.offset,
            opcode=d.opcode,
            mnemonic=d.mnemonic,
            operands=d.operands,
            comment=d.comment,
        )
        for d in decoded
    ]

    return WasmFunctionDisasm(
        func_index=func_idx,
        name=mod.get_func_name(func_idx),
        signature=ft.signature,
        locals=list(body.locals),
        instructions=disasm_insns,
    )


# ---------------------------------------------------------------------------
# Offline WASM 1.0 Micro-Interpreter
# ---------------------------------------------------------------------------


class _WasmTrap(Exception):
    """Internal exception raised on WASM runtime traps."""


def _init_memory(
    mod: _WasmModule,
    write_memory: dict[int, bytes] | None,
) -> bytearray:
    pages = mod.memory_min_pages
    if pages == 0 and (mod.data_segments or write_memory):
        pages = 1
    if pages > _MAX_MEMORY_PAGES:
        raise _WasmTrap(
            f"Requested linear memory ({pages} pages) exceeds safety cap ({_MAX_MEMORY_PAGES} pages)"
        )

    needed_end = pages * _WASM_PAGE_SIZE
    for seg in mod.data_segments:
        if seg.mem_index != 0:
            continue
        if seg.offset < 0:
            raise _WasmTrap(f"Negative active data segment offset: {seg.offset}")
        needed_end = max(needed_end, seg.offset + len(seg.data))
    if write_memory:
        for addr, buf in write_memory.items():
            if addr < 0:
                raise _WasmTrap(f"Negative write_memory address: {addr}")
            needed_end = max(needed_end, addr + len(buf))

    if needed_end > pages * _WASM_PAGE_SIZE:
        needed_pages = (needed_end + _WASM_PAGE_SIZE - 1) // _WASM_PAGE_SIZE
        if needed_pages > _MAX_MEMORY_PAGES:
            raise _WasmTrap(
                f"Initial memory requirement ({needed_pages} pages) exceeds safety cap ({_MAX_MEMORY_PAGES} pages)"
            )
        pages = needed_pages

    memory = bytearray(pages * _WASM_PAGE_SIZE)
    for seg in mod.data_segments:
        if seg.mem_index != 0:
            continue
        memory[seg.offset : seg.offset + len(seg.data)] = seg.data

    if write_memory:
        for addr, buf in write_memory.items():
            memory[addr : addr + len(buf)] = buf

    return memory


def _read_mem_bytes(memory: bytearray, base: int, mem_offset: int, width: int) -> bytes:
    ea = _u32(base) + mem_offset
    if ea < 0 or ea + width > len(memory):
        raise _WasmTrap(
            f"Out-of-bounds memory read at 0x{ea:x} (width={width}, mem_size=0x{len(memory):x})"
        )
    return bytes(memory[ea : ea + width])


def _write_mem_bytes(memory: bytearray, base: int, mem_offset: int, payload: bytes) -> None:
    ea = _u32(base) + mem_offset
    if ea < 0 or ea + len(payload) > len(memory):
        raise _WasmTrap(
            f"Out-of-bounds memory write at 0x{ea:x} (width={len(payload)}, mem_size=0x{len(memory):x})"
        )
    memory[ea : ea + len(payload)] = payload


def _pop(stack: list[int]) -> int:
    if not stack:
        raise _WasmTrap("Value stack underflow")
    return stack.pop()


def _format_memory_reads(
    memory: bytearray,
    read_memory: dict[str, tuple[int, int]] | None,
) -> dict[str, dict[str, Any]]:
    if not read_memory:
        return {}
    out: dict[str, dict[str, Any]] = {}
    mem_len = len(memory)
    for label, (addr, length) in read_memory.items():
        start = max(0, min(addr, mem_len))
        end = max(start, min(addr + max(0, length), mem_len))
        chunk = bytes(memory[start:end])
        out[label] = {
            "address": addr,
            "length": len(chunk),
            "hex": chunk.hex(),
            "ascii": "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk),
        }
    return out


def emulate_wasm_function(
    data: bytes,
    target: str | int,
    *,
    args: list[int] | None = None,
    write_memory: dict[int, bytes] | None = None,
    read_memory: dict[str, tuple[int, int]] | None = None,
    max_steps: int = 100_000,
) -> WasmEmulationResult:
    """Execute a WebAssembly 1.0 function offline in a bounded pure-Python stack machine."""
    try:
        mod = _parse_wasm_module(data)
        entry_idx = _resolve_target_func(mod, target)
    except ValueError as exc:
        return WasmEmulationResult(
            ok=False,
            func_name=str(target),
            func_index=-1,
            error=str(exc),
        )

    func_name = mod.get_func_name(entry_idx)
    entry_type = mod.get_func_type(entry_idx)
    call_args = list(args or [])
    if len(call_args) != len(entry_type.params):
        return WasmEmulationResult(
            ok=False,
            func_name=func_name,
            func_index=entry_idx,
            error=(
                f"Argument count mismatch for {func_name}: expected {len(entry_type.params)} "
                f"{entry_type.signature}, got {len(call_args)}"
            ),
        )

    decoded_cache: dict[int, list[_DecodedInsn]] = {}

    def get_decoded(f_idx: int) -> list[_DecodedInsn]:
        cached = decoded_cache.get(f_idx)
        if cached is not None:
            return cached
        def_i = f_idx - mod.imported_func_count
        if def_i < 0 or def_i >= len(mod.code_bodies):
            raise _WasmTrap(
                f"Cannot emulate imported or missing function {f_idx} ({mod.get_func_name(f_idx)})"
            )
        insns = _decode_function_body(mod, mod.code_bodies[def_i], max_instructions=None)
        decoded_cache[f_idx] = insns
        return insns

    def make_frame(f_idx: int, f_args: list[int], base_stack_height: int) -> _CallFrame:
        ft = mod.get_func_type(f_idx)
        def_i = f_idx - mod.imported_func_count
        if def_i < 0 or def_i >= len(mod.code_bodies):
            raise _WasmTrap(
                f"Cannot emulate imported function {f_idx} ({mod.get_func_name(f_idx)})"
            )
        body = mod.code_bodies[def_i]
        insns = get_decoded(f_idx)
        norm_args: list[int] = []
        for val, vtype in zip(f_args, ft.params, strict=True):
            norm_args.append(_u64(val) if vtype == "i64" else _u32(val))
        locals_arr = norm_args + [0] * len(body.locals)
        func_label = _Label(
            kind="func",
            start_pc=-1,
            end_pc=len(insns) - 1,
            stack_height=base_stack_height,
            param_arity=0,
            result_arity=len(ft.results),
        )
        return _CallFrame(
            func_idx=f_idx,
            insns=insns,
            locals=locals_arr,
            labels=[func_label],
            pc=0,
            result_types=list(ft.results),
            return_stack_height=base_stack_height,
        )

    steps = 0
    memory_writes = 0
    memory = bytearray()
    stack: list[int] = []

    try:
        memory = _init_memory(mod, write_memory)
        globals_vals = [g.init_value for g in mod.globals]
        call_stack: list[_CallFrame] = [make_frame(entry_idx, call_args, 0)]

        def do_branch(frame: _CallFrame, depth: int) -> bool:
            """Execute `br depth`. Returns True if this returns from the current call frame."""
            if depth < 0 or depth >= len(frame.labels):
                raise _WasmTrap(f"Invalid branch label depth {depth}")
            lbl_pos = len(frame.labels) - 1 - depth
            target_lbl = frame.labels[lbl_pos]
            arity = target_lbl.param_arity if target_lbl.kind == "loop" else target_lbl.result_arity
            if len(stack) < target_lbl.stack_height + arity:
                raise _WasmTrap("Value stack underflow on branch")
            carried = stack[-arity:] if arity > 0 else []
            del stack[target_lbl.stack_height :]
            stack.extend(carried)
            if target_lbl.kind == "loop":
                del frame.labels[lbl_pos + 1 :]
                frame.pc = target_lbl.start_pc + 1
                return False
            if target_lbl.kind == "func":
                return True
            del frame.labels[lbl_pos:]
            frame.pc = target_lbl.end_pc + 1
            return False

        while call_stack:
            frame = call_stack[-1]
            if frame.pc >= len(frame.insns):
                # Implicit frame completion
                call_stack.pop()
                continue

            if steps >= max_steps:
                raise _WasmTrap(f"Step budget exceeded ({max_steps})")

            insn = frame.insns[frame.pc]
            op = insn.opcode
            steps += 1

            # --- Control flow ---
            if op == 0x00:  # unreachable
                raise _WasmTrap(f"Executed unreachable at offset 0x{insn.offset:x}")

            elif op == 0x01:  # nop
                frame.pc += 1

            elif op == 0x02:  # block
                if insn.end_idx < 0:
                    raise _WasmTrap("Unmatched block instruction")
                frame.labels.append(
                    _Label(
                        kind="block",
                        start_pc=frame.pc,
                        end_pc=insn.end_idx,
                        stack_height=len(stack) - insn.block_params,
                        param_arity=insn.block_params,
                        result_arity=insn.block_results,
                    )
                )
                frame.pc += 1

            elif op == 0x03:  # loop
                if insn.end_idx < 0:
                    raise _WasmTrap("Unmatched loop instruction")
                frame.labels.append(
                    _Label(
                        kind="loop",
                        start_pc=frame.pc,
                        end_pc=insn.end_idx,
                        stack_height=len(stack) - insn.block_params,
                        param_arity=insn.block_params,
                        result_arity=insn.block_results,
                    )
                )
                frame.pc += 1

            elif op == 0x04:  # if
                if insn.end_idx < 0:
                    raise _WasmTrap("Unmatched if instruction")
                cond = _u32(_pop(stack))
                if cond != 0:
                    frame.labels.append(
                        _Label(
                            kind="if",
                            start_pc=frame.pc,
                            end_pc=insn.end_idx,
                            stack_height=len(stack) - insn.block_params,
                            param_arity=insn.block_params,
                            result_arity=insn.block_results,
                        )
                    )
                    frame.pc += 1
                elif insn.else_idx != -1:
                    frame.labels.append(
                        _Label(
                            kind="if",
                            start_pc=frame.pc,
                            end_pc=insn.end_idx,
                            stack_height=len(stack) - insn.block_params,
                            param_arity=insn.block_params,
                            result_arity=insn.block_results,
                        )
                    )
                    frame.pc = insn.else_idx + 1
                else:
                    frame.pc = insn.end_idx + 1

            elif op == 0x05:  # else (reached at end of taken `then` branch)
                if not frame.labels:
                    raise _WasmTrap("Control stack underflow at else")
                lbl = frame.labels.pop()
                frame.pc = lbl.end_pc + 1

            elif op == 0x0B:  # end
                if not frame.labels:
                    raise _WasmTrap("Control stack underflow at end")
                lbl = frame.labels.pop()
                if lbl.kind == "func":
                    arity = lbl.result_arity
                    if len(stack) < lbl.stack_height + arity:
                        raise _WasmTrap("Value stack underflow on function return")
                    carried = stack[-arity:] if arity > 0 else []
                    del stack[lbl.stack_height :]
                    stack.extend(carried)
                    call_stack.pop()
                else:
                    frame.pc += 1

            elif op == 0x0C:  # br
                if do_branch(frame, insn.imm_a):
                    call_stack.pop()

            elif op == 0x0D:  # br_if
                cond = _u32(_pop(stack))
                if cond != 0:
                    if do_branch(frame, insn.imm_a):
                        call_stack.pop()
                else:
                    frame.pc += 1

            elif op == 0x0E:  # br_table
                sel = _u32(_pop(stack))
                depth = insn.br_targets[sel] if sel < len(insn.br_targets) else insn.imm_a
                if do_branch(frame, depth):
                    call_stack.pop()

            elif op == 0x0F:  # return
                if do_branch(frame, len(frame.labels) - 1):
                    call_stack.pop()

            elif op == 0x10:  # call
                if len(call_stack) >= _MAX_CALL_DEPTH:
                    raise _WasmTrap(f"Call stack depth limit exceeded ({_MAX_CALL_DEPTH})")
                callee_idx = insn.imm_a
                callee_type = mod.get_func_type(callee_idx)
                n_params = len(callee_type.params)
                if len(stack) < n_params:
                    raise _WasmTrap("Value stack underflow on call")
                callee_args = stack[-n_params:] if n_params > 0 else []
                if n_params > 0:
                    del stack[-n_params:]
                frame.pc += 1
                call_stack.append(make_frame(callee_idx, callee_args, len(stack)))

            # --- Parametric ---
            elif op == 0x1A:  # drop
                _pop(stack)
                frame.pc += 1

            elif op == 0x1B:  # select
                c = _u32(_pop(stack))
                v2 = _pop(stack)
                v1 = _pop(stack)
                stack.append(v1 if c != 0 else v2)
                frame.pc += 1

            # --- Locals & Globals ---
            elif op == 0x20:  # local.get
                idx = insn.imm_a
                if idx < 0 or idx >= len(frame.locals):
                    raise _WasmTrap(f"Local index {idx} out of range")
                stack.append(frame.locals[idx])
                frame.pc += 1

            elif op == 0x21:  # local.set
                idx = insn.imm_a
                if idx < 0 or idx >= len(frame.locals):
                    raise _WasmTrap(f"Local index {idx} out of range")
                frame.locals[idx] = _pop(stack)
                frame.pc += 1

            elif op == 0x22:  # local.tee
                idx = insn.imm_a
                if idx < 0 or idx >= len(frame.locals):
                    raise _WasmTrap(f"Local index {idx} out of range")
                if not stack:
                    raise _WasmTrap("Value stack underflow")
                frame.locals[idx] = stack[-1]
                frame.pc += 1

            elif op == 0x23:  # global.get
                idx = insn.imm_a
                if idx < 0 or idx >= len(globals_vals):
                    raise _WasmTrap(f"Global index {idx} out of range")
                stack.append(globals_vals[idx])
                frame.pc += 1

            elif op == 0x24:  # global.set
                idx = insn.imm_a
                if idx < 0 or idx >= len(globals_vals):
                    raise _WasmTrap(f"Global index {idx} out of range")
                globals_vals[idx] = _pop(stack)
                frame.pc += 1

            # --- Memory loads & stores ---
            elif op == 0x28:  # i32.load
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 4)
                stack.append(struct.unpack("<I", raw)[0])
                frame.pc += 1

            elif op == 0x29:  # i64.load
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 8)
                stack.append(struct.unpack("<Q", raw)[0])
                frame.pc += 1

            elif op == 0x2C:  # i32.load8_s
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 1)
                stack.append(_u32(struct.unpack("<b", raw)[0]))
                frame.pc += 1

            elif op == 0x2D:  # i32.load8_u
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 1)
                stack.append(raw[0])
                frame.pc += 1

            elif op == 0x2E:  # i32.load16_s
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 2)
                stack.append(_u32(struct.unpack("<h", raw)[0]))
                frame.pc += 1

            elif op == 0x2F:  # i32.load16_u
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 2)
                stack.append(struct.unpack("<H", raw)[0])
                frame.pc += 1

            elif op == 0x30:  # i64.load8_s
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 1)
                stack.append(_u64(struct.unpack("<b", raw)[0]))
                frame.pc += 1

            elif op == 0x31:  # i64.load8_u
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 1)
                stack.append(raw[0])
                frame.pc += 1

            elif op == 0x32:  # i64.load16_s
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 2)
                stack.append(_u64(struct.unpack("<h", raw)[0]))
                frame.pc += 1

            elif op == 0x33:  # i64.load16_u
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 2)
                stack.append(struct.unpack("<H", raw)[0])
                frame.pc += 1

            elif op == 0x34:  # i64.load32_s
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 4)
                stack.append(_u64(struct.unpack("<i", raw)[0]))
                frame.pc += 1

            elif op == 0x35:  # i64.load32_u
                addr = _pop(stack)
                raw = _read_mem_bytes(memory, addr, insn.imm_b, 4)
                stack.append(struct.unpack("<I", raw)[0])
                frame.pc += 1

            elif op == 0x36:  # i32.store
                val = _pop(stack)
                addr = _pop(stack)
                _write_mem_bytes(memory, addr, insn.imm_b, struct.pack("<I", _u32(val)))
                memory_writes += 1
                frame.pc += 1

            elif op == 0x37:  # i64.store
                val = _pop(stack)
                addr = _pop(stack)
                _write_mem_bytes(memory, addr, insn.imm_b, struct.pack("<Q", _u64(val)))
                memory_writes += 1
                frame.pc += 1

            elif op == 0x3A or op == 0x3C:  # i32.store8 / i64.store8
                val = _pop(stack)
                addr = _pop(stack)
                _write_mem_bytes(memory, addr, insn.imm_b, bytes((val & 0xFF,)))
                memory_writes += 1
                frame.pc += 1

            elif op == 0x3B or op == 0x3D:  # i32.store16 / i64.store16
                val = _pop(stack)
                addr = _pop(stack)
                _write_mem_bytes(memory, addr, insn.imm_b, struct.pack("<H", val & 0xFFFF))
                memory_writes += 1
                frame.pc += 1

            elif op == 0x3E:  # i64.store32
                val = _pop(stack)
                addr = _pop(stack)
                _write_mem_bytes(memory, addr, insn.imm_b, struct.pack("<I", _u32(val)))
                memory_writes += 1
                frame.pc += 1

            elif op == 0x3F:  # memory.size
                stack.append(len(memory) // _WASM_PAGE_SIZE)
                frame.pc += 1

            elif op == 0x40:  # memory.grow
                delta = _u32(_pop(stack))
                cur_pages = len(memory) // _WASM_PAGE_SIZE
                new_pages = cur_pages + delta
                max_allowed = (
                    min(mod.memory_max_pages, _MAX_MEMORY_PAGES)
                    if mod.memory_max_pages is not None
                    else _MAX_MEMORY_PAGES
                )
                if new_pages > max_allowed:
                    stack.append(_u32(-1))
                else:
                    memory.extend(b"\x00" * (delta * _WASM_PAGE_SIZE))
                    stack.append(cur_pages)
                frame.pc += 1

            # --- Constants ---
            elif op in (0x41, 0x42):  # i32.const / i64.const
                stack.append(insn.imm_a)
                frame.pc += 1

            # --- i32 Comparisons ---
            elif op == 0x45:  # i32.eqz
                stack.append(1 if _u32(_pop(stack)) == 0 else 0)
                frame.pc += 1
            elif op == 0x46:  # i32.eq
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(1 if a == b else 0)
                frame.pc += 1
            elif op == 0x47:  # i32.ne
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(1 if a != b else 0)
                frame.pc += 1
            elif op == 0x48:  # i32.lt_s
                b, a = _s32(_pop(stack)), _s32(_pop(stack))
                stack.append(1 if a < b else 0)
                frame.pc += 1
            elif op == 0x49:  # i32.lt_u
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(1 if a < b else 0)
                frame.pc += 1
            elif op == 0x4A:  # i32.gt_s
                b, a = _s32(_pop(stack)), _s32(_pop(stack))
                stack.append(1 if a > b else 0)
                frame.pc += 1
            elif op == 0x4B:  # i32.gt_u
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(1 if a > b else 0)
                frame.pc += 1
            elif op == 0x4C:  # i32.le_s
                b, a = _s32(_pop(stack)), _s32(_pop(stack))
                stack.append(1 if a <= b else 0)
                frame.pc += 1
            elif op == 0x4D:  # i32.le_u
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(1 if a <= b else 0)
                frame.pc += 1
            elif op == 0x4E:  # i32.ge_s
                b, a = _s32(_pop(stack)), _s32(_pop(stack))
                stack.append(1 if a >= b else 0)
                frame.pc += 1
            elif op == 0x4F:  # i32.ge_u
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(1 if a >= b else 0)
                frame.pc += 1

            # --- i64 Comparisons ---
            elif op == 0x50:  # i64.eqz
                stack.append(1 if _u64(_pop(stack)) == 0 else 0)
                frame.pc += 1
            elif op == 0x51:  # i64.eq
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(1 if a == b else 0)
                frame.pc += 1
            elif op == 0x52:  # i64.ne
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(1 if a != b else 0)
                frame.pc += 1
            elif op == 0x53:  # i64.lt_s
                b, a = _s64(_pop(stack)), _s64(_pop(stack))
                stack.append(1 if a < b else 0)
                frame.pc += 1
            elif op == 0x54:  # i64.lt_u
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(1 if a < b else 0)
                frame.pc += 1
            elif op == 0x55:  # i64.gt_s
                b, a = _s64(_pop(stack)), _s64(_pop(stack))
                stack.append(1 if a > b else 0)
                frame.pc += 1
            elif op == 0x56:  # i64.gt_u
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(1 if a > b else 0)
                frame.pc += 1
            elif op == 0x57:  # i64.le_s
                b, a = _s64(_pop(stack)), _s64(_pop(stack))
                stack.append(1 if a <= b else 0)
                frame.pc += 1
            elif op == 0x58:  # i64.le_u
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(1 if a <= b else 0)
                frame.pc += 1
            elif op == 0x59:  # i64.ge_s
                b, a = _s64(_pop(stack)), _s64(_pop(stack))
                stack.append(1 if a >= b else 0)
                frame.pc += 1
            elif op == 0x5A:  # i64.ge_u
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(1 if a >= b else 0)
                frame.pc += 1

            # --- i32 Arithmetic & Bitwise ---
            elif op == 0x67:  # i32.clz
                stack.append(_clz(_pop(stack), 32))
                frame.pc += 1
            elif op == 0x68:  # i32.ctz
                stack.append(_ctz(_pop(stack), 32))
                frame.pc += 1
            elif op == 0x69:  # i32.popcnt
                stack.append(_popcnt(_pop(stack), 32))
                frame.pc += 1
            elif op == 0x6A:  # i32.add
                b, a = _pop(stack), _pop(stack)
                stack.append(_u32(a + b))
                frame.pc += 1
            elif op == 0x6B:  # i32.sub
                b, a = _pop(stack), _pop(stack)
                stack.append(_u32(a - b))
                frame.pc += 1
            elif op == 0x6C:  # i32.mul
                b, a = _pop(stack), _pop(stack)
                stack.append(_u32(a * b))
                frame.pc += 1
            elif op == 0x6D:  # i32.div_s
                b, a = _s32(_pop(stack)), _s32(_pop(stack))
                if b == 0:
                    raise _WasmTrap("Integer divide by zero")
                if a == -0x80000000 and b == -1:
                    raise _WasmTrap("Integer overflow")
                stack.append(_u32(_trunc_div_s(a, b)))
                frame.pc += 1
            elif op == 0x6E:  # i32.div_u
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                if b == 0:
                    raise _WasmTrap("Integer divide by zero")
                stack.append(_u32(a // b))
                frame.pc += 1
            elif op == 0x6F:  # i32.rem_s
                b, a = _s32(_pop(stack)), _s32(_pop(stack))
                if b == 0:
                    raise _WasmTrap("Integer divide by zero")
                stack.append(_u32(_trunc_rem_s(a, b)))
                frame.pc += 1
            elif op == 0x70:  # i32.rem_u
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                if b == 0:
                    raise _WasmTrap("Integer divide by zero")
                stack.append(_u32(a % b))
                frame.pc += 1
            elif op == 0x71:  # i32.and
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(a & b)
                frame.pc += 1
            elif op == 0x72:  # i32.or
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(a | b)
                frame.pc += 1
            elif op == 0x73:  # i32.xor
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(a ^ b)
                frame.pc += 1
            elif op == 0x74:  # i32.shl
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(_u32(a << (b & 31)))
                frame.pc += 1
            elif op == 0x75:  # i32.shr_s
                b, a = _u32(_pop(stack)), _s32(_pop(stack))
                stack.append(_u32(a >> (b & 31)))
                frame.pc += 1
            elif op == 0x76:  # i32.shr_u
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(a >> (b & 31))
                frame.pc += 1
            elif op == 0x77:  # i32.rotl
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(_rotl(a, b, 32))
                frame.pc += 1
            elif op == 0x78:  # i32.rotr
                b, a = _u32(_pop(stack)), _u32(_pop(stack))
                stack.append(_rotr(a, b, 32))
                frame.pc += 1

            # --- i64 Arithmetic & Bitwise ---
            elif op == 0x79:  # i64.clz
                stack.append(_clz(_pop(stack), 64))
                frame.pc += 1
            elif op == 0x7A:  # i64.ctz
                stack.append(_ctz(_pop(stack), 64))
                frame.pc += 1
            elif op == 0x7B:  # i64.popcnt
                stack.append(_popcnt(_pop(stack), 64))
                frame.pc += 1
            elif op == 0x7C:  # i64.add
                b, a = _pop(stack), _pop(stack)
                stack.append(_u64(a + b))
                frame.pc += 1
            elif op == 0x7D:  # i64.sub
                b, a = _pop(stack), _pop(stack)
                stack.append(_u64(a - b))
                frame.pc += 1
            elif op == 0x7E:  # i64.mul
                b, a = _pop(stack), _pop(stack)
                stack.append(_u64(a * b))
                frame.pc += 1
            elif op == 0x7F:  # i64.div_s
                b, a = _s64(_pop(stack)), _s64(_pop(stack))
                if b == 0:
                    raise _WasmTrap("Integer divide by zero")
                if a == -0x8000000000000000 and b == -1:
                    raise _WasmTrap("Integer overflow")
                stack.append(_u64(_trunc_div_s(a, b)))
                frame.pc += 1
            elif op == 0x80:  # i64.div_u
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                if b == 0:
                    raise _WasmTrap("Integer divide by zero")
                stack.append(_u64(a // b))
                frame.pc += 1
            elif op == 0x81:  # i64.rem_s
                b, a = _s64(_pop(stack)), _s64(_pop(stack))
                if b == 0:
                    raise _WasmTrap("Integer divide by zero")
                stack.append(_u64(_trunc_rem_s(a, b)))
                frame.pc += 1
            elif op == 0x82:  # i64.rem_u
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                if b == 0:
                    raise _WasmTrap("Integer divide by zero")
                stack.append(_u64(a % b))
                frame.pc += 1
            elif op == 0x83:  # i64.and
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(a & b)
                frame.pc += 1
            elif op == 0x84:  # i64.or
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(a | b)
                frame.pc += 1
            elif op == 0x85:  # i64.xor
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(a ^ b)
                frame.pc += 1
            elif op == 0x86:  # i64.shl
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(_u64(a << (b & 63)))
                frame.pc += 1
            elif op == 0x87:  # i64.shr_s
                b, a = _u64(_pop(stack)), _s64(_pop(stack))
                stack.append(_u64(a >> (b & 63)))
                frame.pc += 1
            elif op == 0x88:  # i64.shr_u
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(a >> (b & 63))
                frame.pc += 1
            elif op == 0x89:  # i64.rotl
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(_rotl(a, b, 64))
                frame.pc += 1
            elif op == 0x8A:  # i64.rotr
                b, a = _u64(_pop(stack)), _u64(_pop(stack))
                stack.append(_rotr(a, b, 64))
                frame.pc += 1

            # --- Conversions & Sign-Extensions ---
            elif op == 0xA7:  # i32.wrap_i64
                stack.append(_u32(_pop(stack)))
                frame.pc += 1
            elif op == 0xAC:  # i64.extend_i32_s
                stack.append(_u64(_s32(_pop(stack))))
                frame.pc += 1
            elif op == 0xAD:  # i64.extend_i32_u
                stack.append(_u32(_pop(stack)))
                frame.pc += 1
            elif op == 0xC0:  # i32.extend8_s
                v = _pop(stack) & 0xFF
                stack.append(_u32(v - 0x100 if v & 0x80 else v))
                frame.pc += 1
            elif op == 0xC1:  # i32.extend16_s
                v = _pop(stack) & 0xFFFF
                stack.append(_u32(v - 0x10000 if v & 0x8000 else v))
                frame.pc += 1
            elif op == 0xC2:  # i64.extend8_s
                v = _pop(stack) & 0xFF
                stack.append(_u64(v - 0x100 if v & 0x80 else v))
                frame.pc += 1
            elif op == 0xC3:  # i64.extend16_s
                v = _pop(stack) & 0xFFFF
                stack.append(_u64(v - 0x10000 if v & 0x8000 else v))
                frame.pc += 1
            elif op == 0xC4:  # i64.extend32_s
                stack.append(_u64(_s32(_pop(stack))))
                frame.pc += 1

            else:
                raise _WasmTrap(
                    f"Unsupported opcode 0x{op:02x} ({insn.mnemonic}) at offset 0x{insn.offset:x}"
                )

        # Convert returned values using signed representation matching each result type
        ret_vals: list[int] = []
        for raw_val, rtype in zip(stack[: len(entry_type.results)], entry_type.results, strict=False):
            ret_vals.append(_s64(raw_val) if rtype == "i64" else _s32(raw_val))

        return WasmEmulationResult(
            ok=True,
            func_name=func_name,
            func_index=entry_idx,
            return_values=ret_vals,
            steps_executed=steps,
            memory_reads=_format_memory_reads(memory, read_memory),
            memory_writes_count=memory_writes,
            error=None,
        )

    except (_WasmTrap, ValueError) as exc:
        return WasmEmulationResult(
            ok=False,
            func_name=func_name,
            func_index=entry_idx,
            return_values=[],
            steps_executed=steps,
            memory_reads=_format_memory_reads(memory, read_memory) if memory else {},
            memory_writes_count=memory_writes,
            error=str(exc),
        )
