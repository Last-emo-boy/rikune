"""Zero-subprocess fast native analysis backend for huge Go/Rust/PE64/ELF binaries.

Uses LIEF symbols, Go `.gopclntab`, PE64 `.pdata`, WASM exports, and Capstone
directly in-process so 20-50 MB binaries index in ~1s without waiting for
whole-binary Rizin `aaa` analysis. Also serves as an always-available fallback
backend when neither Rizin nor Ghidra is installed.
"""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any

import lief
from capstone import CS_GRP_BRANCH_RELATIVE, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET

from rikune.backends.rizin import compute_function_diff, parse_address
from rikune.core.models import (
    BasicBlock,
    BinaryDiffResult,
    BinaryMetadata,
    CfgResult,
    DecompileResult,
    FunctionInfo,
    XrefEntry,
)
from rikune.static.disasm import _capstone_engine, disassemble_sample
from rikune.static.formats import extract_pe64_pdata, parse_binary_metadata
from rikune.static.lang_symbols import extract_language_metadata

_MAX_CFG_BYTES = 16384
_MAX_DISASM_INSNS = 256
_MAX_XREF_SCAN_FUNCS = 512


class FastNativeBackend:
    """In-process static backend powered by LIEF + .gopclntab + .pdata + Capstone."""

    name = "fast"

    def __init__(self) -> None:
        self._meta_cache: dict[str, BinaryMetadata] = {}
        self._fn_cache: dict[str, list[FunctionInfo]] = {}

    def is_available(self) -> bool:
        return True

    def _metadata(self, sample_path: Path, sample_sha256: str) -> BinaryMetadata:
        cached = self._meta_cache.get(sample_sha256)
        if cached is not None:
            return cached
        meta = parse_binary_metadata(sample_path)
        self._meta_cache[sample_sha256] = meta
        return meta

    def list_functions(self, sample_path: Path, sample_sha256: str) -> list[FunctionInfo]:
        cached = self._fn_cache.get(sample_sha256)
        if cached is not None:
            return list(cached)

        meta = self._metadata(sample_path, sample_sha256)
        by_addr: dict[int, FunctionInfo] = {}

        # 1. Language-recovered functions (Go .gopclntab yields every function in huge Go binaries)
        lang_meta = extract_language_metadata(sample_path, metadata=meta)
        for sym in lang_meta.recovered_symbols:
            if sym.address > 0:
                by_addr[sym.address] = FunctionInfo(
                    address=sym.address,
                    name=sym.raw_name,
                    display_name=sym.demangled_name if sym.demangled_name != sym.raw_name else None,
                    size=0,
                    tags=[sym.language],
                )

        # 2. LIEF ELF/Mach-O/PE symbol tables & imports/exports
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            parsed: Any = lief.parse(str(sample_path))

        if isinstance(parsed, lief.ELF.Binary):
            for elf_sym in parsed.symbols:
                sym_val = int(getattr(elf_sym, "value", 0) or 0)
                sym_size = int(getattr(elf_sym, "size", 0) or 0)
                sym_name = str(getattr(elf_sym, "name", "") or "")
                sym_type = str(getattr(elf_sym, "type", "")).upper()
                if sym_val > 0 and sym_name and ("FUNC" in sym_type or sym_size > 0):
                    by_addr.setdefault(
                        sym_val,
                        FunctionInfo(address=sym_val, name=sym_name, size=sym_size),
                    )
        elif isinstance(parsed, lief.MachO.Binary):
            exec_ranges = [
                (s.virtual_address, s.virtual_address + max(s.virtual_size, s.raw_size))
                for s in meta.sections
                if "x" in s.permissions.lower()
            ]
            for mo_sym in parsed.symbols:
                sym_val = int(getattr(mo_sym, "value", 0) or 0)
                sym_name = str(getattr(mo_sym, "name", "") or "")
                if (
                    sym_val > 0
                    and sym_name
                    and (not exec_ranges or any(lo <= sym_val < hi for lo, hi in exec_ranges))
                ):
                    by_addr.setdefault(
                        sym_val,
                        FunctionInfo(address=sym_val, name=sym_name, size=0),
                    )

        # 3. PE64 .pdata RUNTIME_FUNCTION table (exact start + end boundaries)
        if meta.file_format == "pe":
            pdata = meta.extra.get("pdata_functions") or extract_pe64_pdata(sample_path, meta)
            for entry in pdata:
                addr = int(entry.get("address", 0))
                if addr > 0:
                    size = int(entry.get("size", 0))
                    if addr in by_addr:
                        if by_addr[addr].size == 0 and size > 0:
                            by_addr[addr] = by_addr[addr].model_copy(update={"size": size})
                    else:
                        by_addr[addr] = FunctionInfo(
                            address=addr,
                            name=str(entry.get("name", f"pdata_{addr:x}")),
                            size=size,
                            tags=["pdata"],
                        )

        # 4. Exports, imports, entry point, and WASM functions
        exec_ranges_all = [
            (s.virtual_address, s.virtual_address + max(s.virtual_size, s.raw_size))
            for s in meta.sections
            if "x" in s.permissions.lower()
        ]
        for exp in meta.exports:
            if exp.address > 0 and (
                not exec_ranges_all or any(lo <= exp.address < hi for lo, hi in exec_ranges_all)
            ):
                by_addr.setdefault(
                    exp.address,
                    FunctionInfo(address=exp.address, name=exp.name, size=0, tags=["export"]),
                )
        for imp in meta.imports:
            if imp.address and imp.address > 0:
                by_addr.setdefault(
                    imp.address,
                    FunctionInfo(
                        address=imp.address,
                        name=f"imp.{imp.name}",
                        size=0,
                        is_import=True,
                        is_thunk=True,
                    ),
                )
        for wf in meta.extra.get("wasm_functions", []):
            waddr = int(wf.get("address", 0))
            if waddr > 0:
                by_addr.setdefault(
                    waddr,
                    FunctionInfo(
                        address=waddr,
                        name=str(wf.get("name", f"wasm_{waddr:x}")),
                        size=int(wf.get("size", 0)),
                        signature=wf.get("signature"),
                        tags=["wasm"],
                    ),
                )
        if meta.entry_point > 0:
            by_addr.setdefault(
                meta.entry_point,
                FunctionInfo(address=meta.entry_point, name="entry0", size=0, tags=["entry"]),
            )

        # Estimate missing sizes from neighboring function starts (bounded to 8 KiB)
        ordered = sorted(by_addr.values(), key=lambda f: f.address)
        final: list[FunctionInfo] = []
        for idx, fn in enumerate(ordered):
            if fn.size == 0 and not fn.is_import and idx + 1 < len(ordered):
                gap = ordered[idx + 1].address - fn.address
                if 4 <= gap <= 8192:
                    fn = fn.model_copy(update={"size": gap})
            final.append(fn)

        self._fn_cache[sample_sha256] = final
        return list(final)

    def _resolve_target(
        self, sample_path: Path, sample_sha256: str, target: str
    ) -> tuple[int, str, FunctionInfo | None]:
        fns = self.list_functions(sample_path, sample_sha256)
        addr = parse_address(target)
        if addr is not None:
            for fn in fns:
                if fn.address == addr:
                    return addr, fn.name, fn
            containing = [
                fn for fn in fns if fn.size > 0 and fn.address <= addr < fn.address + fn.size
            ]
            if containing:
                best = min(containing, key=lambda fn: fn.size)
                return best.address, best.name, best
            return addr, f"sub_{addr:x}", None

        needle = target.strip()
        needle_lower = needle.lower()
        for fn in fns:
            if fn.name == needle:
                return fn.address, fn.name, fn
        for fn in fns:
            if fn.name.lower() == needle_lower or needle_lower in fn.name.lower():
                return fn.address, fn.name, fn
        raise KeyError(f"Function '{target}' not found in sample {sample_sha256[:12]}")

    def disassemble_function(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> str:
        addr, _name, fn = self._resolve_target(sample_path, sample_sha256, target)
        meta = self._metadata(sample_path, sample_sha256)
        byte_len = min(max(fn.size if fn and fn.size > 0 else 512, 64), _MAX_CFG_BYTES)
        max_insns = min(max(_MAX_DISASM_INSNS, byte_len // 2), 1024)
        insns = disassemble_sample(
            sample_path,
            meta,
            address=addr,
            byte_length=byte_len,
            max_instructions=max_insns,
        )
        lines: list[str] = []
        for insn in insns:
            op = f" {insn.op_str}" if insn.op_str else ""
            cmt = f" ; {insn.comment}" if insn.comment else ""
            lines.append(f"0x{insn.address:x}: {insn.mnemonic}{op}{cmt}")
        return "\n".join(lines) if lines else f"; disassembly unavailable at 0x{addr:x}"

    def decompile(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
        *,
        include_disasm: bool = False,
    ) -> DecompileResult:
        addr, name, fn = self._resolve_target(sample_path, sample_sha256, target)
        disasm = self.disassemble_function(sample_path, sample_sha256, hex(addr))
        xr = self.xrefs(sample_path, sample_sha256, hex(addr))
        return DecompileResult(
            backend=self.name,
            address=addr,
            name=name,
            signature=fn.signature if fn else None,
            output_kind="disassembly_fallback",
            pseudocode=disasm,
            disassembly=disasm if include_disasm else None,
            callers=xr["callers"],
            callees=xr["callees"],
        )

    def xrefs(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> dict[str, list[XrefEntry]]:
        addr, name, fn = self._resolve_target(sample_path, sample_sha256, target)
        meta = self._metadata(sample_path, sample_sha256)
        fns = self.list_functions(sample_path, sample_sha256)
        by_addr = {f.address: f for f in fns}
        callees: list[XrefEntry] = []
        seen_callees: set[int] = set()

        byte_len = min(max(fn.size if fn and fn.size > 0 else 512, 64), _MAX_CFG_BYTES)
        try:
            insns = disassemble_sample(
                sample_path, meta, address=addr, byte_length=byte_len, max_instructions=1024
            )
        except Exception:  # noqa: BLE001
            insns = []

        for insn in insns:
            mnem = insn.mnemonic.lower()
            if mnem not in ("call", "callq", "bl", "jal", "jalr"):
                continue
            dst = parse_address(insn.op_str.strip().lstrip("#"))
            if dst and dst not in seen_callees:
                seen_callees.add(dst)
                dst_fn = by_addr.get(dst)
                callees.append(
                    XrefEntry(
                        from_addr=addr,
                        to_addr=dst,
                        xref_type="call",
                        from_name=name,
                        to_name=dst_fn.name if dst_fn else f"sub_{dst:x}",
                    )
                )

        # Bounded caller scan across non-import functions using direct call opcodes
        callers: list[XrefEntry] = []
        seen_callers: set[int] = set()
        if addr > 0:
            try:
                raw = sample_path.read_bytes()
                cs = _capstone_engine(meta.arch, bits=meta.bits or 64, endianness=meta.endianness)
            except Exception:  # noqa: BLE001
                raw = b""
                cs = None

            if cs is not None and raw:
                # Build quick address-to-file-offset lookup
                for cand in fns[:_MAX_XREF_SCAN_FUNCS]:
                    if cand.is_import or cand.address == addr or cand.address in seen_callers:
                        continue
                    c_len = min(max(cand.size or 256, 32), 4096)
                    for sec in meta.sections:
                        if sec.raw_size <= 0:
                            continue
                        if sec.virtual_address <= cand.address < sec.virtual_address + sec.raw_size:
                            off = sec.raw_offset + (cand.address - sec.virtual_address)
                            chunk = raw[off : off + c_len]
                            for ins in cs.disasm(chunk, cand.address):
                                if CS_GRP_CALL in ins.groups:
                                    dst = parse_address(ins.op_str.strip().lstrip("#"))
                                    if dst == addr:
                                        seen_callers.add(cand.address)
                                        callers.append(
                                            XrefEntry(
                                                from_addr=cand.address,
                                                to_addr=addr,
                                                xref_type="call",
                                                from_name=cand.name,
                                                to_name=name,
                                            )
                                        )
                                        break
                            break

        return {"callers": callers, "callees": callees}

    def cfg(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> CfgResult:
        addr, name, fn = self._resolve_target(sample_path, sample_sha256, target)
        meta = self._metadata(sample_path, sample_sha256)
        byte_len = min(max(fn.size if fn and fn.size > 0 else 512, 64), _MAX_CFG_BYTES)
        raw = sample_path.read_bytes()
        cs = _capstone_engine(meta.arch, bits=meta.bits or 64, endianness=meta.endianness)

        code = b""
        for sec in meta.sections:
            if sec.raw_size > 0 and sec.virtual_address <= addr < sec.virtual_address + sec.raw_size:
                off = sec.raw_offset + (addr - sec.virtual_address)
                code = raw[off : off + byte_len]
                break
        if not code:
            return CfgResult(backend=self.name, address=addr, name=name, blocks=[])

        insns = list(cs.disasm(code, addr))
        if not insns:
            return CfgResult(backend=self.name, address=addr, name=name, blocks=[])

        addr_set = {int(i.address) for i in insns}
        leaders: set[int] = {int(insns[0].address)}
        for idx, ins in enumerate(insns):
            is_jump = any(g in (CS_GRP_JUMP, CS_GRP_BRANCH_RELATIVE) for g in ins.groups) and (
                CS_GRP_CALL not in ins.groups
            )
            is_ret = CS_GRP_RET in ins.groups
            if is_jump or is_ret:
                if idx + 1 < len(insns):
                    leaders.add(int(insns[idx + 1].address))
                if is_jump:
                    tgt = parse_address(ins.op_str.strip().lstrip("#"))
                    if tgt is not None and tgt in addr_set:
                        leaders.add(tgt)

        sorted_leaders = sorted(leaders)
        blocks: list[BasicBlock] = []
        for b_idx, start in enumerate(sorted_leaders):
            end = sorted_leaders[b_idx + 1] if b_idx + 1 < len(sorted_leaders) else (int(insns[-1].address) + int(insns[-1].size))
            b_insns = [i for i in insns if start <= int(i.address) < end]
            if not b_insns:
                continue
            last = b_insns[-1]
            is_jump = any(g in (CS_GRP_JUMP, CS_GRP_BRANCH_RELATIVE) for g in last.groups) and (
                CS_GRP_CALL not in last.groups
            )
            is_ret = CS_GRP_RET in last.groups
            jump_tgt: int | None = None
            fail_tgt: int | None = None
            if is_jump:
                tgt = parse_address(last.op_str.strip().lstrip("#"))
                if tgt is not None and tgt in addr_set:
                    jump_tgt = tgt
                unconditional = last.mnemonic.lower() in ("jmp", "jmpq", "b", "j")
                if not unconditional and b_idx + 1 < len(sorted_leaders):
                    fail_tgt = sorted_leaders[b_idx + 1]
            elif not is_ret and b_idx + 1 < len(sorted_leaders):
                fail_tgt = sorted_leaders[b_idx + 1]

            blocks.append(
                BasicBlock(
                    address=start,
                    size=int(last.address) + int(last.size) - start,
                    jump_target=jump_tgt,
                    fail_target=fail_tgt,
                    instructions=[f"0x{int(i.address):x}: {i.mnemonic} {i.op_str}".strip() for i in b_insns],
                )
            )

        return CfgResult(backend=self.name, address=addr, name=name, blocks=blocks)

    def diff(
        self,
        sample_a_path: Path,
        sample_a_sha256: str,
        sample_b_path: Path,
        sample_b_sha256: str,
    ) -> BinaryDiffResult:
        fns_a = self.list_functions(sample_a_path, sample_a_sha256)
        fns_b = self.list_functions(sample_b_path, sample_b_sha256)
        return compute_function_diff(
            sample_a_path,
            sample_a_sha256,
            fns_a,
            sample_b_path,
            sample_b_sha256,
            fns_b,
            self.name,
        )
