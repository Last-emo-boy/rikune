"""Rizin decompiler & binary analysis backend (fast, free, cross-platform)."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any, Literal

from rikune.config import RikuneConfig
from rikune.core.models import (
    BasicBlock,
    BinaryDiffEntry,
    BinaryDiffResult,
    BinaryMetadata,
    CfgResult,
    DecompileResult,
    FunctionInfo,
    XrefEntry,
)
from rikune.core.store import SQLiteStore
from rikune.static.disasm import disassemble_sample, vaddr_to_file_offset
from rikune.static.formats import extract_pe64_pdata, parse_binary_metadata


def parse_address(value: str | int) -> int | None:
    if isinstance(value, int):
        return value
    s = value.strip().lower()
    if s.startswith("0x"):
        try:
            return int(s, 16)
        except ValueError:
            return None
    if s.isdigit():
        return int(s)
    return None


class RizinBackend:
    """Decompiler backend powered by headless `rizin` CLI."""

    name = "rizin"

    def __init__(self, config: RikuneConfig, store: SQLiteStore | None = None) -> None:
        self.config = config
        self.store = store
        # Lightweight in-memory function-table cache keyed by sample sha256.
        self._fn_cache: dict[str, list[dict[str, Any]]] = {}
        self._decompiler_status: dict[str, Any] | None = None

    def is_available(self) -> bool:
        return bool(self.config.rizin_bin)

    def decompiler_status(self) -> dict[str, Any]:
        """Probe available Rizin decompiler plugins once and cache on the instance."""
        if self._decompiler_status is not None:
            return dict(self._decompiler_status)

        unavailable: dict[str, Any] = {
            "available": False,
            "has_pdg": False,
            "has_pdc": False,
            "mode": "disassembly_only",
        }
        if not self.config.rizin_bin:
            self._decompiler_status = unavailable
            return dict(unavailable)

        try:
            proc = subprocess.run(
                [
                    self.config.rizin_bin,
                    "-q",
                    "-e",
                    "scr.color=0",
                    "-c",
                    "Lc; pd?",
                    "--",
                ],
                capture_output=True,
                text=True,
                timeout=min(self.config.command_timeout_s, 15),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            self._decompiler_status = unavailable
            return dict(unavailable)

        if proc.returncode != 0 and not proc.stdout.strip():
            self._decompiler_status = unavailable
            return dict(unavailable)

        has_pdg, has_pdc = _parse_decompiler_probe(proc.stdout)
        mode: Literal["pdg", "pdc", "disassembly_only"] = (
            "pdg" if has_pdg else ("pdc" if has_pdc else "disassembly_only")
        )
        status: dict[str, Any] = {
            "available": True,
            "has_pdg": has_pdg,
            "has_pdc": has_pdc,
            "mode": mode,
        }
        self._decompiler_status = status
        return dict(status)

    def _run(self, sample_path: Path, commands: str, *, timeout: int | None = None) -> str:
        if not self.config.rizin_bin:
            raise RuntimeError("rizin binary not found in PATH or RIKUNE_RIZIN_BIN.")
        proc = subprocess.run(
            [
                self.config.rizin_bin,
                "-q",
                "-e",
                "scr.color=0",
                "-e",
                "bin.relocs.apply=true",
                "-c",
                commands,
                str(sample_path),
            ],
            capture_output=True,
            text=True,
            timeout=timeout or self.config.command_timeout_s,
            check=False,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            raise RuntimeError(f"rizin failed (exit {proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout

    def _rzdb_path(self, sample_sha256: str) -> Path:
        key = (sample_sha256 or "unknown")[:16]
        return self.config.home / "rizin-cache" / f"{key}.rzdb"

    def _run_project(
        self,
        rzdb_path: Path,
        command: str,
        *,
        timeout: int | None = None,
    ) -> tuple[bool, str]:
        if not self.config.rizin_bin:
            raise RuntimeError("rizin binary not found in PATH or RIKUNE_RIZIN_BIN.")
        proc = subprocess.run(
            [
                self.config.rizin_bin,
                "-q",
                "-e",
                "scr.color=0",
                "-p",
                str(rzdb_path),
                "-c",
                command,
            ],
            capture_output=True,
            text=True,
            timeout=timeout or self.config.command_timeout_s,
            check=False,
        )
        stderr_low = proc.stderr.lower()
        if (
            proc.returncode != 0
            or "failed to load project" in stderr_low
            or "cannot open project" in stderr_low
        ):
            return False, ""
        if proc.stdout.strip():
            return True, proc.stdout
        if "does not exist" in stderr_low or "unknown command" in stderr_low:
            return True, ""
        return False, ""

    def _run_cached(
        self,
        sample_path: Path,
        sample_sha256: str,
        command: str,
        *,
        timeout: int | None = None,
    ) -> str:
        # Preserve instance-level `_run` mocks/overrides used in tests.
        if "_run" in self.__dict__:
            return self._run(sample_path, f"aaa; {command}", timeout=timeout)
        if not self.config.rizin_bin:
            raise RuntimeError("rizin binary not found in PATH or RIKUNE_RIZIN_BIN.")

        rzdb_path = self._rzdb_path(sample_sha256)
        try:
            has_rzdb = rzdb_path.is_file() and rzdb_path.stat().st_size > 0
        except OSError:
            has_rzdb = False

        if has_rzdb:
            try:
                ok, stdout = self._run_project(rzdb_path, command, timeout=timeout)
                if ok:
                    return stdout
            except (OSError, subprocess.SubprocessError):
                pass
            return self._run(sample_path, f"aaa; {command}", timeout=timeout)

        can_cache = False
        try:
            rzdb_path.parent.mkdir(parents=True, exist_ok=True)
            can_cache = rzdb_path.parent.is_dir()
        except OSError:
            can_cache = False

        if can_cache:
            escaped = str(rzdb_path).replace("\\", "\\\\").replace('"', '\\"')
            return self._run(sample_path, f'aaa; Ps "{escaped}"; {command}', timeout=timeout)
        return self._run(sample_path, f"aaa; {command}", timeout=timeout)

    def _raw_functions(self, sample_path: Path, sample_sha256: str) -> list[dict[str, Any]]:
        cached = self._fn_cache.get(sample_sha256)
        if cached is not None:
            return cached
        if self.store is not None:
            db_cached = self.store.get_cached(sample_sha256, self.name, "raw_functions")
            if isinstance(db_cached, list):
                self._fn_cache[sample_sha256] = db_cached
                return db_cached
        raw = self._run_cached(sample_path, sample_sha256, "aflj")
        data = _extract_json(raw, default=[])
        if not isinstance(data, list):
            data = []
        self._fn_cache[sample_sha256] = data
        if self.store is not None:
            self.store.set_cached(sample_sha256, self.name, "raw_functions", data)
        return data

    def _resolve_target(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> tuple[int, str, dict[str, Any] | None]:
        addr = parse_address(target)
        raw_fns = self._raw_functions(sample_path, sample_sha256)
        if addr is not None:
            # 1. Exact start-address match always wins over overlapping outer spans (e.g. entry.init0).
            for f in raw_fns:
                if int(f.get("offset", 0)) == addr:
                    return addr, str(f.get("name", f"fcn_{addr:x}")), f
            # 2. Otherwise pick the narrowest enclosing function.
            containing = [
                f
                for f in raw_fns
                if int(f.get("size", 0)) > 0
                and int(f.get("offset", 0)) <= addr < int(f.get("offset", 0)) + int(f.get("size", 0))
            ]
            if containing:
                best = min(containing, key=lambda f: int(f.get("size", 0)))
                off = int(best.get("offset", 0))
                return off, str(best.get("name", f"fcn_{off:x}")), best
            return addr, f"sub_{addr:x}", None

        needle = target.strip()
        needle_lower = needle.lower()

        # Exact match first, then common symbol prefix variants (sym._foo, _foo, entry0 for main).
        for f in raw_fns:
            name = str(f.get("name", ""))
            if name == needle:
                return int(f["offset"]), name, f

        candidates: list[dict[str, Any]] = []
        for f in raw_fns:
            name = str(f.get("name", ""))
            clean = _strip_symbol_prefix(name).lower()
            if clean == needle_lower or (needle_lower == "main" and name in ("entry0", "main", "sym._main")):
                candidates.append(f)
        if candidates:
            best = candidates[0]
            return int(best["offset"]), str(best["name"]), best

        for f in raw_fns:
            name = str(f.get("name", ""))
            if needle_lower in name.lower():
                return int(f["offset"]), name, f

        raise KeyError(f"Function '{target}' not found in sample {sample_sha256[:12]}")

    def list_functions(self, sample_path: Path, sample_sha256: str) -> list[FunctionInfo]:
        raw_fns = self._raw_functions(sample_path, sample_sha256)
        functions: list[FunctionInfo] = []
        for f in raw_fns:
            name = str(f.get("name", ""))
            is_imp = name.startswith("sym.imp.") or f.get("type") == "imp"
            callrefs = f.get("callrefs") or []
            codexrefs = f.get("codexrefs") or []
            functions.append(
                FunctionInfo(
                    address=int(f.get("offset", 0)),
                    name=name,
                    size=int(f.get("size", 0)),
                    calling_convention=f.get("calltype"),
                    signature=f.get("signature"),
                    callers_count=len(codexrefs),
                    callees_count=len(callrefs),
                    is_import=is_imp,
                    is_thunk=is_imp or int(f.get("size", 0)) <= 16,
                )
            )
        return functions

    def decompile(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
        *,
        include_disasm: bool = False,
    ) -> DecompileResult:
        addr, name, raw_fn = self._resolve_target(sample_path, sample_sha256, target)
        cache_target = f"{hex(addr)}:disasm={int(include_disasm)}"
        if self.store is not None:
            cached = self.store.get_cached(
                sample_sha256, self.name, "decompile", target=cache_target
            )
            if isinstance(cached, dict):
                return DecompileResult.model_validate(cached)

        # Try rz-ghidra (`pdg`), fall back to built-in `pdc`, then Rizin `pdf`, then Capstone.
        output_kind: Literal["pseudocode", "disassembly_fallback"] = "pseudocode"
        pseudocode = self._run_cached(sample_path, sample_sha256, f"pdg @ {addr}").strip()
        if not _is_valid_decompile_output(pseudocode, "pdg"):
            pseudocode = self._run_cached(sample_path, sample_sha256, f"pdc @ {addr}").strip()
            if not _is_valid_decompile_output(pseudocode, "pdc"):
                pseudocode = self._run_cached(sample_path, sample_sha256, f"pdf @ {addr}").strip()
                output_kind = "disassembly_fallback"
                if not _is_valid_disasm_output(pseudocode):
                    pseudocode = _capstone_disasm_fallback(
                        sample_path, addr, max_instructions=60
                    )

        if include_disasm:
            if output_kind == "disassembly_fallback":
                disasm: str | None = pseudocode
            else:
                raw_disasm = self._run_cached(sample_path, sample_sha256, f"pdf @ {addr}").strip()
                disasm = (
                    raw_disasm
                    if _is_valid_disasm_output(raw_disasm)
                    else _capstone_disasm_fallback(sample_path, addr, max_instructions=60)
                )
        else:
            disasm = None
        xref_map = self.xrefs(sample_path, sample_sha256, hex(addr))

        result = DecompileResult(
            backend=self.name,
            address=addr,
            name=name,
            signature=raw_fn.get("signature") if raw_fn else None,
            output_kind=output_kind,
            pseudocode=pseudocode,
            disassembly=disasm,
            callers=xref_map["callers"],
            callees=xref_map["callees"],
        )
        if self.store is not None:
            self.store.set_cached(
                sample_sha256,
                self.name,
                "decompile",
                result.model_dump(mode="json"),
                target=cache_target,
            )
        return result

    def disassemble_function(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> str:
        addr, _, _ = self._resolve_target(sample_path, sample_sha256, target)
        raw_disasm = self._run_cached(sample_path, sample_sha256, f"pdf @ {addr}").strip()
        if _is_valid_disasm_output(raw_disasm):
            return raw_disasm
        return _capstone_disasm_fallback(sample_path, addr, max_instructions=60)

    def xrefs(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> dict[str, list[XrefEntry]]:
        addr, name, raw_fn = self._resolve_target(sample_path, sample_sha256, target)
        raw_fns = self._raw_functions(sample_path, sample_sha256)
        addr_to_name = {int(f.get("offset", 0)): str(f.get("name", "")) for f in raw_fns}

        def _containing_fn(a: int) -> tuple[int, str]:
            for f in raw_fns:
                if int(f.get("offset", 0)) == a:
                    return a, str(f.get("name", f"sub_{a:x}"))
            containing = [
                f
                for f in raw_fns
                if int(f.get("offset", 0)) <= a < int(f.get("offset", 0)) + max(1, int(f.get("size", 0)))
            ]
            if containing:
                best = min(containing, key=lambda f: max(1, int(f.get("size", 0))))
                start = int(best.get("offset", 0))
                return start, str(best.get("name", f"sub_{start:x}"))
            return a, addr_to_name.get(a, f"0x{a:x}")

        callers: list[XrefEntry] = []
        callees: list[XrefEntry] = []

        if raw_fn is not None:
            for ref in raw_fn.get("codexrefs") or []:
                ref_addr = int(ref.get("addr", 0))
                if ref_addr == 0:
                    continue
                fn_addr, fn_name = _containing_fn(ref_addr)
                callers.append(
                    XrefEntry(
                        from_addr=fn_addr,
                        to_addr=addr,
                        xref_type=str(ref.get("type", "call")).lower(),
                        from_name=fn_name,
                        to_name=name,
                    )
                )
            for ref in raw_fn.get("callrefs") or []:
                dst = int(ref.get("addr", 0))
                if dst == 0:
                    continue
                dst_addr, dst_name = _containing_fn(dst)
                callees.append(
                    XrefEntry(
                        from_addr=addr,
                        to_addr=dst_addr,
                        xref_type=str(ref.get("type", "call")).lower(),
                        from_name=name,
                        to_name=dst_name,
                    )
                )

        if not callers:
            # Reverse-index callrefs across already-cached raw_fns (O(N), zero extra subprocess)
            # so PLT thunks / imports like sym.imp.execl always report all calling functions.
            for fn_entry in raw_fns:
                src_start = int(fn_entry.get("offset", 0))
                src_name = str(fn_entry.get("name", f"sub_{src_start:x}"))
                for ref in fn_entry.get("callrefs") or []:
                    if int(ref.get("addr", 0)) == addr:
                        callers.append(
                            XrefEntry(
                                from_addr=src_start,
                                to_addr=addr,
                                xref_type=str(ref.get("type", "call")).lower(),
                                from_name=src_name,
                                to_name=name,
                            )
                        )
                        break

        if not callers and addr > 0:
            # Final fallback: query Rizin `axtj` directly (cached via .rzdb) for PLT/GOT xrefs.
            try:
                axtj_raw = self._run_cached(sample_path, sample_sha256, f"axtj @ {addr}")
                axtj_data = _extract_json(axtj_raw, default=[])
                if isinstance(axtj_data, list):
                    for ref in axtj_data:
                        ref_from = int(ref.get("from", 0))
                        if ref_from == 0:
                            continue
                        fn_addr, fn_name = _containing_fn(ref_from)
                        callers.append(
                            XrefEntry(
                                from_addr=fn_addr,
                                to_addr=addr,
                                xref_type=str(ref.get("type", "call")).lower(),
                                from_name=fn_name,
                                to_name=name,
                            )
                        )
            except Exception:  # noqa: BLE001
                pass

        # Deduplicate while preserving order.
        callers = _dedup_xrefs(callers)
        callees = _dedup_xrefs(callees)
        return {"callers": callers, "callees": callees}

    def cfg(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
    ) -> CfgResult:
        addr, name, _ = self._resolve_target(sample_path, sample_sha256, target)
        cache_target = hex(addr)
        if self.store is not None:
            cached = self.store.get_cached(sample_sha256, self.name, "cfg", target=cache_target)
            if isinstance(cached, dict):
                return CfgResult.model_validate(cached)

        raw = self._run_cached(sample_path, sample_sha256, f"agj @ {addr}")
        graphs = _extract_json(raw, default=[])
        blocks: list[BasicBlock] = []
        if isinstance(graphs, list) and graphs:
            for blk in graphs[0].get("blocks", []):
                ops = [str(op.get("opcode", "")) for op in blk.get("ops", []) if op.get("opcode")]
                blocks.append(
                    BasicBlock(
                        address=int(blk.get("offset", 0)),
                        size=int(blk.get("size", 0)),
                        instructions=ops,
                        jump_target=int(blk["jump"]) if blk.get("jump") is not None else None,
                        fail_target=int(blk["fail"]) if blk.get("fail") is not None else None,
                    )
                )
        result = CfgResult(backend=self.name, address=addr, name=name, blocks=blocks)
        if self.store is not None:
            self.store.set_cached(
                sample_sha256,
                self.name,
                "cfg",
                result.model_dump(mode="json"),
                target=cache_target,
            )
        return result

    def diff(
        self,
        sample_a_path: Path,
        sample_a_sha256: str,
        sample_b_path: Path,
        sample_b_sha256: str,
    ) -> BinaryDiffResult:
        fns_a = [f for f in self.list_functions(sample_a_path, sample_a_sha256) if not f.is_import]
        fns_b = [f for f in self.list_functions(sample_b_path, sample_b_sha256) if not f.is_import]
        return compute_function_diff(
            sample_a_path,
            sample_a_sha256,
            fns_a,
            sample_b_path,
            sample_b_sha256,
            fns_b,
            self.name,
        )


def _load_binary_for_diff(path: Path) -> tuple[bytes | None, BinaryMetadata | None]:
    try:
        if not path.is_file():
            return None, None
        raw = path.read_bytes()
    except OSError:
        return None, None
    try:
        meta = parse_binary_metadata(path)
    except Exception:
        meta = BinaryMetadata(file_format="raw")
    return raw, meta


def _slice_function_bytes(
    fn: FunctionInfo,
    raw: bytes | None,
    meta: BinaryMetadata | None,
) -> bytes:
    if raw is None or meta is None or fn.size <= 0:
        return b""
    offset = vaddr_to_file_offset(fn.address, meta)
    if offset is None and meta.file_format in ("raw", "wasm") and 0 <= fn.address < len(raw):
        offset = fn.address
    if offset is None or offset < 0 or offset >= len(raw):
        return b""
    return raw[offset : offset + fn.size]


def compute_function_diff(
    sample_a_path: Path,
    sample_a_sha256: str,
    fns_a: list[FunctionInfo],
    sample_b_path: Path,
    sample_b_sha256: str,
    fns_b: list[FunctionInfo],
    backend_name: str,
) -> BinaryDiffResult:
    """Compute byte-aware function diff between two samples, falling back to size+edge."""
    raw_a, meta_a = _load_binary_for_diff(sample_a_path)
    raw_b, meta_b = _load_binary_for_diff(sample_b_path)

    map_a = {_strip_symbol_prefix(f.name): f for f in fns_a if not f.is_import}
    map_b = {_strip_symbol_prefix(f.name): f for f in fns_b if not f.is_import}

    entries: list[BinaryDiffEntry] = []
    counts = {"matched": 0, "modified": 0, "only_a": 0, "only_b": 0}

    for key in sorted(set(map_a) | set(map_b)):
        fa = map_a.get(key)
        fb = map_b.get(key)
        if fa and fb:
            max_sz = max(fa.size, fb.size, 1)
            size_sim = 1.0 - abs(fa.size - fb.size) / max_sz
            edge_delta = abs(fa.callees_count - fb.callees_count) + abs(
                fa.callers_count - fb.callers_count
            )

            bytes_a = _slice_function_bytes(fa, raw_a, meta_a)
            bytes_b = _slice_function_bytes(fb, raw_b, meta_b)

            status: Literal["matched", "modified", "only_a", "only_b"]
            if bytes_a and bytes_b:
                if bytes_a == bytes_b and fa.size == fb.size:
                    status = "matched"
                    sim = 1.0
                else:
                    byte_sim = sum(
                        1 for x, y in zip(bytes_a, bytes_b, strict=False) if x == y
                    ) / max(len(bytes_a), len(bytes_b), 1)
                    raw_sim = max(0.0, min(byte_sim, size_sim) - 0.05 * edge_delta)
                    sim = min(0.999, round(raw_sim, 3))
                    status = "modified"
            else:
                sim = round(max(0.0, size_sim - 0.05 * edge_delta), 3)
                status = "matched" if sim >= 0.98 and fa.size == fb.size else "modified"

            counts[status] += 1
            entries.append(
                BinaryDiffEntry(
                    status=status,
                    name_a=fa.name,
                    addr_a=fa.address,
                    name_b=fb.name,
                    addr_b=fb.address,
                    similarity=sim,
                )
            )
        elif fa:
            counts["only_a"] += 1
            entries.append(
                BinaryDiffEntry(status="only_a", name_a=fa.name, addr_a=fa.address, similarity=0.0)
            )
        elif fb:
            counts["only_b"] += 1
            entries.append(
                BinaryDiffEntry(status="only_b", name_b=fb.name, addr_b=fb.address, similarity=0.0)
            )

    return BinaryDiffResult(
        sample_a=sample_a_sha256,
        sample_b=sample_b_sha256,
        backend=backend_name,
        summary=counts,
        entries=entries,
    )


_PDG_LINE_RE = re.compile(r"^\s*(?:[│|]\s*)?(?:Usage:\s*)?pdg(?:\b|\[|\?)")
_PDC_LINE_RE = re.compile(r"^\s*(?:[│|]\s*)?(?:Usage:\s*)?pdc(?:\b|\[|\?)")
_GHIDRA_PLUGIN_RE = re.compile(r"^\s*(?:rz-)?ghidra\s*:", re.IGNORECASE)


def _is_valid_decompile_output(text: str, cmd: str) -> bool:
    stripped = text.strip()
    if not stripped or len(stripped) < 12:
        return False
    low = stripped.lower()
    error_markers = (
        f"command '{cmd}' does not exist",
        "unknown command",
        "error while executing command",
        "displaying the help of command 'pd'",
        "usage: pd[?]",
    )
    return not any(marker in low for marker in error_markers)


def _is_valid_disasm_output(text: str) -> bool:
    stripped = text.strip()
    if not stripped or len(stripped) < 12:
        return False
    low = stripped.lower()
    error_markers = (
        "cannot find function",
        "unknown command",
        "error while executing command",
        "command 'pdf' does not exist",
    )
    return not any(marker in low for marker in error_markers)


def _capstone_disasm_fallback(
    sample_path: Path,
    addr: int,
    *,
    max_instructions: int = 60,
) -> str:
    """Fall back to Capstone annotated disassembly when Rizin `pdf` yields empty output."""
    try:
        meta = parse_binary_metadata(sample_path)
    except Exception:
        meta = BinaryMetadata(file_format="raw")

    pdata_size: int | None = None
    if meta.file_format == "pe" and meta.bits == 64:
        pdata_list = meta.extra.get("pdata_functions") or extract_pe64_pdata(sample_path, meta)
        for entry in pdata_list:
            if int(entry.get("address", 0)) == addr and int(entry.get("size", 0)) > 0:
                pdata_size = min(int(entry["size"]), 16384)
                break

    if pdata_size is not None:
        byte_len = pdata_size
        eff_max_insns = max(max_instructions, min(2048, pdata_size))
    else:
        byte_len = max(512, max_instructions * 8)
        eff_max_insns = max_instructions
    insns = []
    err_detail: str | None = None
    try:
        insns = disassemble_sample(
            sample_path,
            meta,
            address=addr,
            byte_length=byte_len,
            max_instructions=eff_max_insns,
        )
    except Exception as exc:
        err_detail = str(exc)
        if meta.arch in ("unknown", ""):
            try:
                insns = disassemble_sample(
                    sample_path,
                    meta,
                    address=addr,
                    byte_length=byte_len,
                    max_instructions=eff_max_insns,
                    arch_override="x86_64",
                )
            except Exception:
                insns = []

    if not insns:
        suffix = f" ({err_detail})" if err_detail else ""
        return f"; disassembly unavailable at 0x{addr:x}{suffix}"

    lines: list[str] = []
    for insn in insns:
        op_part = f" {insn.op_str}" if insn.op_str else ""
        line = f"0x{insn.address:x}: {insn.mnemonic}{op_part}"
        if insn.comment:
            line += f" ; {insn.comment}"
        lines.append(line)
    return "\n".join(lines)


def _parse_decompiler_probe(stdout: str) -> tuple[bool, bool]:
    has_pdg = False
    has_pdc = False
    for line in stdout.splitlines():
        low = line.lower()
        if "does not exist" in low or "unknown command" in low or "error while" in low:
            continue
        if _PDG_LINE_RE.match(line) or _GHIDRA_PLUGIN_RE.match(line):
            has_pdg = True
        if _PDC_LINE_RE.match(line):
            has_pdc = True
    return has_pdg, has_pdc


def _strip_symbol_prefix(name: str) -> str:
    for prefix in ("sym.imp.", "sym._", "sym.", "fcn."):
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name.lstrip("_")


def _extract_json(text: str, *, default: Any) -> Any:
    s = text.strip()
    if not s:
        return default
    for opener in ("[", "{"):
        idx = s.find(opener)
        if idx != -1:
            try:
                return json.loads(s[idx:])
            except json.JSONDecodeError:
                continue
    return default


def _dedup_xrefs(items: list[XrefEntry]) -> list[XrefEntry]:
    seen: set[tuple[int, int, str]] = set()
    out: list[XrefEntry] = []
    for item in items:
        key = (item.from_addr, item.to_addr, item.xref_type)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out
