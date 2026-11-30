"""Ghidra Headless decompiler backend reusing the preserved Java analysis scripts."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Literal

from rikune.backends.rizin import _strip_symbol_prefix, parse_address
from rikune.config import RikuneConfig
from rikune.core.models import (
    BasicBlock,
    BinaryDiffEntry,
    BinaryDiffResult,
    CfgResult,
    DecompileResult,
    FunctionInfo,
    XrefEntry,
)
from rikune.core.store import SQLiteStore

SCRIPTS_DIR = Path(__file__).resolve().parent / "ghidra_scripts"


def _normalize_target(target: str) -> str:
    addr = parse_address(target)
    if addr is not None:
        return hex(addr)
    return target.strip()


class GhidraBackend:
    """Headless Ghidra backend backed by per-sample persistent Ghidra projects."""

    name = "ghidra"

    def __init__(self, config: RikuneConfig, store: SQLiteStore | None = None) -> None:
        self.config = config
        self.store = store

    def is_available(self) -> bool:
        return self.config.ghidra_headless is not None and self.config.ghidra_headless.is_file()

    def _project_dir(self, sample_sha256: str) -> Path:
        p = self.config.ghidra_projects_dir / sample_sha256[:16]
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _run_script(
        self,
        sample_path: Path,
        sample_sha256: str,
        script_name: str,
        script_args: list[str] | None = None,
    ) -> dict[str, Any]:
        if not self.is_available() or self.config.ghidra_headless is None:
            raise RuntimeError("Ghidra analyzeHeadless not found. Set GHIDRA_HOME or GHIDRA_HEADLESS.")

        proj_dir = self._project_dir(sample_sha256)
        proj_name = f"rikune_{sample_sha256[:12]}"
        gpr_file = proj_dir / f"{proj_name}.gpr"

        cmd: list[str] = [
            str(self.config.ghidra_headless),
            str(proj_dir),
            proj_name,
        ]
        if gpr_file.exists():
            cmd.extend(["-process", sample_path.name, "-noanalysis"])
        else:
            cmd.extend(["-import", str(sample_path), "-overwrite"])

        cmd.extend(["-scriptPath", str(SCRIPTS_DIR), "-postScript", script_name])
        if script_args:
            cmd.extend(script_args)

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(self.config.command_timeout_s, 300),
            check=False,
        )
        payload = _parse_ghidra_json(proc.stdout)
        if payload is None:
            raise RuntimeError(
                f"Ghidra script {script_name} failed (exit {proc.returncode}): "
                f"{(proc.stderr or proc.stdout)[-800:]}"
            )
        return payload

    def list_functions(self, sample_path: Path, sample_sha256: str) -> list[FunctionInfo]:
        if self.store is not None:
            cached = self.store.get_cached(sample_sha256, self.name, "list_functions")
            if isinstance(cached, list):
                return [FunctionInfo.model_validate(item) for item in cached]

        data = self._run_script(sample_path, sample_sha256, "ExtractFunctions.java")
        raw_fns = data.get("functions", []) if isinstance(data, dict) else []
        out: list[FunctionInfo] = []
        for f in raw_fns:
            addr = parse_address(str(f.get("address", "0"))) or 0
            out.append(
                FunctionInfo(
                    address=addr,
                    name=str(f.get("name", f"FUN_{addr:x}")),
                    size=int(f.get("size", 0)),
                    calling_convention=f.get("calling_convention"),
                    signature=f.get("signature"),
                    callers_count=len(f.get("callers") or []),
                    callees_count=len(f.get("callees") or []),
                    is_import=bool(f.get("is_external", False)),
                    is_thunk=bool(f.get("is_thunk", False)),
                )
            )
        if self.store is not None:
            self.store.set_cached(
                sample_sha256,
                self.name,
                "list_functions",
                [fn.model_dump(mode="json") for fn in out],
            )
        return out

    def decompile(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
        *,
        include_disasm: bool = False,
    ) -> DecompileResult:
        cache_target = f"{_normalize_target(target)}:disasm={int(include_disasm)}"
        if self.store is not None:
            cached = self.store.get_cached(
                sample_sha256, self.name, "decompile", target=cache_target
            )
            if isinstance(cached, dict):
                return DecompileResult.model_validate(cached)

        data = self._run_script(sample_path, sample_sha256, "DecompileFunction.java", [target])
        addr = parse_address(str(data.get("address", target))) or 0
        callers = [
            XrefEntry(
                from_addr=parse_address(str(c.get("address", "0"))) or 0,
                to_addr=addr,
                xref_type="call",
                from_name=c.get("name"),
                to_name=data.get("name"),
            )
            for c in data.get("callers", [])
        ]
        callees = [
            XrefEntry(
                from_addr=addr,
                to_addr=parse_address(str(c.get("address", "0"))) or 0,
                xref_type="call",
                from_name=data.get("name"),
                to_name=c.get("name"),
            )
            for c in data.get("callees", [])
        ]
        result = DecompileResult(
            backend=self.name,
            address=addr,
            name=str(data.get("name", target)),
            signature=data.get("signature"),
            output_kind="pseudocode",
            pseudocode=str(data.get("pseudocode") or data.get("code") or ""),
            disassembly=data.get("disassembly") if include_disasm else None,
            callers=callers,
            callees=callees,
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

    def disassemble_function(self, sample_path: Path, sample_sha256: str, target: str) -> str:
        res = self.decompile(sample_path, sample_sha256, target, include_disasm=True)
        return res.disassembly or res.pseudocode

    def xrefs(self, sample_path: Path, sample_sha256: str, target: str) -> dict[str, list[XrefEntry]]:
        cache_target = _normalize_target(target)
        if self.store is not None:
            cached = self.store.get_cached(sample_sha256, self.name, "xrefs", target=cache_target)
            if isinstance(cached, dict):
                return {
                    "callers": [XrefEntry.model_validate(x) for x in cached.get("callers", [])],
                    "callees": [XrefEntry.model_validate(x) for x in cached.get("callees", [])],
                }

        data = self._run_script(sample_path, sample_sha256, "AnalyzeCrossReferences.java", [target])
        addr = parse_address(str(data.get("address", target))) or 0
        callers = [
            XrefEntry(
                from_addr=parse_address(str(x.get("address", "0"))) or 0,
                to_addr=addr,
                xref_type=str(x.get("type", "call")).lower(),
                from_name=x.get("name"),
            )
            for x in data.get("inbound", data.get("callers", []))
        ]
        callees = [
            XrefEntry(
                from_addr=addr,
                to_addr=parse_address(str(x.get("address", "0"))) or 0,
                xref_type=str(x.get("type", "call")).lower(),
                to_name=x.get("name"),
            )
            for x in data.get("outbound", data.get("callees", []))
        ]
        result = {"callers": callers, "callees": callees}
        if self.store is not None:
            self.store.set_cached(
                sample_sha256,
                self.name,
                "xrefs",
                {
                    "callers": [x.model_dump(mode="json") for x in callers],
                    "callees": [x.model_dump(mode="json") for x in callees],
                },
                target=cache_target,
            )
        return result

    def cfg(self, sample_path: Path, sample_sha256: str, target: str) -> CfgResult:
        cache_target = _normalize_target(target)
        if self.store is not None:
            cached = self.store.get_cached(sample_sha256, self.name, "cfg", target=cache_target)
            if isinstance(cached, dict):
                return CfgResult.model_validate(cached)

        data = self._run_script(sample_path, sample_sha256, "ExtractCFG.java", [target])
        addr = parse_address(str(data.get("address", target))) or 0
        blocks: list[BasicBlock] = []
        for blk in data.get("nodes", data.get("blocks", [])):
            b_addr = parse_address(str(blk.get("address", "0"))) or 0
            blocks.append(
                BasicBlock(
                    address=b_addr,
                    size=int(blk.get("size", 0)),
                    instructions=list(blk.get("instructions", [])),
                )
            )
        result = CfgResult(
            backend=self.name,
            address=addr,
            name=str(data.get("name", target)),
            blocks=blocks,
        )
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
        map_a = {_strip_symbol_prefix(f.name): f for f in fns_a}
        map_b = {_strip_symbol_prefix(f.name): f for f in fns_b}

        entries: list[BinaryDiffEntry] = []
        counts = {"matched": 0, "modified": 0, "only_a": 0, "only_b": 0}
        for key in sorted(set(map_a) | set(map_b)):
            fa, fb = map_a.get(key), map_b.get(key)
            if fa and fb:
                sim = round(1.0 - abs(fa.size - fb.size) / max(fa.size, fb.size, 1), 3)
                status: Literal["matched", "modified", "only_a", "only_b"] = (
                    "matched" if fa.size == fb.size else "modified"
                )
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
                entries.append(BinaryDiffEntry(status="only_a", name_a=fa.name, addr_a=fa.address))
            elif fb:
                counts["only_b"] += 1
                entries.append(BinaryDiffEntry(status="only_b", name_b=fb.name, addr_b=fb.address))
        return BinaryDiffResult(
            sample_a=sample_a_sha256,
            sample_b=sample_b_sha256,
            backend=self.name,
            summary=counts,
            entries=entries,
        )


def _parse_ghidra_json(stdout: str) -> dict[str, Any] | None:
    for line in reversed(stdout.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                continue
    return None
