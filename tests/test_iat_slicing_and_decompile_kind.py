"""Tests for MSVC direct-IAT anchor slicing and decompiler output_kind transparency."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest

from rikune.backends.bridge import ExternalBridgeBackend
from rikune.backends.ghidra import GhidraBackend
from rikune.backends.rizin import RizinBackend
from rikune.config import RikuneConfig
from rikune.core.models import (
    BinaryDiffResult,
    CfgResult,
    DecompileResult,
    FunctionInfo,
    ImportEntry,
    XrefEntry,
)
from rikune.graph.slicer import find_api_anchor_functions, slice_call_graph
from rikune.static.formats import parse_binary_metadata

IMAGE_BASE = 0x140000000
TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
TEXT_VA = IMAGE_BASE + TEXT_RVA
RDATA_VA = IMAGE_BASE + RDATA_RVA

IAT_CHECK_REMOTE_DEBUGGER_VA = RDATA_VA + 0x00
IAT_GET_THREAD_CONTEXT_VA = RDATA_VA + 0x08
IAT_VIRTUAL_PROTECT_VA = RDATA_VA + 0x10
IAT_EXIT_PROCESS_VA = RDATA_VA + 0x18


def _rel32(next_va: int, target_va: int) -> bytes:
    return struct.pack("<i", target_va - next_va)


def _call_iat(insn_va: int, iat_va: int) -> bytes:
    # ff 15 <disp32> -> call qword ptr [rip + disp32]
    return b"\xff\x15" + _rel32(insn_va + 6, iat_va)


def _jmp_iat(insn_va: int, iat_va: int) -> bytes:
    # ff 25 <disp32> -> jmp qword ptr [rip + disp32]
    return b"\xff\x25" + _rel32(insn_va + 6, iat_va)


def _mov_rax_iat(insn_va: int, iat_va: int) -> bytes:
    # 48 8b 05 <disp32> -> mov rax, qword ptr [rip + disp32]
    return b"\x48\x8b\x05" + _rel32(insn_va + 7, iat_va)


def _call_rel(insn_va: int, target_va: int) -> bytes:
    # e8 <rel32> -> call target_va
    return b"\xe8" + _rel32(insn_va + 5, target_va)


def _build_msvc_pe64(
    *,
    include_jmp_and_mov_fns: bool = False,
) -> bytes:
    """Build a minimal valid PE32+ x86_64 binary with direct RIP-relative IAT calls."""
    # ----- Build .text (0x200 bytes, mapped at VA 0x140001000) -----
    text = bytearray(b"\xcc" * 0x200)

    def _put_fn(offset: int, code: bytes) -> None:
        text[offset : offset + len(code)] = code

    # 0x140001000: anti_debug_fn -> call qword ptr [rip + disp] (CheckRemoteDebuggerPresent)
    fn_anti_debug = TEXT_VA + 0x00
    anti_debug_code = (
        b"\x48\x83\xec\x28"  # sub rsp, 0x28
        + _call_iat(fn_anti_debug + 4, IAT_CHECK_REMOTE_DEBUGGER_VA)
        + b"\x48\x83\xc4\x28"  # add rsp, 0x28
        + b"\xc3"  # ret
    )
    _put_fn(0x00, anti_debug_code)

    # 0x140001040: main -> calls anti_debug_fn and decoy_1
    fn_main = TEXT_VA + 0x40
    fn_decoy_1 = TEXT_VA + 0x80
    fn_decoy_2 = TEXT_VA + 0xC0
    main_code = (
        b"\x48\x83\xec\x28"
        + _call_rel(fn_main + 4, fn_anti_debug)
        + _call_rel(fn_main + 9, fn_decoy_1)
        + b"\x48\x83\xc4\x28"
        + b"\xc3"
    )
    _put_fn(0x40, main_code)

    # 0x140001080: decoy_1 -> calls decoy_2 and benign ExitProcess IAT slot
    decoy_1_code = (
        b"\x48\x83\xec\x28"
        + _call_rel(fn_decoy_1 + 4, fn_decoy_2)
        + _call_iat(fn_decoy_1 + 9, IAT_EXIT_PROCESS_VA)
        + b"\x48\x83\xc4\x28"
        + b"\xc3"
    )
    _put_fn(0x80, decoy_1_code)

    # 0x1400010C0: decoy_2 -> xor eax, eax; ret
    _put_fn(0xC0, b"\x31\xc0\xc3")

    if include_jmp_and_mov_fns:
        # 0x140001100: ctx_tail_fn -> jmp qword ptr [rip + disp] (GetThreadContext)
        fn_ctx = TEXT_VA + 0x100
        _put_fn(0x100, _jmp_iat(fn_ctx, IAT_GET_THREAD_CONTEXT_VA))

        # 0x140001140: protect_load_fn -> mov rax, qword ptr [rip + disp] (VirtualProtect); jmp rax
        fn_vp = TEXT_VA + 0x140
        _put_fn(0x140, _mov_rax_iat(fn_vp, IAT_VIRTUAL_PROTECT_VA) + b"\xff\xe0")

    # ----- Build .rdata (0x200 bytes, mapped at VA 0x140002000) -----
    rdata = bytearray(0x200)
    hint_names = [
        (0xA0, b"CheckRemoteDebuggerPresent\x00"),
        (0xC0, b"GetThreadContext\x00"),
        (0xE0, b"VirtualProtect\x00"),
        (0x100, b"ExitProcess\x00"),
    ]
    for off, name_bytes in hint_names:
        rdata[off : off + 2] = struct.pack("<H", 0)
        rdata[off + 2 : off + 2 + len(name_bytes)] = name_bytes

    dll_name_off = 0x90
    dll_name = b"KERNEL32.dll\x00"
    rdata[dll_name_off : dll_name_off + len(dll_name)] = dll_name

    # IAT at .rdata+0x00 and ILT at .rdata+0x68
    iat_off = 0x00
    ilt_off = 0x68
    for idx, (hn_off, _) in enumerate(hint_names):
        entry_rva = RDATA_RVA + hn_off
        struct.pack_into("<Q", rdata, iat_off + idx * 8, entry_rva)
        struct.pack_into("<Q", rdata, ilt_off + idx * 8, entry_rva)
    struct.pack_into("<Q", rdata, iat_off + len(hint_names) * 8, 0)
    struct.pack_into("<Q", rdata, ilt_off + len(hint_names) * 8, 0)

    # Import Directory Table at .rdata+0x40 (1 descriptor + null descriptor)
    idt_off = 0x40
    struct.pack_into(
        "<IIIII",
        rdata,
        idt_off,
        RDATA_RVA + ilt_off,  # OriginalFirstThunk (ILT)
        0,  # TimeDateStamp
        0,  # ForwarderChain
        RDATA_RVA + dll_name_off,  # Name RVA
        RDATA_RVA + iat_off,  # FirstThunk (IAT)
    )

    # ----- Build PE headers (0x200 bytes) -----
    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", headers, 0x3C, pe_off)
    headers[pe_off : pe_off + 4] = b"PE\x00\x00"

    # COFF File Header (20 bytes at pe_off + 4)
    coff_off = pe_off + 4
    struct.pack_into(
        "<HHIIIHH",
        headers,
        coff_off,
        0x8664,  # Machine: AMD64
        2,  # NumberOfSections
        0,  # TimeDateStamp
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        0xF0,  # SizeOfOptionalHeader (PE32+ with 16 data dirs)
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # Optional Header PE32+ (240 bytes at coff_off + 20)
    opt_off = coff_off + 20
    struct.pack_into(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        headers,
        opt_off,
        0x020B,  # Magic: PE32+
        14,  # MajorLinkerVersion
        0,  # MinorLinkerVersion
        0x200,  # SizeOfCode
        0x200,  # SizeOfInitializedData
        0,  # SizeOfUninitializedData
        TEXT_RVA + 0x40,  # AddressOfEntryPoint (main)
        TEXT_RVA,  # BaseOfCode
        IMAGE_BASE,  # ImageBase
        0x1000,  # SectionAlignment
        0x200,  # FileAlignment
        6,  # MajorOperatingSystemVersion
        0,  # MinorOperatingSystemVersion
        0,  # MajorImageVersion
        0,  # MinorImageVersion
        6,  # MajorSubsystemVersion
        0,  # MinorSubsystemVersion
        0,  # Win32VersionValue
        0x3000,  # SizeOfImage
        0x200,  # SizeOfHeaders
        0,  # CheckSum
        3,  # Subsystem: WINDOWS_CUI
        0x0160,  # DllCharacteristics: DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT
        0x100000,  # SizeOfStackReserve
        0x1000,  # SizeOfStackCommit
        0x100000,  # SizeOfHeapReserve
        0x1000,  # SizeOfHeapCommit
        0,  # LoaderFlags
        16,  # NumberOfRvaAndSizes
    )

    # Data directories start at opt_off + 112 (16 * 8 bytes)
    dd_off = opt_off + 112
    # Import Table (index 1)
    struct.pack_into("<II", headers, dd_off + 1 * 8, RDATA_RVA + idt_off, 40)
    # IAT (index 12)
    struct.pack_into("<II", headers, dd_off + 12 * 8, RDATA_RVA + iat_off, (len(hint_names) + 1) * 8)

    # Section Headers start at opt_off + 0xF0
    sec_off = opt_off + 0xF0
    struct.pack_into(
        "<8sIIIIIIHHI",
        headers,
        sec_off,
        b".text\x00\x00\x00",
        0x200,  # VirtualSize
        TEXT_RVA,  # VirtualAddress
        0x200,  # SizeOfRawData
        0x200,  # PointerToRawData
        0,
        0,
        0,
        0,
        0x60000020,  # CODE | EXECUTE | READ
    )
    struct.pack_into(
        "<8sIIIIIIHHI",
        headers,
        sec_off + 40,
        b".rdata\x00\x00",
        0x200,  # VirtualSize
        RDATA_RVA,  # VirtualAddress
        0x200,  # SizeOfRawData
        0x400,  # PointerToRawData
        0,
        0,
        0,
        0,
        0x40000040,  # INITIALIZED_DATA | READ
    )

    return bytes(headers + text + rdata)


class FakeNoThunkBackend:
    """Fake backend mimicking MSVC release PE where Rizin aflj has NO sym.imp.* thunks."""

    name = "fake_msvc"

    def __init__(
        self,
        functions: list[FunctionInfo],
        edges: list[tuple[int, int]],
    ) -> None:
        self._functions = functions
        self._by_addr = {f.address: f for f in functions}
        self._callers: dict[int, list[XrefEntry]] = {}
        self._callees: dict[int, list[XrefEntry]] = {}
        for src, dst in edges:
            entry = XrefEntry(
                from_addr=src,
                to_addr=dst,
                xref_type="call",
                from_name=self._by_addr[src].name,
                to_name=self._by_addr[dst].name,
            )
            self._callees.setdefault(src, []).append(entry)
            self._callers.setdefault(dst, []).append(entry)
        self.decompile_calls = 0
        self.disasm_calls = 0

    def is_available(self) -> bool:
        return True

    def list_functions(self, sample_path: Path, sample_sha256: str) -> list[FunctionInfo]:
        return list(self._functions)

    def _parse_addr(self, target: str) -> int:
        if target.startswith(("0x", "0X")):
            return int(target, 16)
        for fn in self._functions:
            if fn.name == target:
                return fn.address
        raise KeyError(target)

    def xrefs(self, sample_path: Path, sample_sha256: str, target: str) -> dict[str, list[XrefEntry]]:
        addr = self._parse_addr(target)
        return {
            "callers": list(self._callers.get(addr, [])),
            "callees": list(self._callees.get(addr, [])),
        }

    def disassemble_function(self, sample_path: Path, sample_sha256: str, target: str) -> str:
        self.disasm_calls += 1
        return ""

    def decompile(
        self,
        sample_path: Path,
        sample_sha256: str,
        target: str,
        *,
        include_disasm: bool = False,
    ) -> DecompileResult:
        self.decompile_calls += 1
        addr = self._parse_addr(target)
        fn = self._by_addr[addr]
        return DecompileResult(
            backend=self.name,
            address=addr,
            name=fn.name,
            output_kind="pseudocode",
            pseudocode=f"void {fn.name}(void) {{}}",
        )

    def cfg(self, sample_path: Path, sample_sha256: str, target: str) -> CfgResult:
        addr = self._parse_addr(target)
        return CfgResult(backend=self.name, address=addr, name=self._by_addr[addr].name)

    def diff(
        self,
        sample_a_path: Path,
        sample_a_sha256: str,
        sample_b_path: Path,
        sample_b_sha256: str,
    ) -> BinaryDiffResult:
        return BinaryDiffResult(sample_a=sample_a_sha256, sample_b=sample_b_sha256, backend=self.name)


# ---------------------------------------------------------------------------
# Direct-IAT Anchor Slicing Tests (MSVC PE32+)
# ---------------------------------------------------------------------------


def test_msvc_direct_iat_call_anchor_and_slice_excludes_decoys(tmp_path: Path) -> None:
    pe_bytes = _build_msvc_pe64()
    pe_path = tmp_path / "msvc_antidebug.exe"
    pe_path.write_bytes(pe_bytes)
    sha = hashlib.sha256(pe_bytes).hexdigest()

    # Verify LIEF parses our PE32+ binary and its IAT imports cleanly.
    meta = parse_binary_metadata(pe_path)
    assert meta.file_format == "pe"
    assert meta.arch == "x86_64"
    assert meta.bits == 64
    assert meta.image_base == IMAGE_BASE
    imp_names = {imp.name for imp in meta.imports}
    assert "CheckRemoteDebuggerPresent" in imp_names
    assert "ExitProcess" in imp_names

    # Notice: NO sym.imp.* thunks in list_functions!
    functions = [
        FunctionInfo(address=TEXT_VA + 0x00, name="anti_debug_fn", size=0x20, callers_count=1, callees_count=0),
        FunctionInfo(address=TEXT_VA + 0x40, name="main", size=0x30, callers_count=0, callees_count=2),
        FunctionInfo(address=TEXT_VA + 0x80, name="decoy_1", size=0x20, callers_count=1, callees_count=1),
        FunctionInfo(address=TEXT_VA + 0xC0, name="decoy_2", size=0x20, callers_count=1, callees_count=0),
    ]
    edges = [
        (TEXT_VA + 0x40, TEXT_VA + 0x00),  # main -> anti_debug_fn
        (TEXT_VA + 0x40, TEXT_VA + 0x80),  # main -> decoy_1
        (TEXT_VA + 0x80, TEXT_VA + 0xC0),  # decoy_1 -> decoy_2
    ]
    backend = FakeNoThunkBackend(functions, edges)

    # Direct helper discovers anti_debug_fn via RIP-relative IAT call without calling decompile/disasm.
    suspicious_callers = find_api_anchor_functions(
        backend, pe_path, sha, api_anchors=["suspicious"]
    )
    assert [f.name for f in suspicious_callers] == ["anti_debug_fn"]

    named_callers = find_api_anchor_functions(
        backend, pe_path, sha, api_anchors=["CheckRemoteDebuggerPresent"]
    )
    assert [f.name for f in named_callers] == ["anti_debug_fn"]

    # Call-graph slice connects main -> anti_debug_fn and excludes decoys.
    result = slice_call_graph(
        backend,
        pe_path,
        sha,
        api_anchors=["suspicious"],
        max_functions=4,
        max_depth=3,
        include_decompile=False,
    )
    selected_names = {f.name for f in result.selected_functions}
    assert selected_names == {"main", "anti_debug_fn"}
    assert "decoy_1" not in selected_names
    assert "decoy_2" not in selected_names
    assert result.paths == [["main", "anti_debug_fn"]]
    assert backend.decompile_calls == 0
    assert backend.disasm_calls == 0


def test_msvc_direct_iat_handles_jmp_mov_and_normalized_va_metadata(tmp_path: Path) -> None:
    pe_bytes = _build_msvc_pe64(include_jmp_and_mov_fns=True)
    pe_path = tmp_path / "msvc_jmp_mov.exe"
    pe_path.write_bytes(pe_bytes)
    sha = hashlib.sha256(pe_bytes).hexdigest()

    functions = [
        FunctionInfo(address=TEXT_VA + 0x00, name="anti_debug_fn", size=0x20),
        FunctionInfo(address=TEXT_VA + 0x80, name="decoy_1", size=0x20),
        FunctionInfo(address=TEXT_VA + 0x100, name="ctx_tail_fn", size=0x10),
        FunctionInfo(address=TEXT_VA + 0x140, name="protect_load_fn", size=0x10),
    ]
    backend = FakeNoThunkBackend(functions, [])

    # 1. Raw LIEF metadata (where imp.address may be RVA < image_base).
    matched = find_api_anchor_functions(backend, pe_path, sha, api_anchors=["suspicious"])
    assert {f.name for f in matched} == {"anti_debug_fn", "ctx_tail_fn", "protect_load_fn"}

    # 2. Pre-normalized metadata (where imp.address is already a full VA >= image_base).
    meta = parse_binary_metadata(pe_path)
    normalized_imports = [
        ImportEntry(
            library=imp.library,
            name=imp.name,
            address=(
                (meta.image_base + imp.address)
                if (imp.address is not None and imp.address < meta.image_base)
                else imp.address
            ),
        )
        for imp in meta.imports
    ]
    meta_va = meta.model_copy(update={"imports": normalized_imports})
    matched_va = find_api_anchor_functions(
        backend,
        pe_path,
        sha,
        api_anchors=["suspicious"],
        metadata=meta_va,
    )
    assert {f.name for f in matched_va} == {"anti_debug_fn", "ctx_tail_fn", "protect_load_fn"}

    # 3. Verify specific GetThreadContext and VirtualProtect queries independently.
    assert [f.name for f in find_api_anchor_functions(backend, pe_path, sha, ["GetThreadContext"])] == [
        "ctx_tail_fn"
    ]
    assert [f.name for f in find_api_anchor_functions(backend, pe_path, sha, ["VirtualProtect"])] == [
        "protect_load_fn"
    ]


# ---------------------------------------------------------------------------
# DecompileResult.output_kind & RizinBackend.decompiler_status Tests
# ---------------------------------------------------------------------------


def _fake_rizin_aflj() -> str:
    return json.dumps(
        [
            {
                "offset": 0x1000,
                "name": "sym._main",
                "size": 64,
                "signature": "int main(void)",
                "codexrefs": [],
                "callrefs": [],
            }
        ]
    )


def test_rizin_decompile_output_kind_pdg_pdc_and_pdf_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = RikuneConfig(home=tmp_path / "home")
    sample_path = tmp_path / "sample.bin"
    sample_path.write_bytes(b"\x7fELF" + b"\x00" * 32)
    sha = "1" * 64

    # Case 1: pdg succeeds -> output_kind == "pseudocode"
    rz_pdg = RizinBackend(cfg)

    def run_pdg(path: Path, commands: str, *, timeout: int | None = None) -> str:
        if "aflj" in commands:
            return _fake_rizin_aflj()
        if "pdg" in commands:
            return "int main(void) {\n    return 42;\n}\n"
        raise AssertionError(f"Unexpected command: {commands}")

    monkeypatch.setattr(rz_pdg, "_run", run_pdg)
    res_pdg = rz_pdg.decompile(sample_path, sha, "main")
    assert res_pdg.output_kind == "pseudocode"
    assert "return 42;" in res_pdg.pseudocode

    # Case 2: pdg missing, pdc succeeds -> output_kind == "pseudocode"
    rz_pdc = RizinBackend(cfg)

    def run_pdc(path: Path, commands: str, *, timeout: int | None = None) -> str:
        if "aflj" in commands:
            return _fake_rizin_aflj()
        if "pdg" in commands:
            return "ERROR: Command 'pdg' does not exist."
        if "pdc" in commands:
            return "void main() {\n    eax = 0x2a;\n    return;\n}\n"
        raise AssertionError(f"Unexpected command: {commands}")

    monkeypatch.setattr(rz_pdc, "_run", run_pdc)
    res_pdc = rz_pdc.decompile(sample_path, sha, "main")
    assert res_pdc.output_kind == "pseudocode"
    assert "eax = 0x2a;" in res_pdc.pseudocode

    # Case 3: pdg empty and pdc returns "Command 'pdc' does not exist" -> falls back to pdf!
    rz_pdf = RizinBackend(cfg)
    pdf_calls = 0

    def run_pdf(path: Path, commands: str, *, timeout: int | None = None) -> str:
        nonlocal pdf_calls
        if "aflj" in commands:
            return _fake_rizin_aflj()
        if "pdg" in commands:
            return ""
        if "pdc" in commands:
            return "ERROR: Command 'pdc' does not exist.\nERROR: Displaying the help of command 'pd'."
        if "pdf" in commands:
            pdf_calls += 1
            return "0x00001000  mov eax, 0x2a\n0x00001005  ret\n"
        raise AssertionError(f"Unexpected command: {commands}")

    monkeypatch.setattr(rz_pdf, "_run", run_pdf)
    res_pdf = rz_pdf.decompile(sample_path, sha, "main", include_disasm=True)
    assert res_pdf.output_kind == "disassembly_fallback"
    assert "mov eax, 0x2a" in res_pdf.pseudocode
    assert "does not exist" not in res_pdf.pseudocode
    assert res_pdf.disassembly == res_pdf.pseudocode
    assert pdf_calls == 1

    # Case 4: pdc returns "Unknown command" -> falls back to pdf!
    rz_unknown = RizinBackend(cfg)

    def run_unknown(path: Path, commands: str, *, timeout: int | None = None) -> str:
        if "aflj" in commands:
            return _fake_rizin_aflj()
        if "pdg" in commands:
            return "Unknown command 'pdg'"
        if "pdc" in commands:
            return "Unknown command 'pdc'"
        if "pdf" in commands:
            return "0x00001000  xor eax, eax\n0x00001002  ret\n"
        raise AssertionError(f"Unexpected command: {commands}")

    monkeypatch.setattr(rz_unknown, "_run", run_unknown)
    res_unknown = rz_unknown.decompile(sample_path, sha, "main")
    assert res_unknown.output_kind == "disassembly_fallback"
    assert "xor eax, eax" in res_unknown.pseudocode


def test_rizin_decompiler_status_mocked_and_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Missing rizin binary never raises.
    cfg_missing = RikuneConfig(home=tmp_path / "home_missing", rizin_bin=None)
    rz_missing = RizinBackend(cfg_missing)
    assert rz_missing.decompiler_status() == {
        "available": False,
        "has_pdg": False,
        "has_pdc": False,
        "mode": "disassembly_only",
    }

    # 2. Subprocess OSError never raises.
    cfg_err = RikuneConfig(home=tmp_path / "home_err", rizin_bin="/nonexistent/rizin")
    rz_err = RizinBackend(cfg_err)

    def raise_fnf(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("rizin not found")

    monkeypatch.setattr(subprocess, "run", raise_fnf)
    assert rz_err.decompiler_status() == {
        "available": False,
        "has_pdg": False,
        "has_pdc": False,
        "mode": "disassembly_only",
    }

    # 3. pdg present (rz-ghidra) + caching check.
    cfg_pdg = RikuneConfig(home=tmp_path / "home_pdg", rizin_bin="/usr/bin/rizin")
    rz_pdg = RizinBackend(cfg_pdg)
    calls = 0

    def fake_probe_pdg(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal calls
        calls += 1
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout=(
                "ghidra: Ghidra Decompiler (rz-ghidra)\n"
                "Usage: pd[?]   # Print Disassembly\n"
                "│ pdC [<n_instrs>]  # Prints comments\n"
                "│ pdg[?]            # Decompile function with Ghidra\n"
            ),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_probe_pdg)
    status1 = rz_pdg.decompiler_status()
    status2 = rz_pdg.decompiler_status()
    assert status1 == {"available": True, "has_pdg": True, "has_pdc": False, "mode": "pdg"}
    assert status2 == status1
    assert calls == 1

    # 4. pdc only.
    cfg_pdc = RikuneConfig(home=tmp_path / "home_pdc", rizin_bin="/usr/bin/rizin")
    rz_pdc = RizinBackend(cfg_pdc)

    def fake_probe_pdc(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout="Usage: pd[?]\n│ pdc[?]  # Pseudo decompilation\n│ pdf[js] # Disassemble\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_probe_pdc)
    assert rz_pdc.decompiler_status() == {
        "available": True,
        "has_pdg": False,
        "has_pdc": True,
        "mode": "pdc",
    }

    # 5. Disassembly only (uppercase pdC must NOT match lowercase pdc).
    cfg_dis = RikuneConfig(home=tmp_path / "home_dis", rizin_bin="/usr/bin/rizin")
    rz_dis = RizinBackend(cfg_dis)

    def fake_probe_dis(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout="Usage: pd[?]\n│ pdC [<n_instrs>] # Comments\n│ pdf[js] # Disassemble\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_probe_dis)
    assert rz_dis.decompiler_status() == {
        "available": True,
        "has_pdg": False,
        "has_pdc": False,
        "mode": "disassembly_only",
    }


def test_rizin_decompiler_status_real_host() -> None:
    rz = RizinBackend(RikuneConfig())
    if not rz.is_available():
        pytest.skip("rizin binary not installed on this host")
    status = rz.decompiler_status()
    assert status["available"] is True
    assert isinstance(status["has_pdg"], bool)
    assert isinstance(status["has_pdc"], bool)
    assert status["mode"] in ("pdg", "pdc", "disassembly_only")
    assert rz.decompiler_status() == status


def test_ghidra_and_bridge_decompile_output_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample_path = tmp_path / "sample.bin"
    sample_path.write_bytes(b"MZ" + b"\x00" * 32)
    sha = "2" * 64

    # Ghidra explicitly returns output_kind="pseudocode".
    gh = GhidraBackend(RikuneConfig(home=tmp_path / "home"))

    def fake_ghidra_script(
        path: Path,
        sample_hash: str,
        script_name: str,
        script_args: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "address": "0x401000",
            "name": "main",
            "signature": "int main(void)",
            "pseudocode": "int main(void) { return 0; }",
            "callers": [],
            "callees": [],
        }

    monkeypatch.setattr(gh, "_run_script", fake_ghidra_script)
    gh_res = gh.decompile(sample_path, sha, "0x401000")
    assert gh_res.output_kind == "pseudocode"

    # Bridge returns "pseudocode" normally, and "disassembly_fallback" when pseudocode is empty.
    br = ExternalBridgeBackend("http://127.0.0.1:18080")
    monkeypatch.setattr(
        br,
        "_request_json",
        lambda *a, **kw: {
            "address": "0x401000",
            "name": "main",
            "pseudocode": "int main(void) { return 0; }",
        },
    )
    br_ok = br.decompile(sample_path, sha, "0x401000")
    assert br_ok.output_kind == "pseudocode"

    monkeypatch.setattr(
        br,
        "_request_json",
        lambda *a, **kw: {
            "address": "0x401000",
            "name": "main",
            "pseudocode": "",
            "disassembly": "0x401000: xor eax, eax\n0x401002: ret",
        },
    )
    br_fb = br.decompile(sample_path, sha, "0x401000")
    assert br_fb.output_kind == "disassembly_fallback"
    assert "xor eax, eax" in br_fb.pseudocode
