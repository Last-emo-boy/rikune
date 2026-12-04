"""CLI-first interface for Rikune v2 (human-friendly Rich output + `--json` for agents)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import typer
from rich.console import Console
from rich.table import Table

from rikune.backends.rizin import parse_address
from rikune.config import RikuneConfig
from rikune.engine import RikuneEngine
from rikune.graph.export import ExportFormat
from rikune.mcp_server import create_mcp_server
from rikune.static.memory import MemoryFormat
from rikune.static.patcher import PatchOp

app = typer.Typer(
    name="rikune",
    help="Rikune v2 — Verified reverse-engineering engine (CLI + MCP).",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
console = Console()


def _parse_int_opt(raw: str, label: str) -> int:
    val = parse_address(raw)
    if val is None:
        raise typer.BadParameter(f"Invalid integer/hex for {label}: {raw!r}")
    return val


def _parse_write_mem(items: list[str] | None) -> dict[int, bytes] | None:
    if not items:
        return None
    out: dict[int, bytes] = {}
    for item in items:
        if ":" not in item:
            raise typer.BadParameter(f"Invalid --write-mem '{item}'; expected ADDR:HEX")
        addr_s, hex_s = item.split(":", 1)
        addr = parse_address(addr_s)
        if addr is None:
            raise typer.BadParameter(f"Invalid address '{addr_s}' in --write-mem '{item}'")
        try:
            out[addr] = bytes.fromhex(hex_s.replace(" ", ""))
        except ValueError as exc:
            raise typer.BadParameter(f"Invalid hex payload in --write-mem '{item}': {exc}") from exc
    return out


def _emit(data: Any, *, as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps(data, indent=2, ensure_ascii=False, default=str))
    else:
        console.print_json(data=data)


def _engine() -> RikuneEngine:
    return RikuneEngine(RikuneConfig())


def _parse_arg_value(raw: str) -> int | str:
    if raw.startswith(("hex:", "buf:", "str:")):
        return raw[4:] if raw.startswith("str:") else raw
    parsed = parse_address(raw)
    return parsed if parsed is not None else raw


@app.command()
def status(as_json: bool = typer.Option(False, "--json", help="Emit raw JSON.")) -> None:
    """Show available decompiler backends, verification engines, and workspace paths."""
    eng = _engine()
    try:
        info = eng.status()
        if as_json:
            _emit(info, as_json=True)
            return
        table = Table(title="Rikune v2 Engine Status")
        table.add_column("Component", style="cyan")
        table.add_column("Status", style="green")
        table.add_row("Home", info["home"])
        table.add_row("Samples", str(info["sample_count"]))
        rizin_dec = info.get("rizin_decompiler", {})
        for name, ok in info["backends"].items():
            if name == "rizin" and ok:
                mode = rizin_dec.get("mode", "unknown")
                if mode == "disassembly_only":
                    label = "ready (disassembly_only — install rz-ghidra for pdg)"
                else:
                    label = f"ready ({mode})"
            else:
                label = "ready" if ok else "missing"
            table.add_row(f"Backend: {name}", label)
        for name, ok in info["verification"].items():
            table.add_row(f"Verify: {name}", "ready" if ok else "optional (uv sync --extra symbolic)")
        console.print(table)
    finally:
        eng.close()


@app.command("open")
def open_cmd(
    path: str = typer.Argument(..., help="Path to binary sample."),
    as_json: bool = typer.Option(False, "--json", help="Emit raw JSON."),
) -> None:
    """Import a binary sample into the SHA-256 workspace."""
    eng = _engine()
    try:
        rec = eng.open_sample(path)
        _emit(rec.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def samples(
    limit: int = typer.Option(30, "--limit", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List samples in the workspace."""
    eng = _engine()
    try:
        items = [s.model_dump() for s in eng.list_samples(limit=limit)]
        _emit({"count": len(items), "samples": items}, as_json=as_json)
    finally:
        eng.close()


@app.command()
def lineage(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show parent-child derivation lineage for a sample."""
    eng = _engine()
    try:
        _emit(eng.sample_lineage(sample).model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def triage(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run static triage (format, sections, entropy, suspicious imports, findings)."""
    eng = _engine()
    try:
        report = eng.static_triage(sample)
        _emit(report.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def strings(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    query: str | None = typer.Option(None, "--query", "-q"),
    regex: bool = typer.Option(False, "--regex"),
    section: str | None = typer.Option(None, "--section", "-S", help="Filter by section name (e.g. .rdata)."),
    exclude_exec: bool = typer.Option(False, "--exclude-exec", help="Skip executable sections (.text)."),
    min_length: int = typer.Option(4, "--min-len"),
    limit: int = typer.Option(100, "--limit", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Extract and search ASCII/UTF-16LE strings with VA and section filtering."""
    eng = _engine()
    try:
        hits = [
            h.model_dump()
            for h in eng.search_strings(
                sample,
                query=query,
                regex=regex,
                section=section,
                exclude_executable=exclude_exec,
                min_length=min_length,
                limit=limit,
            )
        ]
        _emit({"count": len(hits), "strings": hits}, as_json=as_json)
    finally:
        eng.close()


@app.command("mem")
def mem_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str | None = typer.Argument(None, help="Optional positional virtual address (hex/int)."),
    size_pos: str | None = typer.Argument(None, help="Optional positional byte length (dec or 0x hex)."),
    address: str | None = typer.Option(None, "--addr", "-a", help="Virtual address (hex/int)."),
    offset: str | None = typer.Option(None, "--offset", help="Raw file offset (hex/int)."),
    length: str | None = typer.Option(None, "--length", "--size", "-l", help="Bytes to read (dec or 0x hex)."),
    fmt: str = typer.Option(
        "hexdump",
        "--format",
        "-f",
        help="hexdump | hex | u32 | u64 | i8 | i16 | i32 | f32 | f64 | ascii | utf16",
    ),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Read static binary data by virtual address or file offset."""
    valid_fmts = ("hexdump", "hex", "u32", "u64", "i8", "i16", "i32", "f32", "f64", "ascii", "utf16")
    if fmt not in valid_fmts:
        raise typer.BadParameter(f"Unsupported memory format: {fmt}")
    mem_fmt: MemoryFormat = fmt  # type: ignore[assignment]
    eng = _engine()
    try:
        raw_addr = address if address is not None else target
        addr_int = _parse_int_opt(raw_addr, "address") if raw_addr is not None else None
        off_int = _parse_int_opt(offset, "--offset") if offset is not None else None
        raw_len = length if length is not None else (size_pos if size_pos is not None else "256")
        len_int = _parse_int_opt(raw_len, "--length")
        res = eng.read_memory(sample, address=addr_int, file_offset=off_int, length=len_int, fmt=mem_fmt)
        if as_json:
            _emit(res.model_dump(), as_json=True)
            return
        if isinstance(res.data, str):
            typer.echo(res.data)
        else:
            _emit(res.model_dump(), as_json=False)
    finally:
        eng.close()


@app.command()
def yara(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    rules: str | None = typer.Option(None, "--rules", "-r", help="YARA rule file or directory."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Scan a sample with YARA-X."""
    eng = _engine()
    try:
        hits = [h.model_dump() for h in eng.scan_yara(sample, rules_path=rules)]
        _emit({"count": len(hits), "matches": hits}, as_json=as_json)
    finally:
        eng.close()


@app.command()
def disasm(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str | None = typer.Argument(None, help="Optional positional virtual address (hex/int)."),
    address: str | None = typer.Option(None, "--addr", "-a", help="Virtual address (hex/int)."),
    offset: str | None = typer.Option(None, "--offset", help="Raw file offset (hex/int)."),
    length: str | None = typer.Option(
        None,
        "--bytes",
        "--length",
        "--size",
        "-b",
        help="Optional byte window (auto-sized from --count when omitted).",
    ),
    count: int = typer.Option(40, "--count", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Disassemble bytes via Capstone with RIP-relative VA & symbol annotations."""
    eng = _engine()
    try:
        raw_addr = address if address is not None else target
        addr_int = _parse_int_opt(raw_addr, "address") if raw_addr is not None else None
        off_int = _parse_int_opt(offset, "--offset") if offset is not None else None
        len_int = _parse_int_opt(length, "--bytes") if length is not None else None
        insns = [
            i.model_dump()
            for i in eng.disassemble(
                sample,
                address=addr_int,
                file_offset=off_int,
                byte_length=len_int,
                max_instructions=count,
            )
        ]
        if as_json:
            _emit({"count": len(insns), "instructions": insns}, as_json=True)
            return
        for insn in insns:
            cmt = f"  ; {insn['comment']}" if insn.get("comment") else ""
            typer.echo(
                f"0x{insn['address']:012x}:  {insn['bytes_hex']:<16} {insn['mnemonic']} {insn['op_str']}{cmt}"
            )
    finally:
        eng.close()


@app.command()
def functions(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    backend: str = typer.Option("auto", "--backend", "-b"),
    query: str | None = typer.Option(None, "--query", "-q"),
    regex: bool = typer.Option(False, "--regex", help="Treat --query as a regex."),
    exclude_stdlib: bool = typer.Option(
        False, "--exclude-stdlib", help="Hide Go/C++/CRT standard library noise functions."
    ),
    include_imports: bool = typer.Option(False, "--imports"),
    sort: str = typer.Option("score", "--sort", help="Sort order: score | addr | address | size."),
    min_addr: str | None = typer.Option(None, "--min-addr", help="Minimum virtual address (hex/int)."),
    max_addr: str | None = typer.Option(None, "--max-addr", help="Maximum virtual address (hex/int)."),
    limit: int = typer.Option(40, "--limit", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List ranked functions with live symbol overlay."""
    sort_norm = "address" if sort.strip().lower() in ("addr", "address") else sort.strip().lower()
    if sort_norm not in ("score", "address", "size"):
        raise typer.BadParameter(f"Unsupported --sort value: {sort} (expected score | addr | size)")
    sort_by: Literal["score", "address", "size"] = sort_norm  # type: ignore[assignment]
    eng = _engine()
    try:
        fns = eng.list_functions(
            sample,
            backend=backend,
            query=query,
            regex=regex,
            exclude_stdlib=exclude_stdlib,
            include_imports=include_imports,
            sort_by=sort_by,
            min_addr=_parse_int_opt(min_addr, "--min-addr") if min_addr is not None else None,
            max_addr=_parse_int_opt(max_addr, "--max-addr") if max_addr is not None else None,
            limit=limit,
        )
        if as_json:
            _emit({"count": len(fns), "functions": [f.model_dump() for f in fns]}, as_json=True)
            return
        table = Table(title=f"Functions ({len(fns)})")
        table.add_column("Address", style="cyan")
        table.add_column("Name", style="bold")
        table.add_column("Size", justify="right")
        table.add_column("Score", justify="right", style="green")
        table.add_column("Refs (in/out)", justify="right")
        for f in fns:
            label = f"{f.display_name} ({f.name})" if f.display_name else f.name
            table.add_row(
                f"0x{f.address:x}",
                label,
                str(f.size),
                f"{f.score:.1f}",
                f"{f.callers_count}/{f.callees_count}",
            )
        console.print(table)
    finally:
        eng.close()


@app.command("xrefs")
def xrefs_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Function name or hex address."),
    backend: str = typer.Option("auto", "--backend", "-b"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show incoming callers and outgoing callees for a function."""
    eng = _engine()
    try:
        res = eng.xrefs(sample, target, backend=backend)
        payload = {
            "target": target,
            "callers": [x.model_dump() for x in res["callers"]],
            "callees": [x.model_dump() for x in res["callees"]],
        }
        _emit(payload, as_json=as_json)
    finally:
        eng.close()


@app.command("cfg")
def cfg_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Function name or hex address."),
    backend: str = typer.Option("auto", "--backend", "-b"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Return basic-block control-flow graph (CFG) for a function."""
    eng = _engine()
    try:
        res = eng.cfg(sample, target, backend=backend)
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def decompile(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Function name or hex address."),
    backend: str = typer.Option("auto", "--backend", "-b"),
    disasm_too: bool = typer.Option(False, "--disasm"),
    lift: bool = typer.Option(
        False,
        "--lift",
        help="Lift CFG into structured C-like pseudocode when no C decompiler backend is active.",
    ),
    deobf: bool = typer.Option(
        False,
        "--deobf",
        help="Run native OLLVM CFF unflattening, opaque-predicate pruning, and MBA simplification before lifting.",
    ),
    max_chars: int | None = typer.Option(None, "--max-chars", help="Optional output character cap."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Decompile a function with live annotations overlaid."""
    eng = _engine()
    try:
        res = eng.decompile(
            sample,
            target,
            backend=backend,
            include_disasm=disasm_too,
            lift=lift,
            deobf=deobf,
            max_chars=max_chars,
        )
        if as_json:
            _emit(res.model_dump(), as_json=True)
            return
        typer.echo(f"// {res.display_name or res.name} @ 0x{res.address:x} ({res.backend}, {res.output_kind})\n")
        typer.echo(res.pseudocode)
    finally:
        eng.close()


@app.command("slice")
def slice_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str | None = typer.Argument(None, help="Optional positional seed function or hex address."),
    seed: list[str] = typer.Option(None, "--seed", "-s", help="Target function/API seed(s)."),
    string_anchor: list[str] = typer.Option(
        None, "--string-anchor", help="Locate functions referencing matching string(s)."
    ),
    api_anchor: list[str] = typer.Option(
        None, "--api-anchor", help="Locate callers of matching API(s) ('suspicious' or 'crypto')."
    ),
    crypto_anchors: bool = typer.Option(
        False, "--crypto-anchors", help="Slice from detected cryptographic constants."
    ),
    backend: str = typer.Option("auto", "--backend", "-b"),
    max_functions: int = typer.Option(10, "--max-functions"),
    no_code: bool = typer.Option(False, "--no-code"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Build a token-budgeted call-graph slice around seeds, strings, API, or crypto anchors."""
    eng = _engine()
    try:
        seeds = list(seed or [])
        if target and target not in seeds:
            seeds.insert(0, target)
        res = eng.slice_graph(
            sample,
            backend=backend,
            seed_targets=seeds or None,
            string_anchors=string_anchor or None,
            api_anchors=api_anchor or None,
            crypto_anchors=crypto_anchors,
            max_functions=max_functions,
            include_decompile=not no_code,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def emulate(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Function name or hex address."),
    arg: list[str] = typer.Option(None, "--arg", "-a", help="Function argument (int, string, hex:..., buf:N)."),
    end_addr: str | None = typer.Option(None, "--end-addr", help="Optional stop address (hex/int)."),
    reg: list[str] = typer.Option(None, "--reg", help="Initial register override REG=VAL (e.g. rbx=0x10)."),
    read_mem: list[str] = typer.Option(
        None,
        "--read-mem",
        help="Read memory after run as LABEL:ADDR:LEN (ADDR accepts hex/int or @reg+off).",
    ),
    write_mem: list[str] = typer.Option(
        None, "--write-mem", help="Seed memory before run as ADDR:HEX (e.g. 0x14000e060:deadbeef)."
    ),
    manual_iat: list[str] = typer.Option(
        None, "--manual-iat", help="Bind an IAT slot as ADDR:API (e.g. 0x1400976c8:VirtualAlloc)."
    ),
    pre_call: list[str] = typer.Option(
        None, "--pre-call", help="Initializer function/address to run first in the same Unicorn context."
    ),
    hook_ret: list[str] = typer.Option(
        None, "--hook-ret", help="Non-invasive function override ADDR=RETVAL (preserves .text hashes)."
    ),
    hook_skip: list[str] = typer.Option(
        None, "--hook-skip", help="Non-invasive instruction skip FROM_ADDR=TO_ADDR."
    ),
    cc: str | None = typer.Option(None, "--cc", help="Calling convention override (sysv | win64 | cdecl)."),
    max_instructions: int = typer.Option(10000, "--max-insns"),
    no_stubs: bool = typer.Option(False, "--no-stubs", help="Disable libc/WinAPI import stubs."),
    stop_on_smc: bool = typer.Option(
        False, "--stop-on-smc", help="Pause automatically when PC enters freshly written code (OEP)."
    ),
    smc_cross_section: bool = typer.Option(
        False,
        "--smc-cross-section",
        help="With --stop-on-smc, ignore intra-section self-decryption until PC enters another section.",
    ),
    annotate: bool = typer.Option(False, "--annotate", help="Record verified result as a live annotation."),
    derive_as: str | None = typer.Option(
        None, "--derive-as", help="Capture emulation output buffer as a derived child sample filename."
    ),
    derive_image: str | None = typer.Option(
        None, "--derive-image", help="Write all dirty section modifications back to a derived full binary."
    ),
    set_oep: str | None = typer.Option(None, "--set-oep", help="Optional OEP VA for --derive-image."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Micro-emulate a function inside Unicorn mapped from the real binary."""
    eng = _engine()
    try:
        parsed_args = [_parse_arg_value(a) for a in (arg or [])]
        end_int = parse_address(end_addr) if end_addr is not None else None
        oep_int = _parse_int_opt(set_oep, "--set-oep") if set_oep is not None else None

        reg_map: dict[str, int] = {}
        for item in reg or []:
            if "=" not in item:
                raise typer.BadParameter(f"Invalid --reg format '{item}'; expected REG=VAL")
            k, v = item.split("=", 1)
            val = parse_address(v)
            if val is None:
                raise typer.BadParameter(f"Invalid register value '{v}' in --reg '{item}'")
            reg_map[k.strip()] = val

        mem_map: dict[str, tuple[int | str, int]] = {}
        for item in read_mem or []:
            parts = item.split(":")
            if len(parts) != 3:
                raise typer.BadParameter(f"Invalid --read-mem '{item}'; expected LABEL:ADDR:LEN")
            label, addr_s, len_s = parts
            addr_spec: int | str = addr_s.strip() if addr_s.strip().startswith("@") else _parse_int_opt(addr_s, "--read-mem")
            m_len = _parse_int_opt(len_s, "--read-mem length")
            mem_map[label.strip()] = (addr_spec, m_len)

        iat_map: dict[int, str] = {}
        for item in manual_iat or []:
            if ":" not in item:
                raise typer.BadParameter(f"Invalid --manual-iat '{item}'; expected ADDR:API")
            a_s, api_s = item.split(":", 1)
            iat_map[_parse_int_opt(a_s, "--manual-iat")] = api_s.strip()

        hret_map: dict[int, int] = {}
        for item in hook_ret or []:
            if "=" not in item:
                raise typer.BadParameter(f"Invalid --hook-ret '{item}'; expected ADDR=VAL")
            a_s, v_s = item.split("=", 1)
            hret_map[_parse_int_opt(a_s, "--hook-ret")] = _parse_int_opt(v_s, "--hook-ret value")

        hskip_map: dict[int, int] = {}
        for item in hook_skip or []:
            if "=" not in item:
                raise typer.BadParameter(f"Invalid --hook-skip '{item}'; expected FROM=TO")
            a_s, b_s = item.split("=", 1)
            hskip_map[_parse_int_opt(a_s, "--hook-skip")] = _parse_int_opt(b_s, "--hook-skip target")

        wmem_map = _parse_write_mem(write_mem)
        pre_call_specs = [{"target": pc} for pc in (pre_call or [])]

        res = eng.emulate(
            sample,
            target,
            end_address=end_int,
            args=parsed_args,
            registers=reg_map or None,
            read_memory=mem_map or None,
            write_memory=wmem_map,
            manual_iat_map=iat_map or None,
            pre_calls=pre_call_specs or None,
            hook_returns=hret_map or None,
            hook_skips=hskip_map or None,
            calling_convention=cc,
            max_instructions=max_instructions,
            enable_stubs=not no_stubs,
            stop_on_smc=stop_on_smc,
            smc_cross_section=smc_cross_section,
            record_decoded_as_annotation=annotate,
            derive_filename=derive_as,
            derive_dirty_image_filename=derive_image,
            set_oep=oep_int,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("batch-decrypt")
def batch_decrypt_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Decryptor function name or hex address."),
    backend: str = typer.Option("auto", "--backend", "-b"),
    no_annotate: bool = typer.Option(False, "--no-annotate"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Batch-emulate all call-sites of a decryptor function and persist [VERIFIED] decoded strings."""
    eng = _engine()
    try:
        res = eng.batch_decrypt(
            sample,
            target,
            backend=backend,
            persist_annotations=not no_annotate,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("export")
def export_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    fmt: str = typer.Option("markdown", "--format", "-f", help="ida | ghidra | rizin | markdown | json"),
    output: str | None = typer.Option(None, "--output", "-o", help="Write export to file path."),
    push_bridge: bool = typer.Option(
        False, "--push-bridge", help="Push verified annotations directly to configured RIKUNE_BRIDGE_URL."
    ),
) -> None:
    """Export verified renames, comments, decoded values, types, and lineage to IDA/Ghidra/Rizin/Markdown/JSON."""
    if fmt not in ("ida", "ghidra", "rizin", "markdown", "json"):
        raise typer.BadParameter(f"Unsupported format: {fmt}. Use ida, ghidra, rizin, markdown, or json.")
    export_fmt: ExportFormat = fmt  # type: ignore[assignment]
    eng = _engine()
    try:
        if push_bridge:
            sync_res = eng.push_annotations_to_bridge(sample)
            typer.echo(json.dumps({"bridge_sync": sync_res}, indent=2))
            return
        text = eng.export_annotations(sample, fmt=export_fmt)
        if output:
            from pathlib import Path

            Path(output).write_text(text, encoding="utf-8")
            typer.echo(f"Wrote {fmt} export ({len(text)} chars) to {output}")
        else:
            typer.echo(text)
    finally:
        eng.close()


@app.command("api-hash")
def api_hash_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    hash_val: list[str] = typer.Option(None, "--hash", "-H", help="32-bit hex/int hash value(s)."),
    scan_fn: str | None = typer.Option(None, "--scan-fn", help="Scan function immediates for hashes."),
    hash_fn: str | None = typer.Option(
        None, "--hash-fn", help="Emulate custom hash function in Unicorn to invert hashes."
    ),
    algorithm: list[str] = typer.Option(None, "--algo", "-a", help="Restrict static hash algorithms."),
    no_annotate: bool = typer.Option(False, "--no-annotate"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Resolve hidden API hashes statically or dynamically via Unicorn."""
    eng = _engine()
    try:
        parsed_hashes = []
        for h in hash_val or []:
            val = parse_address(h)
            if val is None:
                raise typer.BadParameter(f"Invalid hash value: {h}")
            parsed_hashes.append(val)
        report = eng.resolve_api_hashes(
            sample,
            hashes=parsed_hashes or None,
            scan_function=scan_fn,
            hash_function=hash_fn,
            algorithms=algorithm or None,
            persist_annotations=not no_annotate,
        )
        _emit(report.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("search-bytes")
def search_bytes_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    pattern: str = typer.Argument(..., help="Hex pattern with optional ?? wildcards (e.g. '48 8b ?? 60')."),
    section: str | None = typer.Option(None, "--section", "-S"),
    limit: int = typer.Option(100, "--limit", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Search binary bytes with IDA/YARA-style wildcard hex patterns."""
    eng = _engine()
    try:
        hits = [h.model_dump() for h in eng.search_bytes(sample, pattern, section=section, limit=limit)]
        _emit({"count": len(hits), "hits": hits}, as_json=as_json)
    finally:
        eng.close()


@app.command("data-xrefs")
def data_xrefs_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target_va: str = typer.Argument(..., help="Target virtual address (hex/int)."),
    range_size: str = typer.Option("1", "--range", "-r", help="Match references into [va, va+range) (dec or 0x hex)."),
    limit: int = typer.Option(100, "--limit", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Find code instructions referencing a static data address or table range."""
    addr = _parse_int_opt(target_va, "target_va")
    r_int = _parse_int_opt(range_size, "--range")
    eng = _engine()
    try:
        hits = [h.model_dump() for h in eng.data_xrefs(sample, addr, range_size=r_int, limit=limit)]
        _emit({"count": len(hits), "xrefs": hits}, as_json=as_json)
    finally:
        eng.close()


@app.command("crypto")
def crypto_cmd(
    operation: str = typer.Argument(..., help="encrypt | decrypt"),
    alg: str = typer.Option(
        ...,
        "--alg",
        "-a",
        help="aes-ecb|aes-cbc|aes-ctr|sm4-ecb|sm4-cbc|chacha20|rc4|xtea-ecb|xtea-cbc|tea-ecb|rc5-ecb|rc5-cbc|xor",
    ),
    key: str = typer.Option(..., "--key", "-k", help="Key as hex string (or prefix ascii:...)."),
    data: str = typer.Option(..., "--data", "-d", help="Input data as hex string (or prefix ascii:...)."),
    iv: str | None = typer.Option(None, "--iv", help="Optional IV/nonce as hex string."),
    rounds: int | None = typer.Option(None, "--rounds", "-r", help="Optional round count (XTEA/TEA/RC5)."),
    counter: int = typer.Option(0, "--counter", help="Initial block counter (ChaCha20)."),
    endian: str | None = typer.Option(None, "--endian", help="Optional word endianness (big | little)."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run verified pure-Python standard cipher encrypt/decrypt (AES, SM4, ChaCha20, RC4, XTEA, TEA, RC5, XOR)."""
    op_low = operation.strip().lower()
    if op_low not in ("encrypt", "decrypt"):
        raise typer.BadParameter(f"operation must be encrypt or decrypt, got '{operation}'")
    op_lit: Literal["encrypt", "decrypt"] = op_low  # type: ignore[assignment]

    def _decode_bytes(val: str) -> bytes:
        if val.startswith("ascii:"):
            return val[6:].encode("utf-8")
        return bytes.fromhex(val.strip().removeprefix("0x").replace(" ", ""))

    end_lit: Literal["big", "little"] | None = None
    if endian is not None:
        e_low = endian.strip().lower()
        if e_low not in ("big", "little"):
            raise typer.BadParameter("--endian must be big or little")
        end_lit = e_low  # type: ignore[assignment]

    eng = _engine()
    try:
        res = eng.crypto_transform(
            algorithm=alg,
            operation=op_lit,
            data=_decode_bytes(data),
            key=_decode_bytes(key),
            iv=_decode_bytes(iv) if iv is not None else None,
            rounds=rounds,
            counter=counter,
            word_endian=end_lit,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def carve(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    derive: bool = typer.Option(False, "--derive", help="Register carved payloads as child samples."),
    max_payloads: int = typer.Option(10, "--max", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Scan for and optionally carve embedded PE/ELF/Mach-O/ZIP/Gzip/XZ/Zstd payloads."""
    eng = _engine()
    try:
        res = eng.carve_payloads(sample, derive=derive, max_payloads=max_payloads)
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def patch(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    address: str = typer.Argument(..., help="Target virtual address (hex/int)."),
    kind: str = typer.Option("bytes", "--kind", "-k", help="bytes | nop | invert_branch"),
    hex_bytes: str | None = typer.Option(None, "--hex", help="Hex bytes for --kind bytes."),
    length: int | None = typer.Option(None, "--length", "-l", help="Byte length for --kind nop."),
    filename: str | None = typer.Option(None, "--filename", help="Derived patched filename."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Apply a non-destructive patch and register the patched binary as a derived sample."""
    addr = parse_address(address)
    if addr is None:
        raise typer.BadParameter(f"Invalid patch address: {address}")
    if kind not in ("bytes", "nop", "invert_branch"):
        raise typer.BadParameter(f"Invalid patch kind: {kind}")
    eng = _engine()
    try:
        op = PatchOp(address=addr, kind=kind, hex_bytes=hex_bytes, length=length)  # type: ignore[arg-type]
        res = eng.patch_binary(sample, [op], filename=filename)
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def trace(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Function name or hex address."),
    bp: list[str] = typer.Option(None, "--bp", help="Breakpoint address(es) to snapshot."),
    regs: list[str] = typer.Option(None, "--regs", help="Registers to watch at breakpoints (or 'all')."),
    pre_call: list[str] = typer.Option(None, "--pre-call", help="Initializer function(s) to run first."),
    write_mem: list[str] = typer.Option(None, "--write-mem", help="Seed memory before run as ADDR:HEX."),
    manual_iat: list[str] = typer.Option(None, "--manual-iat", help="Bind an IAT slot as ADDR:API."),
    hook_ret: list[str] = typer.Option(None, "--hook-ret", help="Non-invasive override ADDR=RETVAL."),
    hook_skip: list[str] = typer.Option(None, "--hook-skip", help="Non-invasive skip FROM_ADDR=TO_ADDR."),
    arg: list[str] = typer.Option(None, "--arg", "-a"),
    end_addr: str | None = typer.Option(None, "--end-addr"),
    max_instructions: int = typer.Option(50000, "--max-insns"),
    max_events: int = typer.Option(200, "--max-events"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Trace Unicorn breakpoints and dynamic indirect calls/VM dispatch targets."""
    eng = _engine()
    try:
        bps = [_parse_int_opt(b, "--bp") for b in (bp or [])]
        end_int = parse_address(end_addr) if end_addr is not None else None
        parsed_args = [_parse_arg_value(a) for a in (arg or [])]
        pre_call_specs = [{"target": pc} for pc in (pre_call or [])]
        wmem_map = _parse_write_mem(write_mem)
        iat_map: dict[int, str] = {}
        for item in manual_iat or []:
            if ":" not in item:
                raise typer.BadParameter(f"Invalid --manual-iat '{item}'; expected ADDR:API")
            a_s, api_s = item.split(":", 1)
            iat_map[_parse_int_opt(a_s, "--manual-iat")] = api_s.strip()

        hret_map: dict[int, int] = {}
        for item in hook_ret or []:
            if "=" not in item:
                raise typer.BadParameter(f"Invalid --hook-ret '{item}'; expected ADDR=VAL")
            a_s, v_s = item.split("=", 1)
            hret_map[_parse_int_opt(a_s, "--hook-ret")] = _parse_int_opt(v_s, "--hook-ret value")

        hskip_map: dict[int, int] = {}
        for item in hook_skip or []:
            if "=" not in item:
                raise typer.BadParameter(f"Invalid --hook-skip '{item}'; expected FROM=TO")
            a_s, b_s = item.split("=", 1)
            hskip_map[_parse_int_opt(a_s, "--hook-skip")] = _parse_int_opt(b_s, "--hook-skip target")

        watch_list: list[str] | None = None
        if regs:
            watch_list = [r.strip() for item in regs for r in item.split(",") if r.strip()]

        res = eng.trace_emulation(
            sample,
            target,
            end_address=end_int,
            args=parsed_args or None,
            write_memory=wmem_map,
            manual_iat_map=iat_map or None,
            pre_calls=pre_call_specs or None,
            hook_returns=hret_map or None,
            hook_skips=hskip_map or None,
            breakpoints=bps or None,
            watch_regs=watch_list,
            max_instructions=max_instructions,
            max_events=max_events,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("managed")
def managed_cmd(
    sample: str = typer.Argument(..., help="APK, DEX, AXML, or .NET PE sample."),
    action: str = typer.Option(
        "classes", "--action", "-a", help="manifest | classes | disasm_method | extract_native"
    ),
    target: str | None = typer.Option(None, "--target", "-t", help="Method/class/token or APK entry name."),
    query: str | None = typer.Option(None, "--query", "-q", help="Filter classes/methods by substring."),
    limit: int = typer.Option(100, "--limit", "-n"),
    derive: bool = typer.Option(False, "--derive", help="Derive extracted APK native libs into vault."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Zero-dep inspection of Android APK/DEX/AXML and .NET CIL binaries."""
    if action not in ("manifest", "classes", "disasm_method", "extract_native"):
        raise typer.BadParameter(f"Unsupported --action: {action}")
    act: Literal["manifest", "classes", "disasm_method", "extract_native"] = action  # type: ignore[assignment]
    eng = _engine()
    try:
        res = eng.managed_inspect(
            sample, action=act, target=target, query=query, limit=limit, derive=derive
        )
        _emit(res, as_json=as_json)
    finally:
        eng.close()


@app.command("js-deobf")
def js_deobf_cmd(
    sample: str = typer.Argument(..., help="JavaScript / mini-program script file or sample SHA-256."),
    no_beautify: bool = typer.Option(False, "--no-beautify", help="Skip indentation/newline beautification."),
    derive: bool = typer.Option(False, "--derive", help="Register deobfuscated JS as a derived child sample."),
    filename: str | None = typer.Option(None, "--filename", help="Filename for derived JS sample."),
    max_chars: int = typer.Option(200000, "--max-chars"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Safely deobfuscate JS/mini-program code offline (zero Node/eval) and extract business signals."""
    eng = _engine()
    try:
        res = eng.js_deobfuscate(
            sample,
            beautify=not no_beautify,
            derive=derive,
            filename=filename,
            max_output_chars=max_chars,
        )
        if as_json:
            _emit(res.model_dump(), as_json=True)
            return
        typer.echo(
            f"// transforms={res.transforms_applied} arrays={res.string_arrays_resolved} inlined={res.strings_inlined}\n"
        )
        typer.echo(res.deobfuscated_code)
    finally:
        eng.close()


@app.command("protocol")
def protocol_cmd(
    sample: str = typer.Argument(..., help="Binary wire payload or PCAP/PCAPNG file."),
    mode: str = typer.Option("auto", "--mode", "-m", help="auto | protobuf | tlv | pcap"),
    max_items: int = typer.Option(100, "--max-items", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Zero-dep inspection of Protobuf wire messages, TLV framing, and PCAP/PCAPNG captures."""
    if mode not in ("auto", "protobuf", "tlv", "pcap"):
        raise typer.BadParameter(f"Unsupported --mode: {mode}")
    m_lit: Literal["auto", "protobuf", "tlv", "pcap"] = mode  # type: ignore[assignment]
    eng = _engine()
    try:
        res = eng.protocol_inspect(sample, mode=m_lit, max_items=max_items)
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def unpack(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Detect and unpack supported packers (e.g., UPX) into a derived child sample."""
    eng = _engine()
    try:
        _emit(eng.unpack(sample).model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("wasm")
def wasm_cmd(
    sample: str = typer.Argument(..., help="WebAssembly (.wasm) file or sample SHA-256."),
    target: str = typer.Argument(..., help="Export name or function index."),
    action: str = typer.Option("disasm", "--action", "-a", help="disasm | emulate"),
    arg: list[str] = typer.Option(None, "--arg", help="Integer argument(s) for WASM emulation."),
    write_mem: list[str] = typer.Option(None, "--write-mem", help="Seed linear memory as OFFSET:HEX."),
    read_mem: list[str] = typer.Option(None, "--read-mem", help="Read linear memory as LABEL:OFFSET:LEN."),
    max_insns: int = typer.Option(512, "--max-insns"),
    max_steps: int = typer.Option(100000, "--max-steps"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Zero-dep WebAssembly 1.0 disassembly and offline stack-machine emulation."""
    if action not in ("disasm", "emulate"):
        raise typer.BadParameter(f"Unsupported --action: {action} (expected disasm | emulate)")
    act: Literal["disasm", "emulate"] = action  # type: ignore[assignment]
    parsed_args = [_parse_int_opt(a, "--arg") for a in (arg or [])]
    wmem: dict[int, bytes] | None = None
    if write_mem:
        wmem = {}
        for item in write_mem:
            if ":" not in item:
                raise typer.BadParameter(f"Invalid --write-mem '{item}'; expected OFFSET:HEX")
            o_s, h_s = item.split(":", 1)
            wmem[_parse_int_opt(o_s, "--write-mem")] = bytes.fromhex(h_s.replace(" ", ""))
    rmem: dict[str, tuple[int, int]] | None = None
    if read_mem:
        rmem = {}
        for item in read_mem:
            parts = item.split(":")
            if len(parts) != 3:
                raise typer.BadParameter(f"Invalid --read-mem '{item}'; expected LABEL:OFFSET:LEN")
            rmem[parts[0]] = (_parse_int_opt(parts[1], "--read-mem"), _parse_int_opt(parts[2], "--read-mem"))
    eng = _engine()
    try:
        res = eng.wasm_inspect(
            sample,
            target,
            action=act,
            args=parsed_args or None,
            write_memory=wmem,
            read_memory=rmem,
            max_instructions=max_insns,
            max_steps=max_steps,
        )
        _emit(res, as_json=as_json)
    finally:
        eng.close()


@app.command("jni")
def jni_cmd(
    sample: str = typer.Argument(..., help="Android ELF .so library path or sample SHA-256."),
    target: str | None = typer.Argument(None, help="JNI export name or hex address (optional for scan_exports/jni_onload)."),
    mode: str = typer.Option("jni_method", "--mode", "-m", help="jni_method | jni_onload | scan_exports"),
    arg: list[str] = typer.Option(None, "--arg", "-a", help="Java arg (str, hex:... for jbyteArray, or int)."),
    max_insns: int = typer.Option(50000, "--max-insns"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Offline Android JNIEnv*/JavaVM* Unicorn emulator & RegisterNatives/Java_* mapper."""
    if mode not in ("jni_method", "jni_onload", "scan_exports"):
        raise typer.BadParameter(f"Unsupported --mode: {mode}")
    m_lit: Literal["jni_method", "jni_onload", "scan_exports"] = mode  # type: ignore[assignment]
    parsed_args: list[Any] = []
    for item in arg or []:
        if item.startswith("hex:"):
            parsed_args.append(bytes.fromhex(item[4:].replace(" ", "")))
        elif item.startswith("str:"):
            parsed_args.append(item[4:])
        else:
            parsed = parse_address(item)
            parsed_args.append(parsed if parsed is not None else item)
    eng = _engine()
    try:
        res = eng.emulate_jni(
            sample,
            target,
            java_args=parsed_args or None,
            mode=m_lit,
            max_instructions=max_insns,
        )
        _emit(res, as_json=as_json)
    finally:
        eng.close()


@app.command("fuzz")
def fuzz_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Target function name or hex address."),
    iters: int = typer.Option(400, "--iters", "-n", help="Maximum fuzzing iterations."),
    max_insns: int = typer.Option(4000, "--max-insns", help="Instruction cap per execution."),
    target_addr: str | None = typer.Option(None, "--target-addr", help="Stop early when PC reaches this address."),
    target_ret: str | None = typer.Option(None, "--target-ret", help="Stop early when return value matches."),
    seed: list[str] = typer.Option(None, "--seed", help="Seed input (string or hex:...)."),
    dict_tok: list[str] = typer.Option(None, "--dict", help="Dictionary token (string or hex:...)."),
    printable: bool = typer.Option(False, "--printable", help="Restrict mutations to printable ASCII."),
    no_len_arg: bool = typer.Option(False, "--no-len-arg", help="Do not pass input length as second arg."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Coverage-guided Unicorn function micro-fuzzer (finds branch hits, target returns & crashes)."""

    def _to_bytes(val: str) -> bytes:
        if val.startswith("hex:"):
            return bytes.fromhex(val[4:].replace(" ", ""))
        return val.encode("utf-8")

    eng = _engine()
    try:
        res = eng.microfuzz(
            sample,
            target,
            max_iterations=iters,
            max_instructions=max_insns,
            pass_length_arg=not no_len_arg,
            seed_inputs=[_to_bytes(s) for s in seed] if seed else None,
            dictionary=[_to_bytes(d) for d in dict_tok] if dict_tok else None,
            target_address=_parse_int_opt(target_addr, "--target-addr") if target_addr else None,
            target_return_value=_parse_int_opt(target_ret, "--target-ret") if target_ret else None,
            printable_only=printable,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("diff")
def diff_cmd(
    sample_a: str = typer.Argument(..., help="Baseline sample SHA-256, prefix, or path."),
    sample_b: str = typer.Argument(..., help="Target sample SHA-256, prefix, or path."),
    backend: str = typer.Option("auto", "--backend", "-b"),
    semantic: str | None = typer.Option(
        None,
        "--semantic",
        "-s",
        help="Optional function name/address for semantic CFG patch diff (added checks, changed calls).",
    ),
    target_b: str | None = typer.Option(None, "--target-b", help="Optional target address in sample_b for --semantic."),
    audit: bool = typer.Option(
        False,
        "--audit",
        help="Run whole-binary semantic patch audit ranking modified functions by security-review priority.",
    ),
    top_k: int = typer.Option(15, "--top-k", help="Top ranked functions to return when --audit is set."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Byte-aware function diff, --semantic CFG patch diff, or --audit whole-binary patch triage."""
    eng = _engine()
    try:
        if audit:
            rep = eng.audit_patch(sample_a, sample_b, backend=backend, top_k=top_k)
            _emit(rep.model_dump(), as_json=as_json)
            return
        if semantic:
            sem = eng.diff_function_semantic(
                sample_a, sample_b, semantic, target_b=target_b, backend=backend
            )
            _emit(sem.model_dump(), as_json=as_json)
            return
        res = eng.diff_binaries(sample_a, sample_b, backend=backend)
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("win-inspect")
def win_inspect_cmd(
    sample: str = typer.Argument(..., help="Windows PE or shellcode file / sample SHA-256."),
    resolve_hash: list[str] = typer.Option(
        None, "--hash", help="Explicit 32-bit hex/int API hash(es) to resolve offline."
    ),
    derive_overlay: bool = typer.Option(
        False, "--derive-overlay", help="Extract PE overlay into workspace as a derived child sample."
    ),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Windows PE malware/evasion analyzer: API hashing (ROR13/DJB2/CRC32/FNV1a/SDBM), PEB/TEB/Heaven's Gate/NT syscalls & PE overlay/.rsrc."""
    hashes = [_parse_int_opt(h, "--hash") for h in (resolve_hash or [])]
    eng = _engine()
    try:
        res = eng.win_inspect(
            sample,
            resolve_hashes=hashes or None,
            derive_overlay=derive_overlay,
        )
        _emit(res, as_json=as_json)
    finally:
        eng.close()


@app.command("macho-meta")
def macho_meta_cmd(
    sample: str = typer.Argument(..., help="macOS/iOS Mach-O or Universal Fat binary / sample SHA-256."),
    arch: str | None = typer.Option(None, "--arch", "-a", help="Preferred Universal Fat slice (e.g. arm64, x86_64)."),
    max_classes: int = typer.Option(200, "--max-classes"),
    max_cfstrings: int = typer.Option(200, "--max-cfstrings"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Pure-Python macOS/iOS Mach-O Objective-C 2.0, Swift 5+, and LC_CODE_SIGNATURE Entitlements inspector."""
    eng = _engine()
    try:
        res = eng.macho_inspect(
            sample,
            arch=arch,
            max_classes=max_classes,
            max_cfstrings=max_cfstrings,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("bundle")
def bundle_cmd(
    sample: str = typer.Argument(..., help="PyInstaller, Electron ASAR, Hermes .hbc, Flutter libapp.so, or .pyc file."),
    query: str | None = typer.Option(None, "--query", "-q", help="Filter entries by substring."),
    derive: bool = typer.Option(False, "--derive", help="Extract matching entries as derived workspace child samples."),
    max_entries: int = typer.Option(200, "--max-entries", "-n"),
    max_extract: int = typer.Option(20, "--max-extract"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Zero-dep cross-platform app bundle & bytecode inspector/unpacker (PyInstaller, Electron ASAR, Hermes, Flutter, .pyc)."""
    eng = _engine()
    try:
        res = eng.bundle_inspect(
            sample,
            query=query,
            derive=derive,
            max_entries=max_entries,
            max_extract=max_extract,
        )
        _emit(res, as_json=as_json)
    finally:
        eng.close()


@app.command("deobf-cfg")
def deobf_cfg_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Target function name or hex address."),
    backend: str = typer.Option("auto", "--backend", "-b"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Deobfuscate native CFG (OLLVM control-flow unflattening, opaque predicate pruning & MBA simplification)."""
    eng = _engine()
    try:
        res = eng.deobf_cfg(sample, target, backend=backend)
        if as_json:
            _emit(res.model_dump(), as_json=True)
            return
        typer.echo(
            f"// {res.function_name} @ {hex(res.function_addr)} | "
            f"blocks {res.original_block_count}->{res.deobfuscated_block_count} | "
            f"cff={res.flattening_detected} opaque={len(res.opaque_predicates)} "
            f"dead={len(res.removed_dead_blocks)} mba={res.mba_simplifications}\n"
        )
        typer.echo(res.lifted_pseudocode)
    finally:
        eng.close()


@app.command("types")
def types_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: list[str] = typer.Option(None, "--target", "-t", help="Function name(s) or hex address(es) to analyze."),
    base_name: str = typer.Option("auto_struct", "--name", help="Base name for recovered C structs."),
    limit: int = typer.Option(12, "--limit", "-n"),
    backend: str = typer.Option("auto", "--backend", "-b"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Recover cross-function C struct layouts, field types, C headers & IDA Python snippets."""
    eng = _engine()
    try:
        res = eng.recover_types(
            sample,
            targets=list(target) if target else None,
            backend=backend,
            base_name=base_name,
            limit=limit,
        )
        if as_json:
            _emit(res.model_dump(), as_json=True)
            return
        typer.echo(res.combined_c_header or "// No struct layouts recovered.")
    finally:
        eng.close()


@app.command("link-project")
def link_project_cmd(
    samples: list[str] = typer.Argument(..., help="Two or more sample paths or SHA-256 IDs to cross-link."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Cross-link multi-binary projects (APK DEX<->JNI .so, JS/ASAR<->WASM, native import<->export)."""
    eng = _engine()
    try:
        res = eng.link_project(list(samples))
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("taint-audit")
def taint_audit_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: list[str] = typer.Option(None, "--target", "-t", help="Function name(s) or hex address(es)."),
    limit: int = typer.Option(15, "--limit", "-n"),
    backend: str = typer.Option("auto", "--backend", "-b"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run defensive static source-to-sink data-flow & missing-validation audit with remediation hints."""
    eng = _engine()
    try:
        res = eng.taint_audit(
            sample,
            targets=list(target) if target else None,
            backend=backend,
            limit=limit,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("trace-slice")
def trace_slice_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    target: str = typer.Argument(..., help="Target function name or hex address."),
    reg: str = typer.Option("rax", "--reg", "-r", help="Target output register to backward-slice (e.g. rax, x0)."),
    arg: list[str] = typer.Option(None, "--arg", "-a", help="Integer argument(s) passed to function."),
    max_insns: int = typer.Option(4000, "--max-insns"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Emulate in Unicorn, detect VM indirect-branch dispatchers, and backward-slice trace to core semantics."""
    parsed_args = [_parse_int_opt(a, "--arg") for a in (arg or [])]
    eng = _engine()
    try:
        res = eng.slice_trace(
            sample,
            target,
            target_reg=reg,
            args=parsed_args or None,
            max_instructions=max_insns,
        )
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("report")
def report_cmd(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    fmt: str = typer.Option("markdown", "--fmt", "-f", help="markdown | html | sarif | stix | <exporter_plugin>"),
    yara: bool = typer.Option(True, "--yara/--no-yara", help="Include yara-x-validated defensive YARA rule."),
    rule_name: str | None = typer.Option(None, "--rule-name", help="Custom YARA rule identifier."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Optional output file path."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Generate an evidence-backed Markdown/HTML/SARIF/STIX (or custom ExporterPlugin) audit report and validated YARA rule."""
    eng = _engine()
    try:
        res = eng.audit_report(
            sample,
            fmt=fmt,
            include_yara=yara,
            rule_name=rule_name,
        )
        if output is not None:
            output.write_text(res.content, encoding="utf-8")
        if as_json:
            _emit(res.model_dump(), as_json=True)
            return
        if output is not None:
            typer.echo(f"Wrote {res.format} report ({len(res.content)} chars) to {output}")
        else:
            typer.echo(res.content)
    finally:
        eng.close()


@app.command("ai-inspect")
def ai_inspect_cmd(
    sample: str = typer.Argument(..., help="PyTorch/Pickle (.pt/.pkl), Safetensors, GGUF, or ONNX file."),
    max_tensors: int = typer.Option(30, "--max-tensors", "-n"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Zero-dep, read-only security & metadata auditor for AI/ML artifacts (Pickle, PyTorch, Safetensors, GGUF, ONNX)."""
    eng = _engine()
    try:
        res = eng.ai_inspect(sample, max_tensors=max_tensors)
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("kernel-ir")
def kernel_ir_cmd(
    sample: str = typer.Argument(..., help="Linux eBPF ELF (.o), LLVM Bitcode (.bc), CUDA Fatbin, or PTX file."),
    max_insns: int = typer.Option(128, "--max-insns", "-n"),
    max_btf: int = typer.Option(100, "--max-btf"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Zero-dep inspector for Linux eBPF/BTF, LLVM Bitcode (.bc), and CUDA Fatbin/PTX."""
    eng = _engine()
    try:
        res = eng.kernel_ir_inspect(sample, max_insns=max_insns, max_btf_types=max_btf)
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("plugins")
def plugins_cmd(
    action: str = typer.Argument("list", help="list | doctor | enable | disable | inspect | run | scaffold"),
    plugin: str | None = typer.Option(None, "--plugin", "-p", help="Plugin name (for enable/disable/inspect/run/scaffold)."),
    sample: str | None = typer.Option(None, "--sample", "-s", help="Target sample path or SHA-256 (for inspect/run)."),
    kind: str = typer.Option(
        "inspector",
        "--kind",
        "-k",
        help="Scaffold kind: inspector | backend | stub | tool | deobf_pass | exporter | hook | rule_yaml",
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write scaffolded plugin template to a file."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Manage, diagnose, enable/disable, or invoke Microkernel plugins (Python & zero-code YAML rules)."""
    valid_actions = ("list", "doctor", "enable", "disable", "inspect", "run", "scaffold")
    valid_kinds = ("inspector", "backend", "stub", "tool", "deobf_pass", "exporter", "hook", "rule_yaml")
    if action not in valid_actions:
        raise typer.BadParameter(f"Unsupported action: {action} (expected {' | '.join(valid_actions)})")
    if kind not in valid_kinds:
        raise typer.BadParameter(f"Unsupported --kind: {kind} (expected {' | '.join(valid_kinds)})")
    act_lit: Literal["list", "inspect", "run", "scaffold", "enable", "disable", "doctor"] = action  # type: ignore[assignment]
    eng = _engine()
    try:
        res = eng.plugin_manage(act_lit, plugin=plugin, sample=sample, kind=kind)  # type: ignore[arg-type]
        if action == "scaffold" and output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(str(res["template"]), encoding="utf-8")
        if action == "scaffold" and not as_json:
            if output is not None:
                typer.echo(f"Wrote {kind} plugin scaffold to {output}")
            else:
                typer.echo(str(res["template"]))
            return
        _emit(res, as_json=as_json)
    finally:
        eng.close()


@app.command()
def annotate(
    sample: str = typer.Argument(..., help="Sample SHA-256, prefix, or path."),
    address: str = typer.Argument(..., help="Hex/int target address."),
    kind: str = typer.Option("rename", "--kind", "-k", help="rename | comment | decoded_value | tag | type"),
    value: str = typer.Option(..., "--value", "-v"),
    verified: bool = typer.Option(False, "--verified"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Persist a live symbol annotation for automatic overlay in decompilation & slices."""
    eng = _engine()
    try:
        addr_int = parse_address(address)
        if addr_int is None:
            raise typer.BadParameter(f"Invalid address: {address}")
        rec = eng.annotate(sample, address=addr_int, kind=kind, value=value, verified=verified)
        _emit(rec.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command("solve-z3")
def solve_z3_cmd(
    var: list[str] = typer.Option(..., "--var", "-v", help="Bitvector variable name(s)."),
    assertion: list[str] = typer.Option(..., "--assert", "-a", help="SMT-LIB2 assertion expression(s)."),
    bitwidth: int = typer.Option(32, "--bits", "-b", help="Bitvector width (default 32)."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Solve bitvector SMT-LIB2 constraints via Z3."""
    eng = _engine()
    try:
        res = eng.solve_z3(variables=var, smt2_assertions=assertion, bitwidth=bitwidth)
        _emit(res.model_dump(), as_json=as_json)
    finally:
        eng.close()


@app.command()
def mcp(
    transport: str = typer.Option("stdio", "--transport", "-t", help="stdio | streamable-http"),
) -> None:
    """Start the thin Rikune v2 MCP server."""
    server = create_mcp_server()
    if transport == "streamable-http":
        server.run(transport="streamable-http")
    elif transport == "stdio":
        server.run(transport="stdio")
    else:
        raise typer.BadParameter(f"Unsupported transport: {transport}. Use 'stdio' or 'streamable-http'.")


def main() -> None:
    import sys

    try:
        app()
    except (ValueError, KeyError, FileNotFoundError, RuntimeError) as exc:
        if "--json" in sys.argv:
            typer.echo(
                json.dumps({"ok": False, "error_type": type(exc).__name__, "error": str(exc)}, indent=2)
            )
        else:
            typer.echo(f"Error ({type(exc).__name__}): {exc}", err=True)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
