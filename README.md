# Rikune v2

**Verified Reverse-Engineering Core Engine** — native PE / ELF / Mach-O static analysis (incl. Go `.gopclntab` & Rust/C++ symbol recovery and crypto constant fingerprinting), token-budgeted call-graph slicing, multi-backend decompilation (Rizin, Ghidra & live IDA/Ghidra GUI bridges), live symbol/type overlay, sample lineage, and Unicorn / angr+Z3 verification exposed through both **CLI** and **MCP**.

> [中文文档 (README_zh.md)](./README_zh.md) · Legacy v1 TypeScript/Node platform is preserved on git tag `v1-legacy`.

## Why Rikune v2?

Single-tool MCP bridges (IDA MCP, Binary Ninja MCP, GhidraMCP, r2mcp) are great remote controls for a GUI database, while coding agents can already invoke basic shell tools. Rikune v2 focuses on the gap neither covers cleanly:

1. **Verification Loop (`emulate_function` / `emulate_batch_decrypt` / `resolve_api_hashes` / `solve_symbolic`)**: Don't guess what a decryption, API-hash, or validation routine does — map the real PE/ELF/Mach-O segments into Unicorn (with cross-ABI libc/WinAPI stubs, synthetic Windows TEB/PEB, and automatic SMC/OEP breakpoints), call the target function with concrete arguments/buffers, capture decoded memory writes, and prove conclusions deterministically.
2. **Token-Aware Call-Graph Slicing (`call_graph_slice`)**: Instead of dumping thousands of functions into an LLM context, rank high-signal code and slice shortest Entry → Sink paths from string, suspicious API, or detected cryptographic constant anchors (`AES`/`ChaCha20`/`SHA256`/`CRC32`/`SM4`/`TEA`).
3. **Live Symbol & Type Overlay + Two-Way IDE Interop**: Persisted renames, C prototypes/structs, comments, and `[VERIFIED]` micro-emulation results are overlaid onto every subsequent read, exported safely to IDA Python / Ghidra / Rizin / Markdown, or pushed directly back into live IDA Pro / Ghidra GUI sessions via [`bridges/`](./bridges/README.md).
4. **Sample Derivation Lineage (`sample_derive` / `sample_lineage` / `unpack_sample`)**: Unpack UPX binaries or capture Unicorn memory/OEP payloads directly as child samples linked to their parent in a SHA-256 read-only vault.
5. **Native, Lean & Safe**: Runs natively on macOS (Apple Silicon & Intel), Linux, and Windows via Python + `uv` (27 real orthogonal MCP primitives + `tool_search`, zero stub/plan-only plugins, built-in prompt-injection guard on untrusted binary output, optional multi-arch Docker).

## Quick Start

```bash
# Install core engine (PE/ELF/Mach-O, Capstone, YARA-X, Unicorn, CLI, MCP)
uv sync --extra dev

# Optional: add angr + Z3 symbolic solving
uv sync --extra symbolic

# Check detected backends (rizin, ghidra, bridge), unpackers (upx), and verification engines
uv run rikune status
```

### CLI Usage

```bash
# Open & triage a binary (format, entropy, suspicious imports, crypto constants, Go/Rust metadata)
uv run rikune open /path/to/binary
uv run rikune triage /path/to/binary --json

# Search strings (with VA & section filtering), read memory tables, scan YARA, smart RIP-annotated disasm
uv run rikune strings /path/to/binary --section .rdata --exclude-exec
uv run rikune mem /path/to/binary --addr 0x14001f000 --length 64 --format u64
uv run rikune yara /path/to/binary
uv run rikune disasm /path/to/binary --addr 0x140001bb0 --count 30

# Rank functions (merges PE64 .pdata + Go pclntab / Rust/C++ demangling), direct-IAT/crypto slice, decompile
uv run rikune functions /path/to/binary
uv run rikune slice /path/to/binary --api-anchor suspicious --crypto-anchors --json
uv run rikune decompile /path/to/binary validate_candidate

# Micro-emulate (WinAPI/libc stubs + synthetic PEB + --pre-call chaining + --read-mem + --stop-on-smc)
uv run rikune emulate /path/to/binary 0x140001f00 --pre-call 0x140002290 --read-mem verdict:0x1400277d0:8 --json
uv run rikune batch-decrypt /path/to/binary emit_encoded --json
uv run rikune api-hash /path/to/binary --scan-fn resolve_imports --json
uv run rikune export /path/to/binary --format ida -o apply_symbols.py
uv run rikune unpack /path/to/packed.exe --json

# Start the thin MCP server (stdio or streamable-http)
uv run rikune mcp --transport stdio
```

### MCP Configuration

```json
{
  "mcpServers": {
    "rikune": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/rikune", "rikune", "mcp"]
    }
  }
}
```

MCP exposes **32 real executable tools** (zero fake/plan-only stubs, zero hidden proxy layers), plus **3 native MCP Prompts** and **3 read-only MCP Resources**:
- **Workspace & Unpack**: `engine_status` (incl. Rizin decompiler capability), `sample_open`, `sample_list`, `sample_derive`, `sample_lineage`, `unpack_sample`
- **Static & Forensics**: `static_triage` (compact PE64 `.pdata`/TLS, RC5/AES/ChaCha20/SHA256 crypto constants, Go/Rust & .NET/APK/DEX metadata), `strings_search` (VA/exact-section/`exclude_executable`/length-capped), `memory_read` (`hexdump`/`hex`/`u32`/`u64`/`i8`/`i16`/`i32`/`f32`/`f64`/`ascii`/`utf16`), `bytes_search` (wildcard hex), `data_xrefs`, `carve_payloads`, `binary_patch` (non-destructive `bytes`/`nop`/`invert_branch`), `yara_scan`, `disassemble_bytes` (auto-sized RIP/ADRP annotated + `.byte` resync)
- **Code, Graph & Export**: `functions_list` (merges backend + `.pdata` + WASM exports + Go/Rust demangling), `call_graph_slice` (seed/string/direct-IAT API/crypto anchors with `data_xrefs` fallback), `function_decompile` (explicit `output_kind` + Capstone fallback + `.rzdb` cache), `function_xrefs`, `function_cfg`, `binary_diff` (byte-aware), `annotate_symbol` (`rename`/`comment`/`decoded_value`/`tag`/`type`), `export_annotations` (IDA/Ghidra/Rizin/Markdown/JSON + live IDE bridge push)
- **Verification**: `emulate_function` (Unicorn Ring-3 Win64 GDT, TLS, `KUSER_SHARED_DATA`, synthetic `ntdll`/`kernel32`/`bcrypt` PE exports, anti-debug & CRT stubs, `pre_calls`, `hook_returns`/`hook_skips`, `@reg` reads, `stop_on_smc`/`smc_cross_section`, `--derive-image` auto-IAT persistence), `emulate_trace` (breakpoints + indirect-branch/VM-dispatch/`computed_ret`), `emulate_batch_decrypt`, `resolve_api_hashes` (32/64-bit + UTF-16LE DLLs + Unicorn dynamic), `solve_symbolic`, `solve_z3`
- **Discovery, Async & Pagination**: `tool_search` (advisory intent lookup), `job_manage`, `artifact_read` (built-in untrusted-binary prompt-injection guard)
- **MCP Prompts**: `triage-binary`, `decrypt-and-verify`, `diff-security-patch`
- **MCP Resources**: `rikune://status`, `rikune://samples`, `rikune://sample/{sha256}/report.md`

### Live IDE Bridges (IDA Pro & Ghidra GUI)

Run [`bridges/ida_rikune_bridge.py`](./bridges/ida_rikune_bridge.py) in IDA Pro or [`bridges/ghidra_rikune_bridge.py`](./bridges/ghidra_rikune_bridge.py) in Ghidra, then set `RIKUNE_BRIDGE_URL` (and optional `RIKUNE_BRIDGE_API_KEY`). Rikune reads live decompilation from the GUI and pushes `[VERIFIED]` renames, types, and decoded strings right back (`rikune export <sample> --push-bridge`). See [`bridges/README.md`](./bridges/README.md).

For AI agents, load [`SKILL.md`](./SKILL.md) to guide the triage -> slice -> decompile -> verify -> annotate -> export loop.

## Verified Benchmark Suite (10/10 Passing)

Measured locally on Apple Silicon (macOS ARM64, Python 3.12, Rizin 0.9, Unicorn 2.1.4):

| Case | Result | Time | Est. Tokens | Verified Outcome |
| :--- | :---: | ---: | ---: | :--- |
| `crackme_full_loop` | PASS | ~280 ms | ~2,906 | 3/3 hidden messages batch-decrypted + `validate_candidate` proven `1`/`0` + report |
| `xor_batch_string_decrypt` | PASS | ~85 ms | ~310 | 3/3 encrypted IOCs recovered from call-sites + IDAPython export |
| `stage2_emulate_to_derive_lineage` | PASS | ~78 ms | ~231 | 26-byte stage-2 ELF decrypted in Unicorn & registered in sample lineage |
| `patch_binary_diff` | PASS | ~162 ms | ~205 | Byte-aware diff pinpointing added `validate_bounds` & modified functions |
| `api_hash_static_and_unicorn` | PASS | ~65 ms | ~213 | Static ROR13 (`VirtualAlloc`/`LoadLibraryA`) + Unicorn dynamic custom hash (`GetProcAddress`) |
| `crypto_anchor_aes_slice` | PASS | ~653 ms | ~1,744 | AES S-Box anchor slice `entry0 -> encrypt_block -> aes_sub_byte` (0 decoys) |
| `win64_peb_dynamic_api_chain` | PASS | ~1.5 ms | ~349 | `gs:[0x60]` PEB + `LoadLibraryA -> GetProcAddress -> VirtualAlloc` -> `"IREV"` |
| `smc_self_decrypt_oep` | PASS | ~1.2 ms | ~180 | Self-decrypting x86_64 stub paused at OEP; stage-2 re-emulated to `0x1337` |
| `indirect_trace_and_branch_patch` | PASS | ~5.1 ms | ~225 | Indirect function-table trace (3 targets) + branch-flip patch verified `0 -> 1` |
| `pattern_data_xref_and_carve` | PASS | ~3.7 ms | ~145 | Wildcard byte search + static data-xref + embedded gzip carved into lineage |

## Docker (Optional Multi-Arch Isolation)

When analyzing untrusted malware samples, run Rikune inside a container (includes Rizin 0.9.1 + UPX 5.3.1 + built-in YARA rules):

```bash
# Multi-arch image (amd64 & arm64): Python + Rizin + UPX + Unicorn + Capstone + YARA-X
docker build -f docker/Dockerfile.core -t rikune:core .

# Full image: + Ghidra Headless + angr/Z3
docker build -f docker/Dockerfile.full -t rikune:full .
```

## Development, Testing & Benchmarks

```bash
uv run ruff check src tests benchmarks bridges
uv run mypy src
uv run pytest -v
uv run python benchmarks/runner.py
uv run python benchmarks/agent_eval.py --self-test
```

See [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) and [`CHANGELOG.md`](./CHANGELOG.md) for module boundaries and migration history.
