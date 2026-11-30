# Rikune v2 — Architecture

Rikune v2 is a clean-slate rewrite from v1 (archived at tag `v1-legacy`). It replaces v1's 435k-LOC, 117-plugin monolith with a modular, native Python core engine focused on **verified reverse engineering**.

## Design Principles

1. **Thin Primitives, Smart Agent**: Workflow orchestration and reasoning live in the AI agent (guided by `SKILL.md`), not in a rigid 10-stage server-side state machine.
2. **No Fake Tools**: Every exposed tool runs a real analyzer, decompiler, emulator, or solver. Zero `plan-only` or fixture stubs.
3. **Verification Loop as a First-Class Citizen**: Static triage and decompilation feed directly into Unicorn micro-emulation and optional angr/Z3 solving, whose verified outputs flow back into live symbol annotations and derived child samples.
4. **Token-Aware Context Economics**: Call-graph slicing (`call_graph_slice`) and automatic artifact spilling (`ResponseGuard`) keep LLM context compact and focused.
5. **CLI-First, Thin MCP Wrapper**: Both `rikune` CLI and `rikune mcp` delegate to a single `RikuneEngine` facade with zero duplicated business logic.

## Module Boundaries

```text
src/rikune/
├── config.py              # Immutable runtime configuration (paths, backend detection, budgets)
├── engine.py              # RikuneEngine facade composing all subsystems
├── cli.py                 # Typer CLI (human Rich tables + `--json` for scripts/agents)
├── mcp_server.py          # Thin MCPServer (27 real executable tools + tool_search + 3 prompts + 3 resources)
├── core/
│   ├── models.py          # Pure Pydantic domain schemas (no I/O)
│   ├── store.py           # Minimal 5-table SQLite persistence (samples, annotations, artifacts, jobs, backend_cache)
│   ├── workspace.py       # SHA-256 read-only sample vault + parent-child derivation lineage
│   ├── guard.py           # Response size cap -> artifact spill + untrusted-binary prompt-injection guard
│   └── jobs.py            # Lightweight ThreadPoolExecutor background runner
├── static/
│   ├── formats.py         # Unified PE/ELF/Mach-O parser (LIEF, PE VA imports + PE64 .pdata recovery)
│   ├── memory.py          # VA/offset static memory reader (hexdump/hex/u32/u64/ascii/utf16 + .bss zero-fill)
│   ├── crypto_scan.py     # Zero-dependency crypto & compression constant scanner (AES/ChaCha20/SHA256/CRC32/SM4/TEA)
│   ├── lang_symbols.py    # Go .gopclntab recovery + pure-Python Rust/Itanium C++ demangler
│   ├── heuristics.py      # Shannon entropy, suspicious import tagging, crypto & language findings, packer hints
│   ├── strings.py         # ASCII & UTF-16LE string extractor with VA, section, and exclude_executable filters
│   ├── disasm.py          # Capstone disassembler with RIP/ADRP target VA resolution + inline symbol/string comments
│   ├── unpacker.py        # Real UPX unpacker + emulation memory payload extraction -> derived samples
│   └── yara_scanner.py    # YARA-X scanner (inline rules or rules directory)
├── backends/
│   ├── base.py            # DecompilerBackend Protocol + BackendRegistry
│   ├── rizin.py           # Headless Rizin adapter + SQLite persistent cache
│   ├── ghidra.py          # Headless Ghidra adapter + persistent project & SQLite cache
│   ├── bridge.py          # Live external IDE HTTP bridge (IDA/Ghidra GUI) + two-way push_annotations sync
│   └── ghidra_scripts/    # Preserved Java headless scripts (ExtractFunctions, DecompileFunction, ...)
├── graph/
│   ├── slicer.py          # Function ranking + string/API/crypto anchor slicing + shortest Entry->Sink paths
│   ├── overlay.py         # Live symbol, type & verified-value overlay onto pseudocode and function lists
│   └── export.py          # Injection-safe IDA Python, Ghidra, Rizin (.rz), and Markdown report exporters
└── verify/
    ├── unicorn_emu.py     # Unicorn micro-emulator (x86/x64/arm64 PE/ELF/Mach-O) + stop_on_smc OEP capture
    ├── peb.py             # Synthetic Windows x86/x64 TEB/PEB/LDR + GDT + loader WinAPI stubs
    ├── stubs.py           # Cross-ABI libc/WinAPI stub engine + dynamic GetProcAddress/dlsym slot allocation
    ├── batch_decrypt.py   # Call-site argument recovery via backward window emulation + bulk decryption
    ├── api_hash.py        # Static multi-algo (ROR13/DJB2/FNV1a/CRC32) + Unicorn dynamic custom-hash API resolver
    ├── data/api_names.txt # Curated 549 Win32/POSIX API name dictionary
    └── symbolic.py        # Optional angr/Z3 solver + Unicorn deterministic cross-verification
```

## Dependency Direction

```text
cli.py / mcp_server.py
         │
         ▼
     engine.py
   ┌──┬──┴──┬──────┐
   ▼  ▼     ▼      ▼
core static backends verify
             ▲
             │
           graph
```

- `core/models.py` has zero internal dependencies.
- `static/`, `backends/`, and `verify/` depend only on `core/models.py` (and `config.py`).
- `graph/` depends only on `core/models.py` and the `DecompilerBackend` protocol (`backends/base.py`).
- Only `engine.py` wires the concrete subsystems together.
