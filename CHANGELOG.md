# Changelog

## 2.0.0a1 — Clean-Slate Rewrite (Verified Reverse-Engineering Core Engine)

Rikune v2 is a ground-up architectural rewrite of the v1 TypeScript/Node monolith (preserved on git tag `v1-legacy`), shrinking the codebase by >97% while adding a verification-first execution loop.

### Highlights
- **Native Python Core (`uv`)**: Unified single-language engine running natively on macOS (Apple Silicon & Intel), Linux, and Windows — no Linux-only/amd64 container wall.
- **23 Orthogonal MCP Tools + Native Prompts & Resources + CLI-First UX**: Replaced v1's 117 plugins, ~355 tools, and multi-hop discovery proxies with 23 direct MCP tools, 3 MCP prompts (`triage-binary`, `decrypt-and-verify`, `diff-security-patch`), 3 read-only MCP resources, and matching `rikune` CLI commands (`--json` + Rich tables).
- **Modern Binary Static Analysis (`static/`)**:
  - Unified LIEF PE/ELF/Mach-O parsing, entropy/suspicious-import heuristics, ASCII/UTF-16LE strings, YARA-X, Capstone.
  - Zero-dependency cryptographic & compression constant scanner (`AES`/`ChaCha20`/`SHA256`/`CRC32`/`SM4`/`TEA`/`Base64`/`Zstd`/`XZ`).
  - Go `.gopclntab` function/package recovery and pure-Python Rust/Itanium C++ symbol demangling.
- **Verification Loop (`verify/`)**:
  - Unicorn function-level micro-emulator across x86 / x86_64 (SysV & Win64) / ARM64 (AAPCS64) on PE, ELF, and Mach-O, with automatic SMC/OEP detection (`stop_on_smc`).
  - Cross-ABI libc/WinAPI stub engine + synthetic Windows TEB/PEB (`gs:[0x60]` / `fs:[0x30]`) + dynamic `LoadLibrary`/`GetProcAddress`/`dlsym` stub slot allocation.
  - Automatic call-site argument recovery and batch micro-emulation string decryption (`emulate_batch_decrypt`).
  - Static (ROR13/ROR7/DJB2/SDBM/FNV1a/CRC32) and Unicorn dynamic custom-hash API resolution (`resolve_api_hashes`).
  - Optional `angr`/`Z3` symbolic solving with Unicorn deterministic cross-verification.
- **Token-Aware Graph & Live Overlay (`graph/`)**:
  - Call-graph slicing by seed functions, string anchors, suspicious API anchors, and detected crypto constants (`AES`/`ChaCha20`/`SHA256`/`CRC32`/`SM4`/`TEA`).
  - Persistent live overlay for `rename`, `comment`, `decoded_value`, `tag`, and `type` annotations.
  - Injection-safe two-way exporters for IDA Python, Ghidra, Rizin (`.rz`), and Markdown reports.
- **Pluggable Backends & Drop-In Live IDE Bridges (`backends/`, `bridges/`)**:
  - Headless Rizin and Ghidra backends backed by a persistent SQLite cache (`backend_cache`).
  - `ExternalBridgeBackend` + drop-in `bridges/ida_rikune_bridge.py` and `bridges/ghidra_rikune_bridge.py` scripts for live two-way GUI interop (`push_annotations`).
- **Security & Benchmarks**:
  - Untrusted-binary prompt-injection detection and framing in `ResponseGuard`.
  - SHA-256 read-only sample vault with parent-child derivation lineage (`sample_derive`, `unpack_sample`).
  - Reproducible 8-case benchmark suite (`benchmarks/runner.py`) + LLM-in-the-loop agent eval harness (`benchmarks/agent_eval.py`).
