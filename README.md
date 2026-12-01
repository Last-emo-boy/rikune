<div align="center">

# ⚡ Rikune

### Cross-Platform, Verification-First Reverse-Engineering Engine (CLI · MCP · Bridges)

*Analyze binaries, mobile apps, protocols, and obfuscated scripts — and prove findings deterministically.*

<p>
  <a href="https://pypi.org/project/rikune/">
    <img src="https://img.shields.io/pypi/v/rikune?color=0ea5e9&label=PyPI" alt="PyPI" />
  </a>
  <a href="https://github.com/Last-emo-boy/rikune/actions/workflows/ci.yml">
    <img src="https://github.com/Last-emo-boy/rikune/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" />
  </a>
  <a href="./pyproject.toml">
    <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776ab" alt="Python 3.11+" />
  </a>
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-22c55e" alt="License MIT" />
  </a>
  <a href="#tool-surface-48-primitives">
    <img src="https://img.shields.io/badge/MCP%20%26%20CLI-48%20Primitives-8b5cf6" alt="48 Primitives" />
  </a>
</p>

<p>
  <strong>English</strong> · <a href="./README_zh.md">简体中文</a> ·
  <a href="./docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="./SKILL.md">Agent Skill</a> ·
  <a href="./bridges/README.md">IDE &amp; Frida Bridges</a> ·
  <a href="./CHANGELOG.md">Changelog</a>
</p>

</div>

---

> **v2 is now `main`.** The legacy v1 TypeScript/Node platform has been archived on the [`deprecated`](https://github.com/Last-emo-boy/rikune/tree/deprecated) branch and [`v1-legacy`](https://github.com/Last-emo-boy/rikune/releases/tag/v1-legacy) tag.

## What is Rikune?

**Rikune is NOT just a thin MCP wrapper around another tool.** It is a **self-contained, cross-platform reverse-engineering engine** that ships three ways to work from one binary:

| Mode | Best For | How You Use It |
| :--- | :--- | :--- |
| **🖥️ Standalone CLI** | Human analysts, scripts, pipelines | `rikune triage`, `rikune decompile --lift`, `rikune emulate`, `rikune managed`, `rikune js-deobf`, `rikune protocol` (`--json` everywhere) |
| **🤖 MCP Server** | Claude Code, VS Code Copilot, Cursor | Run `rikune mcp --transport stdio` to expose **48 real executable primitives** + `tool_search` + Prompts + Resources |
| **🔌 IDE & Runtime Bridges** | Working alongside IDA Pro, Ghidra, or Frida | Pull live decompilation from IDA/Ghidra GUI, verify in Unicorn/Z3, and push `[VERIFIED]` symbols/types/captures straight back |

Zero manual virtualenv, zero mandatory Docker, zero JDK/Node.js required for core capabilities — install via `uvx` / `pip` or grab a single-file binary from GitHub Releases.

---

## Core Architecture

```mermaid
flowchart LR
    A[Read-Only Vault<br/>SHA-256 & Lineage] --> B[Static & Domain Analysis<br/>PE/ELF/Mach-O/WASM · C++ RTTI<br/>APK/DEX/.NET · JS · Protobuf/PCAP · Firmware]
    B --> C[Navigation & Lifting<br/>Fast Native · Rizin · Ghidra · IDE Bridge<br/>Call-Graph Slicing · CFG Pseudocode Lifter]
    C --> D[Deterministic Verification<br/>Unicorn x86/x64/ARM64/ARM32/MIPS32<br/>Win64 PEB · Linux Syscalls · SMC/OEP · Crypto · Z3]
    D --> E[Live Overlay & Export<br/>Verified Renames · Types · Values<br/>IDA · Ghidra · Rizin · Markdown · JSON]
    E --> C
```

### Key Capabilities

- **🔬 Deterministic Verification Loop**: Map real PE / ELF / Mach-O segments into **Unicorn** (x86, x86_64, ARM64, ARM32, MIPS32 BE/LE) with Win64 Ring-3 PEB/TLS/`ntdll`/`kernel32`/`bcrypt` stubs, cross-arch Linux user-mode `syscall` hooks, non-invasive `hook_returns`/`hook_skips`, automatic **SMC/OEP unpacking** with **IAT recovery**, stack-aware **batch call-site decryption**, **API-hash resolution**, built-in FIPS/RFC **cipher transforms** (`AES`, `SM4`, `ChaCha20`, `RC4`, `XTEA`, `TEA`, `RC5`, `XOR`), and optional **Z3 / angr**.
- **🧠 Token-Efficient Navigation & Zero-Dep Lifting**: Built-in zero-subprocess **`FastNativeBackend`** (`--backend fast`) indexes 50 MB+ Go (`.gopclntab`) and PE64 (`.pdata`) binaries in ~1–2s with `--exclude-stdlib` noise filtering; anchor-based call-graph slicing (`--string-anchor`, `--api-anchor`, `--crypto-anchors`); zero-Ghidra **CFG pseudocode lifter** (`decompile --lift`); and **C++ RTTI / vtable** recovery (Itanium + MSVC).
- **📱 Mobile, Managed, Frontend & Protocol Coverage (All Pure Python)**:
  - **Android & .NET (`rikune managed`)**: Binary `AndroidManifest.xml` (AXML) decoding, Dalvik DEX method disassembly, APK `lib/*.so` lineage extraction for Unicorn JNI emulation, and .NET CIL/MSIL method disassembly.
  - **Frontend JS (`rikune js-deobf`)**: Safe offline deobfuscator (zero Node.js, zero `eval`) for hex/unicode escapes, constant folding, `obfuscator.io` string-array tables, and business API/header/key extraction.
  - **Protocols & Firmware (`rikune protocol` / `rikune carve`)**: Schema-less Protobuf wire decoding, TLV framing, PCAP/PCAPNG packet inspection, and embedded `SquashFS` / `U-Boot uImage` / `FDT` / `CPIO` firmware inspection & carving.
- **🔁 Live Overlay, Lineage & Safety**: Verified renames, C types, and decoded values overlay onto every subsequent read and export cleanly to **IDA / Ghidra / Rizin / Markdown / JSON** or live GUI bridges; non-destructive patching/carving/unpacking tracks immutable parent→child lineage; built-in prompt-injection guard protects agents reading untrusted binaries.

---

## Quick Start

### 1. Install (Zero-Venv, Out-of-the-Box)

```bash
# Option A: Official PyPI (recommended — zero manual venv)
uvx rikune status                 # Run immediately without installing
uv tool install rikune            # Global CLI + MCP install via uv
pip install rikune                # Standard pip install

# Optional: include Z3 constraint solving
uv tool install --with z3-solver rikune

# Option B: Standalone single-file executable (zero Python required — download & run!)
#   Linux x86_64 : https://github.com/Last-emo-boy/rikune/releases/latest/download/rikune-linux-x86_64
#   macOS arm64  : https://github.com/Last-emo-boy/rikune/releases/latest/download/rikune-macos-arm64
#   Windows x64  : https://github.com/Last-emo-boy/rikune/releases/latest/download/rikune-windows-x86_64.exe
```

<details>
<summary><strong>Option C: Docker (isolated container with Rizin 0.9.1 + UPX 5.3.1 pre-installed)</strong></summary>

```bash
docker pull ghcr.io/last-emo-boy/rikune:latest
docker run --rm ghcr.io/last-emo-boy/rikune:latest status
```

</details>

<details>
<summary><strong>Option D: From source (development)</strong></summary>

```bash
git clone https://github.com/Last-emo-boy/rikune.git
cd rikune
uv sync --python 3.12 --extra dev
uv run rikune status
```

</details>

> **Optional external backends**: Rikune works out of the box with its built-in `fast` backend and Unicorn engine. Install [`rizin`](https://rizin.re/) (`brew install rizin`) for `.rzdb`-cached full call graphs, set `GHIDRA_HOME` for Ghidra headless C decompilation, or connect a live IDE/Frida session via [`bridges/`](./bridges/README.md).

---

### 2. Use as an MCP Server (AI Agents)

Add Rikune to **VS Code Copilot**, **Claude Code**, **Claude Desktop**, or **Cursor**:

```json
{
  "mcpServers": {
    "rikune": {
      "command": "uvx",
      "args": ["rikune", "mcp", "--transport", "stdio"]
    }
  }
}
```

*(If installed globally via `uv tool install rikune` or standalone binary, set `"command": "rikune"` and `"args": ["mcp", "--transport", "stdio"]`.)*

Optionally load [`SKILL.md`](./SKILL.md) into your agent's skills directory to guide the **triage → slice → lift/decompile → verify → annotate → export** workflow.

---

### 3. CLI Cheatsheet

Every CLI command supports `--json` for scripting and automation:

```bash
# Static triage & forensics (PE/ELF/Mach-O/WASM/.NET/APK/Firmware, C++ RTTI, XOR-masked crypto)
rikune triage ./target.bin --json
rikune strings ./target.bin --section .rdata --exclude-exec -q "token"
rikune mem ./target.bin 0x14001f000 64 -f u64
rikune search-bytes ./target.bin "65 48 8b ?? 25 60 00 00 00"
rikune data-xrefs ./target.bin 0x140067760 --range 0x100
rikune carve ./firmware_or_dropper.bin --derive

# Code navigation, CFG lifting & diffing (use --backend fast --exclude-stdlib for huge Go/PE binaries)
rikune functions ./target.bin --backend fast --exclude-stdlib --regex -q "Auth|Check|Sign"
rikune slice ./target.bin --api-anchor suspicious --crypto-anchors --json
rikune xrefs ./target.bin sym.imp.execl
rikune decompile ./target.bin 0x1ea48 --lift
rikune disasm ./target.bin 0x140001bb0 -n 40
rikune diff ./v1.bin ./v2.bin --json

# Verification loop: Unicorn emulation, SMC/OEP unpack, batch decrypt, API hash, ciphers, Z3
rikune emulate ./target.exe 0x1400bc000 --stop-on-smc --smc-cross-section --derive-image unpacked.exe
rikune emulate ./target.elf 0x2220 --arg buf:16 --arg 16 --read-mem key:@arg0:16 --json
rikune trace ./target.exe 0x140001f00 --bp 0x140001f80 --regs all --json
rikune batch-decrypt ./target.exe decrypt_str --json
rikune api-hash ./target.exe --scan-fn 0x140509000 --json
rikune crypto decrypt --alg aes-cbc --key <hex> --iv <hex> --data <hex> --json
rikune solve-z3 -v x -b 32 -a "(= (bvxor x #x5a5a5a5a) #x13371337)" --json

# Business, Mobile (APK/DEX/.NET), Frontend JS & Binary Wire Protocols
rikune managed ./app.apk --action manifest --json
rikune managed ./classes.dex --action disasm_method --target decrypt --json
rikune managed ./app.apk --action extract_native --derive --json
rikune js-deobf ./bundle.min.js --derive --json
rikune protocol ./capture.pcapng --mode auto --json

# Non-destructive patching, live annotations, lineage & two-way export
rikune patch ./target.exe 0x140001234 --kind invert_branch --filename patched.exe
rikune annotate ./target.exe 0x140002290 --kind rename --value init_vm_table --verified
rikune export ./target.exe --format ida -o apply_symbols.py   # ida | ghidra | rizin | markdown | json
```

---

## Tool Surface (48 Primitives)

All 48 MCP tools are real executable primitives (zero stubs), accompanied by **3 MCP Prompts** (`triage-binary`, `decrypt-and-verify`, `diff-security-patch`) and **3 read-only MCP Resources** (`rikune://status`, `rikune://samples`, `rikune://sample/{sha256}/report.md`).

<details>
<summary><strong>Expand full 48-tool matrix</strong></summary>

| Group | Tools |
| :--- | :--- |
| **Workspace & Lineage (6)** | `engine_status`, `sample_open`, `sample_list`, `sample_derive`, `sample_lineage`, `unpack_sample` |
| **Static, Win/macOS, Bundles, Mobile, WASM, JS, Protocol & Reports (17)** | `static_triage`, `strings_search`, `memory_read`, `bytes_search`, `data_xrefs`, `carve_payloads`, `binary_patch`, `yara_scan`, `disassemble_bytes`, `win_inspect`, `macho_inspect`, `bundle_inspect`, `managed_inspect`, `js_deobfuscate`, `protocol_inspect`, `wasm_inspect`, `audit_report` |
| **Code, Graph, Types, OLLVM Deobf, Linking & Audit (12)** | `functions_list`, `call_graph_slice`, `function_decompile`, `function_xrefs`, `function_cfg`, `deobf_cfg`, `recover_types`, `link_project`, `taint_audit`, `binary_diff`, `annotate_symbol`, `export_annotations` |
| **Verification, VM Slice, JNI, Fuzzing & Crypto (10)** | `emulate_function`, `emulate_trace`, `slice_trace`, `emulate_batch_decrypt`, `emulate_jni`, `microfuzz_function`, `resolve_api_hashes`, `solve_symbolic`, `solve_z3`, `crypto_transform` |
| **Discovery & Async (3)** | `tool_search`, `job_manage`, `artifact_read` |

</details>

---

## Optional IDE & Runtime Bridges (IDA Pro · Ghidra · Frida)

All bridges live in [`bridges/`](./bridges/README.md) with zero mandatory dependency in Rikune core:

- **IDA Pro / Ghidra GUI**: Run `bridges/ida_rikune_bridge.py` or `bridges/ghidra_rikune_bridge.py`, set `RIKUNE_BRIDGE_URL="http://127.0.0.1:18765"`, read live decompilation via `--backend bridge`, and push `[VERIFIED]` annotations back with `rikune export <sample> --push-bridge`.
- **Frida Runtime Bridge**: Use `bridges/frida_rikune_bridge.py` to capture live arguments, return values, and plaintext buffers and sync them into Rikune annotations.

---

## Development

```bash
uv run ruff check src tests benchmarks bridges
uv run mypy src
uv run pytest -v
```

See [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md), [`CHANGELOG.md`](./CHANGELOG.md), and [`SECURITY.md`](./SECURITY.md). Licensed under [MIT](./LICENSE).
