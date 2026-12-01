<div align="center">

# ⚡ Rikune

### 跨平台、可验证的逆向工程引擎（CLI · MCP Server · 桥接生态）

*一套开箱即用的工具，覆盖二进制、移动 App、网络协议与前端混淆逆向——所有结论皆可实证。*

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
  <a href="#工具清单48-个可执行原语">
    <img src="https://img.shields.io/badge/MCP%20%26%20CLI-48%20%E4%B8%AA%E5%8E%9F%E8%AF%AD-8b5cf6" alt="48 Primitives" />
  </a>
</p>

<p>
  <a href="./README.md">English</a> · <strong>简体中文</strong> ·
  <a href="./docs/ARCHITECTURE.md">架构文档</a> ·
  <a href="./SKILL.md">Agent 技能指南</a> ·
  <a href="./bridges/README.md">IDA / Ghidra / Frida 桥接</a> ·
  <a href="./CHANGELOG.md">更新日志</a>
</p>

</div>

---

> **v2 已成为 `main` 主线。** 旧版 v1 TypeScript/Node 平台已归档至 [`deprecated`](https://github.com/Last-emo-boy/rikune/tree/deprecated) 分支与 [`v1-legacy`](https://github.com/Last-emo-boy/rikune/releases/tag/v1-legacy) tag。

## Rikune 到底是什么？

**Rikune 不只是一个 MCP 壳子**，而是一个**独立的跨平台逆向工程核心引擎**，同时以 3 种形态开箱即用：

| 使用方式 | 适用场景 | 怎么用 |
| :--- | :--- | :--- |
| **🖥️ 独立 CLI 工具** | 逆向工程师日常分析、脚本自动化 | 直接敲 `rikune triage`、`rikune decompile --lift`、`rikune emulate`、`rikune managed`、`rikune js-deobf`、`rikune protocol`（全部支持 `--json`） |
| **🤖 MCP Server** | 接入 Claude Code / VS Code Copilot / Cursor | 运行 `rikune mcp --transport stdio`，给 AI Agent 暴露 **48 个真实可执行逆向原语** + `tool_search` + Prompts + Resources |
| **🔌 IDE & 运行时桥接** | 与活着的 IDA Pro / Ghidra / Frida 配合 | 从 IDA/Ghidra 读取实时反编译，在 Rikune 中完成仿真/求解实证后把 `[VERIFIED]` 符号、类型与动态捕获值一键写回 |

核心功能全部纯 Python 原生实现——**无需手动配虚拟环境、无需强绑 Docker、无需安装 JDK / Node.js**，既可 `uvx` / `pip` 一键运行，也能直接下载单文件可执行程序双击即用。

---

## 核心架构

```mermaid
flowchart LR
    A[只读样本仓库<br/>SHA-256 与派生血缘] --> B[静态与业务域解析<br/>PE/ELF/Mach-O/WASM · C++ RTTI<br/>APK/DEX/.NET · JS · Protobuf/PCAP · 固件]
    B --> C[图导航与伪代码提升<br/>内置 Fast 引擎 · Rizin · Ghidra · IDE 桥<br/>锚点切片 · CFG 伪 C 提升器]
    C --> D[确定性实证闭环<br/>Unicorn x86/x64/ARM64/ARM32/MIPS32<br/>Win64 PEB · Linux Syscall · SMC/OEP · Crypto · Z3]
    D --> E[活注解回注与导出<br/>已验证改名 · 类型 · 解码值<br/>IDA · Ghidra · Rizin · Markdown · JSON]
    E --> C
```

### 核心能力一览

- **🔬 实证优先闭环**：将真实 PE / ELF / Mach-O 内存段映射到 **Unicorn**（x86 / x86_64 / ARM64 / ARM32 / MIPS32 大小端），内置 Win64 Ring-3 PEB/TLS/`ntdll`/`kernel32`/`bcrypt` Stubs、跨架构 Linux 用户态 `syscall` 仿真、非侵入式 `hook_returns`/`hook_skips`、**SMC/OEP 自动脱壳 + IAT 持久化**、支持栈构造缓冲区的**批量调用点解密**、**API Hash 反查**、内置标准密码加解密（`AES`/`SM4`/`ChaCha20`/`RC4`/`XTEA`/`TEA`/`RC5`/`XOR`）以及可选 **Z3 / angr**。
- **🧠 大程序极速导航 & 零依赖伪代码提升**：内置零外部进程的 **`FastNativeBackend`**（`--backend fast`）可在 1–2 秒内索引 50 MB+ Go（`.gopclntab`）与 PE64（`.pdata`）大程序，并支持 `--exclude-stdlib` 一键剔除标准库噪声；支持字符串/API/密码学常量锚点切片；内置零 Ghidra 的 **CFG 结构化伪 C 提升器**（`decompile --lift`）与 **C++ RTTI / 虚表**恢复（Itanium + MSVC）。
- **📱 移动 App、.NET、前端混淆与网络协议（全纯 Python 零外部运行时）**：
  - **Android & .NET（`rikune managed`）**：零 JDK 解码二进制 `AndroidManifest.xml`（AXML）、反汇编 Dalvik DEX 方法（内联字符串/字段/方法签名）、提取 APK `lib/*.so` 入血缘树供 Unicorn JNI 仿真，以及反汇编 .NET CIL/MSIL 方法体。
  - **前端 JS / 小程序（`rikune js-deobf`）**：零 Node.js、零 `eval` 安全离线反混淆，支持转义解码、常量折叠、`obfuscator.io` 字符串数组查表还原、业务 API/Header/密钥提取与 `--derive` 派生。
  - **二进制协议 & 固件（`rikune protocol` / `rikune carve`）**：无 Schema Protobuf 线格式递归解码、TLV/长度前缀帧探测、PCAP/PCAPNG 解析（自动展开内嵌 Protobuf），以及 `SquashFS` / `U-Boot uImage` / `FDT` / `CPIO` 嵌入式固件透视与雕刻。
- **🔁 活注解、血缘树与安全护栏**：已验证的重命名、C 类型与解码值自动叠加进后续每次阅读，并防注入导出至 **IDA / Ghidra / Rizin / Markdown / JSON** 或活 GUI；脱壳/雕刻/无损补丁自动维护父子血缘；内置不可信二进制 Prompt Injection 护栏。

---

## 快速开始

### 1. 安装（零虚拟环境、开箱即用）

```bash
# 方式 A：官方 PyPI 一键安装 / 零安装直跑（推荐，无需手动建 venv）
uvx rikune status                 # 零安装直接运行
uv tool install rikune            # 全局安装 CLI + MCP
pip install rikune                # 标准 pip 安装

# 可选：顺带安装 Z3 约束求解支持
uv tool install --with z3-solver rikune

# 方式 B：单文件独立可执行程序（零 Python 依赖，下载即跑）
#   Linux x86_64 : https://github.com/Last-emo-boy/rikune/releases/latest/download/rikune-linux-x86_64
#   macOS arm64  : https://github.com/Last-emo-boy/rikune/releases/latest/download/rikune-macos-arm64
#   Windows x64  : https://github.com/Last-emo-boy/rikune/releases/latest/download/rikune-windows-x86_64.exe
```

<details>
<summary><strong>方式 C：Docker 隔离运行（内置 Rizin 0.9.1 + UPX 5.3.1，适合分析不可信恶意样本）</strong></summary>

```bash
docker pull ghcr.io/last-emo-boy/rikune:latest
docker run --rm ghcr.io/last-emo-boy/rikune:latest status
```

</details>

<details>
<summary><strong>方式 D：源码安装（开发模式）</strong></summary>

```bash
git clone https://github.com/Last-emo-boy/rikune.git
cd rikune
uv sync --python 3.12 --extra dev
uv run rikune status
```

</details>

> **可选外部后端**：Rikune 内置 `fast` 后端与 Unicorn 引擎，装完即用。如需 `.rzdb` 缓存完整调用图可额外装 [`rizin`](https://rizin.re/)（`brew install rizin`）；如需 Ghidra C 反编译可配置 `GHIDRA_HOME`，或通过 [`bridges/`](./bridges/README.md) 连接活着的 IDA / Ghidra / Frida。

---

### 2. 作为 MCP Server 接入 AI Agent

在 **VS Code Copilot**、**Claude Code**、**Claude Desktop** 或 **Cursor** 的 MCP 配置中加入：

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

*(若已通过 `uv tool install rikune` 或单文件二进制安装，可将 `"command"` 直接写为 `"rikune"`，`"args"` 为 `["mcp", "--transport", "stdio"]`。)*

推荐配合 [`SKILL.md`](./SKILL.md) 引导 Agent 自动执行 **「静态分诊 → 锚点切片 → 伪代码提升/反编译 → 仿真/求解实证 → 活注解回注 → 导出」** 闭环。

---

### 3. 常用 CLI 速查

所有命令均支持 `--json` 输出结构化数据：

```bash
# 静态分诊与取证（PE/ELF/Mach-O/WASM/.NET/APK/固件、C++ RTTI、明文及 XOR 混淆加密常量）
rikune triage ./target.bin --json
rikune strings ./target.bin --section .rdata --exclude-exec -q "token"
rikune mem ./target.bin 0x14001f000 64 -f u64
rikune search-bytes ./target.bin "65 48 8b ?? 25 60 00 00 00"
rikune data-xrefs ./target.bin 0x140067760 --range 0x100
rikune carve ./firmware_or_dropper.bin --derive

# 代码导航、CFG 伪代码提升与字节级 Diff（超大 Go/PE 推荐 --backend fast --exclude-stdlib）
rikune functions ./target.bin --backend fast --exclude-stdlib --regex -q "Auth|Check|Sign"
rikune slice ./target.bin --api-anchor suspicious --crypto-anchors --json
rikune xrefs ./target.bin sym.imp.execl
rikune decompile ./target.bin 0x1ea48 --lift
rikune disasm ./target.bin 0x140001bb0 -n 40
rikune diff ./v1.bin ./v2.bin --json

# 实证闭环：Unicorn 仿真、SMC/OEP 脱壳、批量解密、API Hash、标准密码与 Z3
rikune emulate ./target.exe 0x1400bc000 --stop-on-smc --smc-cross-section --derive-image unpacked.exe
rikune emulate ./target.elf 0x2220 --arg buf:16 --arg 16 --read-mem key:@arg0:16 --json
rikune trace ./target.exe 0x140001f00 --bp 0x140001f80 --regs all --json
rikune batch-decrypt ./target.exe decrypt_str --json
rikune api-hash ./target.exe --scan-fn 0x140509000 --json
rikune crypto decrypt --alg aes-cbc --key <hex> --iv <hex> --data <hex> --json
rikune solve-z3 -v x -b 32 -a "(= (bvxor x #x5a5a5a5a) #x13371337)" --json

# 移动 App（APK/DEX/.NET）、前端 JS 反混淆与网络协议抓包
rikune managed ./app.apk --action manifest --json
rikune managed ./classes.dex --action disasm_method --target decrypt --json
rikune managed ./app.apk --action extract_native --derive --json
rikune js-deobf ./bundle.min.js --derive --json
rikune protocol ./capture.pcapng --mode auto --json

# 无损补丁、活标注、血缘树与双向导出
rikune patch ./target.exe 0x140001234 --kind invert_branch --filename patched.exe
rikune annotate ./target.exe 0x140002290 --kind rename --value init_vm_table --verified
rikune export ./target.exe --format ida -o apply_symbols.py   # ida | ghidra | rizin | markdown | json
```

---

## 工具清单（48 个可执行原语）

全部 48 个 MCP 工具均为真实可执行原语（零空壳），并配套 **3 个 MCP Prompts**（`triage-binary`、`decrypt-and-verify`、`diff-security-patch`）与 **3 个只读 MCP Resources**（`rikune://status`、`rikune://samples`、`rikune://sample/{sha256}/report.md`）。

<details>
<summary><strong>点击展开完整 48 个原语矩阵</strong></summary>

| 分组 | 工具 |
| :--- | :--- |
| **工作区与血缘 (6)** | `engine_status`, `sample_open`, `sample_list`, `sample_derive`, `sample_lineage`, `unpack_sample` |
| **静态、Win/macOS、打包体、移动、WASM、JS、协议与报告 (17)** | `static_triage`, `strings_search`, `memory_read`, `bytes_search`, `data_xrefs`, `carve_payloads`, `binary_patch`, `yara_scan`, `disassemble_bytes`, `win_inspect`, `macho_inspect`, `bundle_inspect`, `managed_inspect`, `js_deobfuscate`, `protocol_inspect`, `wasm_inspect`, `audit_report` |
| **代码、图、结构体、OLLVM 去混淆、项目联动与审计 (12)** | `functions_list`, `call_graph_slice`, `function_decompile`, `function_xrefs`, `function_cfg`, `deobf_cfg`, `recover_types`, `link_project`, `taint_audit`, `binary_diff`, `annotate_symbol`, `export_annotations` |
| **实证、VM 切片、JNI、微模糊与密码学 (10)** | `emulate_function`, `emulate_trace`, `slice_trace`, `emulate_batch_decrypt`, `emulate_jni`, `microfuzz_function`, `resolve_api_hashes`, `solve_symbolic`, `solve_z3`, `crypto_transform` |
| **发现与异步 (3)** | `tool_search`, `job_manage`, `artifact_read` |

</details>

---

## 可选 IDE & 运行时桥接（IDA Pro · Ghidra · Frida）

所有桥接脚本均位于 [`bridges/`](./bridges/README.md)，核心包零强制依赖：

- **IDA Pro / Ghidra GUI**：在 IDE 中运行 `bridges/ida_rikune_bridge.py` 或 `bridges/ghidra_rikune_bridge.py`，设置 `RIKUNE_BRIDGE_URL="http://127.0.0.1:18765"`，通过 `--backend bridge` 读取实时伪代码，并用 `rikune export <sample> --push-bridge` 将 `[VERIFIED]` 标注一键推回 GUI。
- **Frida 运行时桥**：通过 `bridges/frida_rikune_bridge.py` 捕获真机/进程运行时入参、返回值与明文缓冲区，直接同步进 Rikune 活标注体系。

---

## 开发与测试

```bash
uv run ruff check src tests benchmarks bridges
uv run mypy src
uv run pytest -v
```

详见 [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)、[`CHANGELOG.md`](./CHANGELOG.md) 与 [`SECURITY.md`](./SECURITY.md)。采用 [MIT](./LICENSE) 协议开源。
