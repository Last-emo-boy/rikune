<div align="center">

# ⚡ Rikune

### 通用跨平台逆向工程与二进制分析引擎（CLI · MCP Server · 桥接生态）

*软件业务逻辑 · 移动与苹果生态（Android / iOS / macOS）· WebAssembly 与前端 JS · 桌面应用打包体 · 网络协议与固件 · 安全补丁审计 · 恶意样本取证——全流程可实证、零外部运行时开箱即用。*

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
  <a href="#工具清单51-个可执行原语--微内核插件">
    <img src="https://img.shields.io/badge/MCP%20%26%20CLI-51%20%E4%B8%AA%E5%8E%9F%E8%AF%AD-8b5cf6" alt="51 Primitives" />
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

**Rikune 不只是恶意样本分析工具，也不只是一个 MCP 壳子**——它是一个**面向 Windows / Linux / macOS 的通用逆向工程与二进制分析引擎**，同时以 3 种形态开箱即用：

| 使用方式 | 适用场景 | 怎么用 |
| :--- | :--- | :--- |
| **🖥️ 独立 CLI 工具** | 逆向工程师、安全审计、自动化流水线 | 直接敲 `rikune triage`、`rikune decompile --lift --deobf`、`rikune types`、`rikune macho-meta`、`rikune bundle`、`rikune wasm`、`rikune diff --audit`（全部支持 `--json`） |
| **🤖 MCP Server** | 接入 Claude Code / VS Code Copilot / Cursor | 运行 `rikune mcp --transport stdio`，给 AI Agent 暴露 **51 个真实可执行逆向原语** + 微内核 `plugin_manage` + `static_triage` 动态路由 + Prompts + Resources |
| **🔌 IDE & 运行时桥接** | 与活着的 IDA Pro / Ghidra / Frida 配合 | 从 IDA/Ghidra 读取实时反编译，在 Rikune 中完成仿真/求解实证后把 `[VERIFIED]` 符号、C 结构体与运行时捕获值一键写回 |

### 覆盖 6 大真实逆向与安全工程场景（零虚拟环境 · 零强制 Node/JDK/Docker）

| 场景 | Rikune 开箱即用解决什么问题 |
| :--- | :--- |
| **⚙️ 软件与业务逻辑逆向** | 原生 PE/ELF/Mach-O、50 MB+ Go/Rust/C++ RTTI 秒级索引（`--backend fast`）、**跨函数 C `struct` 自动恢复**（`rikune types`）、CFG 伪代码提升（`--lift`）与 **OLLVM CFF/MBA 去混淆**（`--deobf`） |
| **📱 移动 App 与苹果生态** | **Android** APK/AXML/DEX 反汇编 + 离线 **`JNIEnv*`/`JavaVM*` ARM64/x64 仿真**（`rikune jni`）；**macOS/iOS** 纯 Python 64-bit Mach-O/Fat **Objective-C 2.0、Swift 5+ 与 Entitlements 签名解析**（`rikune macho-meta`）；**.NET CIL**、**Flutter Dart AOT**、**React Native Hermes** |
| **🌐 Web、前端与桌面应用打包体** | 纯 Python **WebAssembly 1.0** 反汇编 + 离线栈机解释器（`rikune wasm`）；零 Node 安全 **JS 反混淆**（代理折叠、switch-while 去平坦化、业务 API 提取）；**Electron ASAR** 与 **PyInstaller** 拆包（`rikune bundle`） |
| **📡 网络协议与嵌入式固件** | 无 Schema **Protobuf**、TLV 帧与 **PCAP/PCAPNG** 抓包解析（`rikune protocol`）；**SquashFS / U-Boot uImage / FDT / CPIO** 固件透视与雕刻；**ARM32 / MIPS32 / RISC-V** 反汇编与仿真 |
| **🛡️ 安全审计与补丁审查** | **整包语义补丁风险排序**（`rikune diff --audit`）、**多组件跨文件联动**（`rikune link-project`）、静态 Source-to-Sink **数据流与修复建议审计**（`rikune taint-audit`）、覆盖率引导 **Unicorn 微模糊**、单文件 **HTML/Markdown 证据链报告**（`rikune report`） |
| **🔍 威胁取证、AI 供应链与内核字节码** | Win32/Win64 PEB 与 API Hash、Linux 内联 `syscall`、**SMC/OEP 脱壳**、**VM 轨迹切片**；零执行只读 **AI 模型审计**（PyTorch/Pickle、Safetensors、GGUF 模板注入、ONNX）；**Linux eBPF/BTF、LLVM Bitcode 与 CUDA Fatbin/PTX**；以及 **微内核插件系统**（`~/.rikune/plugins/*.py` 与 `entry_points`） |

---

## 核心架构

```mermaid
flowchart LR
    A[只读样本仓库<br/>SHA-256 与派生血缘] --> B[跨平台静态与打包体解析<br/>PE/ELF/Mach-O ObjC+Swift · C++ RTTI<br/>APK/DEX/.NET · WASM · JS · ASAR/PyInstaller/Hermes/Flutter<br/>Protobuf/PCAP · 固件 · 智能下一步路由]
    B --> C[导航、提升、类型与审计<br/>内置 Fast 引擎 · Rizin · Ghidra · IDE 桥<br/>CFG Lifter v2 · OLLVM 去混淆 · C 结构体恢复<br/>整包补丁审计 · 多组件联动 · 静态污点审计]
    C --> D[确定性实证闭环<br/>Unicorn x86/x64/ARM64/ARM32/MIPS32/RISC-V<br/>Win32/64 PEB · Android JNI · macOS ObjC · VM 轨迹切片<br/>覆盖率微模糊 · WASM 栈机 · 标准密码 · Z3]
    D --> E[活注解回注与证据交付<br/>已验证改名 · C 结构体 · 解码值<br/>IDA · Ghidra · Rizin · HTML/MD 报告 · 自检 YARA]
    E --> C
```

### 核心能力一览

- **🔬 确定性实证闭环**：将真实 PE / ELF / Mach-O 内存段映射到 **Unicorn**（x86 / x86_64 / ARM64 / ARM32 / MIPS32 大小端 / RISC-V 32/64），内置 Win32/Win64 PEB/WinINet/Crypt32 Stubs、跨架构 Linux `syscall`、离线 **Android `JNIEnv*`/`JavaVM*`** 与 **macOS `objc_msgSend`** Stubs、**VM 轨迹切片归约**、**SMC/OEP 自动脱壳 + IAT 持久化**、覆盖率引导 **微模糊**、离线 **WASM 1.0** 解释器、标准密码加解密（`AES`/`SM4`/`ChaCha20`/`RC4`/`XTEA`/`TEA`/`RC5`/`XOR`）以及可选 **Z3 / angr**。
- **🧠 零依赖提升、结构体恢复与去混淆**：内置零外部进程的 **`FastNativeBackend`**（`--backend fast`）可在 1–2 秒内索引 50 MB+ Go/PE64 大程序并支持 `--exclude-stdlib`；**CFG Lifter v2**（`--lift`）+ **OLLVM CFF/不透明谓词/MBA 去混淆**（`--deobf`）；**跨函数 C `struct` 自动恢复**（`rikune types`）导出可编译 C 头文件与 IDA 脚本；以及 **C++ RTTI / 虚表**恢复。
- **📱 移动、苹果生态、桌面打包体与前端全栈覆盖（纯 Python）**：
  - **macOS & iOS（`rikune macho-meta`）**：Universal Fat + arm64e/dyld4 chained fixups、Objective-C 2.0 类/方法/IMP/CFString、Swift 5+ 类型/反修饰与 `LC_CODE_SIGNATURE` Entitlements。
  - **Android & .NET（`rikune managed` / `rikune jni`）**：二进制 AXML 清单解码、Dalvik DEX 反汇编、离线 JNI 仿真与 `RegisterNatives` 捕获，以及 .NET CIL 反汇编。
  - **桌面打包体、WASM 与 JS（`rikune bundle` / `rikune wasm` / `rikune js-deobf`）**：PyInstaller（`MEI`/`.pyc`）、Electron ASAR、Hermes `.hbc`、Flutter Dart AOT、WebAssembly 1.0 反汇编与执行、零 Node 安全 JS 反混淆。
- **🛡️ 多组件联动、安全审计与证据链交付**：自动串联多二进制项目（`APK↔JNI`、`ASAR/JS↔WASM`、原生 `import↔export`），支持**整包语义补丁审计**（`rikune diff --audit`）与静态**数据流审计**（`rikune taint-audit`），通过 `static_triage` `recommended_next_steps` 精准路由，并一键导出防 XSS 单文件 **HTML/Markdown 审计报告**与 **`yara-x` 自检通过的 YARA 规则**（`rikune report`）。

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

# 代码导航、伪代码提升、OLLVM 去混淆、结构体恢复与整包补丁审计
rikune functions ./target.bin --backend fast --exclude-stdlib --regex -q "Auth|Check|Sign"
rikune slice ./target.bin --api-anchor suspicious --crypto-anchors --json
rikune decompile ./target.bin 0x1ea48 --lift --deobf
rikune deobf-cfg ./obfuscated.bin check_license --json
rikune types ./target.bin --target parse_session --backend fast
rikune diff ./v1.bin ./v2.bin --audit --json
rikune taint-audit ./target.bin --backend fast --json

# 跨平台深度分析：Windows PE、macOS/iOS Mach-O、应用打包体、WASM 与多组件联动
rikune win-inspect ./sample.exe --derive-overlay --json
rikune macho-meta /Applications/MyApp.app/Contents/MacOS/MyApp --json
rikune bundle ./app.asar --query auth.js --derive --json
rikune wasm ./module.wasm check_token --action emulate --arg 42 --json
rikune link-project ./app.apk ./libnative.so --json

# 实证闭环：Unicorn 仿真、VM 轨迹切片、Android JNI、微模糊、标准密码与 Z3
rikune emulate ./target.elf 0x2220 --arg buf:16 --arg 16 --read-mem key:@arg0:16 --json
rikune trace-slice ./target.bin vm_dispatch --reg rax --arg 0x10 --json
rikune jni ./libnative.so Java_com_app_Auth_sign --arg "payload" --json
rikune fuzz ./target.bin parse_packet --iters 500 --printable --json
rikune batch-decrypt ./target.exe decrypt_str --json
rikune crypto decrypt --alg aes-cbc --key <hex> --iv <hex> --data <hex> --json
rikune solve-z3 -v x -b 32 -a "(= (bvxor x #x5a5a5a5a) #x13371337)" --json

# 移动 App（APK/DEX/.NET）、前端 JS、网络协议与证据链报告
rikune managed ./app.apk --action manifest --json
rikune js-deobf ./bundle.min.js --derive --json
rikune protocol ./capture.pcapng --mode auto --json
rikune report ./target.bin --fmt html -o audit_report.html     # markdown | html | sarif | stix | <exporter_plugin>
rikune plugins doctor --json                                    # list | doctor | enable | disable | inspect | run | scaffold
rikune plugins scaffold -k rule_yaml -p my_proto -o ~/.rikune/plugins/my_proto.yaml
rikune export ./target.exe --format ida -o apply_symbols.py     # ida | ghidra | rizin | markdown | json
```

---

## 工具清单（51 个可执行原语 + 微内核插件）

全部 51 个 MCP 工具均为真实可执行原语（零空壳），并配套 **3 个 MCP Prompts**（`triage-binary`、`decrypt-and-verify`、`diff-security-patch`）、**3 个只读 MCP Resources**（`rikune://status`、`rikune://samples`、`rikune://sample/{sha256}/report.md`）与 **微内核插件注册中心**（`~/.rikune/plugins/*.py` 与 `rikune.plugins` entry points），新增自定义格式/后端/Stub 无需继续膨胀核心工具表。

<details>
<summary><strong>点击展开完整 51 个原语矩阵</strong></summary>

| 分组 | 工具 |
| :--- | :--- |
| **工作区与血缘 (6)** | `engine_status`, `sample_open`, `sample_list`, `sample_derive`, `sample_lineage`, `unpack_sample` |
| **静态、Win/macOS、打包体、AI、内核/GPU、移动、WASM、JS、协议与报告 (19)** | `static_triage`, `strings_search`, `memory_read`, `bytes_search`, `data_xrefs`, `carve_payloads`, `binary_patch`, `yara_scan`, `disassemble_bytes`, `win_inspect`, `macho_inspect`, `bundle_inspect`, `ai_inspect`, `kernel_ir_inspect`, `managed_inspect`, `js_deobfuscate`, `protocol_inspect`, `wasm_inspect`, `audit_report` |
| **代码、图、结构体、OLLVM 去混淆、项目联动与审计 (12)** | `functions_list`, `call_graph_slice`, `function_decompile`, `function_xrefs`, `function_cfg`, `deobf_cfg`, `recover_types`, `link_project`, `taint_audit`, `binary_diff`, `annotate_symbol`, `export_annotations` |
| **实证、VM 切片、JNI、微模糊与密码学 (10)** | `emulate_function`, `emulate_trace`, `slice_trace`, `emulate_batch_decrypt`, `emulate_jni`, `microfuzz_function`, `resolve_api_hashes`, `solve_symbolic`, `solve_z3`, `crypto_transform` |
| **微内核插件、发现与异步 (4)** | `plugin_manage`, `tool_search`, `job_manage`, `artifact_read` |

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
