<div align="center">

# ⚡ Rikune

### 面向 AI Agent 与逆向分析师的「可验证逆向工程核心引擎」

*别再让 AI 凭空猜测二进制逻辑 —— 切片、反编译、微仿真、约束求解，一切结论皆可实证。*

<p>
  <a href="https://github.com/Last-emo-boy/rikune/actions/workflows/ci.yml">
    <img src="https://github.com/Last-emo-boy/rikune/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" />
  </a>
  <a href="https://github.com/Last-emo-boy/rikune/releases/latest">
    <img src="https://img.shields.io/github/v/release/Last-emo-boy/rikune?color=0ea5e9&label=release" alt="Latest Release" />
  </a>
  <a href="./pyproject.toml">
    <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776ab" alt="Python 3.11+" />
  </a>
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-22c55e" alt="License MIT" />
  </a>
  <a href="#mcp-工具矩阵36-个真实可执行原语">
    <img src="https://img.shields.io/badge/MCP%20Tools-36%20%E4%B8%AA%E7%9C%9F%E5%AE%9E%E5%8E%9F%E8%AF%AD-8b5cf6" alt="36 MCP Tools" />
  </a>
  <a href="#实测-benchmark1010-通过">
    <img src="https://img.shields.io/badge/Benchmarks-10%2F10%20Passing-10b981" alt="10/10 Benchmarks" />
  </a>
</p>

<p>
  <a href="./README.md">English</a> · <strong>简体中文</strong> ·
  <a href="./docs/ARCHITECTURE.md">架构文档</a> ·
  <a href="./SKILL.md">Agent 技能指南</a> ·
  <a href="./bridges/README.md">IDA / Ghidra 实时桥接</a> ·
  <a href="./CHANGELOG.md">更新日志</a>
</p>

</div>

---

> **v2.0+ 已正式成为 `main` 主线！** 旧版 v1 TypeScript/Node 架构已归档至 [`deprecated`](https://github.com/Last-emo-boy/rikune/tree/deprecated) 分支（并永久保留 [`v1-legacy`](https://github.com/Last-emo-boy/rikune/releases/tag/v1-legacy) tag）。

## 为什么做 Rikune v2？

市面上的单工具 MCP 桥（`ida-mcp`、Binary Ninja MCP、`GhidraMCP`、`r2mcp`）本质上是静态 GUI 数据库的远程遥控器——遇到加壳、混淆、加密与 VM 时，AI 依然只能靠脑补猜结论。

**Rikune v2** 是一次从零出发的原生 Python 彻底重写，核心围绕 **「确定性实证闭环」** 构建：

```mermaid
flowchart LR
    A[样本只读入库<br/>SHA-256 仓库] --> B[静态分诊与取证<br/>PE/ELF/Mach-O/WASM/.NET/APK<br/>密码学指纹 · Go/Rust · Data Xrefs]
    B --> C[Token 经济学图切片<br/>Entry ↔ API/字符串/加密锚点<br/>Rizin .rzdb 缓存 · Ghidra · IDE 桥]
    C --> D[可验证执行闭环<br/>Unicorn Ring-3 PEB/BCrypt/Stubs<br/>SMC/OEP 脱壳 · 批量解密 · API Hash · Z3]
    D --> E[活符号回注与派生血缘<br/>已验证改名 · 类型 · 解码值<br/>父子载荷血缘树]
    E --> C
    E --> F[双向导出与同步<br/>IDA · Ghidra · Rizin<br/>Markdown · JSON · 活 GUI 回写]
```

### 五大核心护城河

| 支柱 | Rikune v2 的实战能力 |
| :--- | :--- |
| **🔬 实证优先闭环** | 将真实 PE / ELF / Mach-O 内存段映射到 **Unicorn**：内置 Win64 Ring-3 GDT（`CS=0x33`/`SS=0x2B`）、TLS、`KUSER_SHARED_DATA`、合成 `ntdll`/`kernel32`/`bcrypt` PE 导出表（含真 Win10 syscall 序言与 Python SHA-256/HMAC）、非侵入式 `hook_returns`/`hook_skips`，以及 **SMC/OEP 一键脱壳 + 自动持久化动态重建 IAT 标注**。 |
| **🧠 Token 经济学图导航** | 拒绝盲倒数千个函数。按信号打分，从字符串、MSVC 直接 IAT 或密码学常量锚点（`AES`/`RC5`/`ChaCha20`/`SHA256`/`CRC32`/`SM4`/`TEA`）反推最短 **Entry → Sink** 子图；大输出自动溢出落盘分页读取。 |
| **🔁 活注解回注 & 商业 IDE 共生** | 已验证的重命名、C 函数原型/结构体（`type`）、注释与解码值自动叠加进后续每次反编译；一键防注入导出 **IDA Python / Ghidra / Rizin / Markdown / JSON**，或通过伴生脚本直接实时写回活着的 **IDA Pro / Ghidra GUI**。 |
| **🌳 非破坏性血缘树** | 支持 UPX 真实脱壳、Unicorn 脏段镜像重建（`--derive-image`）、内嵌载荷与脚本 Base85/Base64+Gzip 雕刻（`carve --derive`）、`nop`/`invert_branch` 无损补丁，全部自动记录父子血缘。 |
| **🛡️ 原生跨平台与安全护栏** | 纯 Python + `uv`，原生运行于 **macOS（Apple Silicon / Intel）**、**Linux** 与 **Windows**；内置不可信二进制 **Prompt Injection 检测护栏**；提供可选容器用于隔离分析真实恶意样本。 |

---

## v1（`deprecated`）vs v2（`main`）

| 维度 | 旧版 v1（`deprecated` / `v1-legacy`） | 新版 v2（`main`） |
| :--- | :--- | :--- |
| **代码与架构** | ~435k LOC TypeScript + 7.7k 行 Python Worker + 117 插件 | 清晰模块化的纯 Python 引擎（`uv`），零跨语言 IPC 胶水 |
| **工具面** | ~355 工具（含大量 `plan-only` 空壳）+ 4 套元发现套娃 | **32 个真实可执行原语** + 轻量 `tool_search` + 3 Prompts + 3 Resources |
| **持久化** | 24 张 SQLite 表 + 复杂租约锁 | **5 张干净表**（含持久 `backend_cache`）+ `.rzdb` 项目缓存 |
| **平台支持** | 强绑 Linux 内核与 `linux/amd64` Docker | **原生 macOS (arm64/x64) / Linux / Windows** + 可选 Docker |
| **分发体量** | 重型 Node + Python + 21 个插件 Dockerfile | **216 KB 纯 Python wheel** + 单一 `ghcr.io` 核心镜像 |

---

## 快速开始

### 1. 安装（零虚拟环境、开箱即用）

```bash
# 方式 A：单文件独立可执行程序（零 Python / 零虚拟环境，下载直接运行！）
#   Linux x86_64 : https://github.com/Last-emo-boy/rikune/releases/download/v2.3.2/rikune-linux-x86_64
#   macOS arm64  : https://github.com/Last-emo-boy/rikune/releases/download/v2.3.2/rikune-macos-arm64
#   Windows x64  : https://github.com/Last-emo-boy/rikune/releases/download/v2.3.2/rikune-windows-x86_64.exe

# 方式 B：通过 uv tool 一键全局安装（无需手动建 venv，Python 3.11–3.13）
uv tool install --python 3.12 \
  https://github.com/Last-emo-boy/rikune/releases/download/v2.3.2/rikune-2.3.2-py3-none-any.whl

# 可选：顺带安装 Z3 位向量约束求解支持
uv tool install --python 3.12 --with z3-solver \
  https://github.com/Last-emo-boy/rikune/releases/download/v2.3.2/rikune-2.3.2-py3-none-any.whl

# 检查内置 fast 后端、rizin / ghidra / bridge 与验证引擎状态
rikune status
```

<details>
<summary><strong>方式 B：Docker 隔离运行（内置 Rizin 0.9.1 + UPX 5.3.1，推荐分析真实恶意样本）</strong></summary>

```bash
docker pull ghcr.io/last-emo-boy/rikune:2.3.2
docker run --rm ghcr.io/last-emo-boy/rikune:2.3.2 status
```

</details>

<details>
<summary><strong>方式 C：源码安装（开发模式）</strong></summary>

```bash
git clone https://github.com/Last-emo-boy/rikune.git
cd rikune
uv sync --python 3.12 --extra dev
uv run rikune status
```

</details>

> **推荐安装后端**：安装 [`rizin`](https://rizin.re/)（macOS 可执行 `brew install rizin`）以获得 `.rzdb` 缓存加速的函数列表与反汇编；如需高质量伪代码，可配置 `GHIDRA_HOME` 或连接活着的 IDA/Ghidra GUI 桥接。

---

### 2. 接入 AI Agent（MCP 模式）

在 **VS Code Copilot**、**Claude Code**、**Claude Desktop** 或 **Cursor** 的 MCP 配置中加入：

```json
{
  "mcpServers": {
    "rikune": {
      "command": "rikune",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

强烈建议把 [`SKILL.md`](./SKILL.md) 放入你的 Agent Skills 目录，让 AI 自动按 **「静态分诊 → 锚点切片 → 反编译 → 微仿真/求解实证 → 活注解回注 → 导出」** 的标准流程工作。

---

### 3. 常用 CLI 命令

所有命令均支持 `--json` 输出结构化数据：

```bash
# 导入与精简静态分诊（PE/ELF/Mach-O/WASM/.NET/APK、加密常量指纹、Go/Rust 符号）
rikune open ./target.exe
rikune triage ./target.exe --json

# 静态取证：按节区查字符串、按 VA 读内存表、通配符搜字节、数据交叉引用、载荷雕刻
rikune strings ./target.exe --section .rdata --exclude-exec -q "flag"
rikune mem ./target.exe 0x14001f000 --length 64 --format u64   # hexdump|hex|u32|u64|i8|i16|i32|f32|f64|ascii|utf16
rikune search-bytes ./target.exe "65 48 8b ?? 25 60 00 00 00"
rikune data-xrefs ./target.exe 0x140067760 --range 0x100
rikune carve ./dropper.py --derive

# 代码导航：函数排名（融合 .pdata/WASM/Go/Rust）、锚点切片、智能 RIP 反汇编、字节级 Diff
rikune functions ./target.exe
rikune slice ./target.exe --api-anchor suspicious --crypto-anchors --json
rikune decompile ./target.exe main
rikune disasm ./target.exe 0x140001bb0 --count 40
rikune diff ./v1.bin ./v2.bin --json

# 实证闭环：跨段 SMC/OEP 一键脱壳并自动持久化 IAT、断点/VM 追踪、批量解密、API Hash、Z3
rikune emulate ./target.exe 0x1400bc000 --stop-on-smc --smc-cross-section --derive-image unpacked.exe --max-insns 20000000
rikune emulate ./target.exe 0x140001f00 --pre-call 0x140002290 --hook-ret 0x140001bb0=0 --read-mem out:@rdx:64 --json
rikune trace ./target.exe 0x140001f00 --bp 0x140001f80 --regs all --json
rikune batch-decrypt ./target.exe emit_encoded --json
rikune api-hash ./target.exe --scan-fn 0x140509000 --json
rikune solve-z3 -v x -b 32 -a "(= (bvxor x #x5a5a5a5a) #x13371337)" --json

# 无损补丁、活标注、血缘树与双向导出
rikune patch ./target.exe 0x140001234 --kind invert_branch --filename patched.exe
rikune lineage ./target.exe
rikune annotate ./target.exe 0x140002290 --kind rename --value init_vm_table --verified
rikune export ./target.exe --format ida -o apply_symbols.py   # ida | ghidra | rizin | markdown | json
```

---

## MCP 工具矩阵（36 个真实可执行原语）

全部 36 个工具均为真实可执行原语（零空壳、零隐藏套娃代理），并配套 **3 个原生 MCP Prompts**（`triage-binary`、`decrypt-and-verify`、`diff-security-patch`）与 **3 个只读 MCP Resources**（`rikune://status`、`rikune://samples`、`rikune://sample/{sha256}/report.md`）。

<details>
<summary><strong>点击展开完整 36 个 MCP 工具清单</strong></summary>

| 分组 | 工具 |
| :--- | :--- |
| **工作区与血缘 (6)** | `engine_status`, `sample_open`, `sample_list`, `sample_derive`, `sample_lineage`, `unpack_sample` |
| **静态、业务、移动、JS 与协议 (12)** | `static_triage`, `strings_search`, `memory_read`, `bytes_search`, `data_xrefs`, `carve_payloads`, `binary_patch`, `yara_scan`, `disassemble_bytes`, `managed_inspect`, `js_deobfuscate`, `protocol_inspect` |
| **代码、图与导出 (8)** | `functions_list`, `call_graph_slice`, `function_decompile`, `function_xrefs`, `function_cfg`, `binary_diff`, `annotate_symbol`, `export_annotations` |
| **实证与密码学引擎 (7)** | `emulate_function`, `emulate_trace`, `emulate_batch_decrypt`, `resolve_api_hashes`, `solve_symbolic`, `solve_z3`, `crypto_transform` |
| **发现与异步 (3)** | `tool_search`, `job_manage`, `artifact_read` |

</details>

---

## 与活着的 IDA Pro / Ghidra GUI 双向联动

把商业反编译器的眼睛与 Rikune 的 Unicorn/Z3 实证引擎合二为一：

1. 在 IDA Pro 中运行 [`bridges/ida_rikune_bridge.py`](./bridges/ida_rikune_bridge.py)（或 Ghidra 中运行 [`bridges/ghidra_rikune_bridge.py`](./bridges/ghidra_rikune_bridge.py)）。
2. 设置环境变量：`export RIKUNE_BRIDGE_URL="http://127.0.0.1:18765"`。
3. 使用 `--backend bridge` 读取实时伪代码，经 Unicorn 实证后执行 `rikune export <sample> --push-bridge` 把 `[VERIFIED]` 函数名、类型与解码值实时推回 GUI。详见 [`bridges/README.md`](./bridges/README.md)。

---

## 真实 CrackMe & 2026 四大公开逆向 Benchmark 实战淬火

Rikune v2 已在 **8 个 `crackmes.one` 高难度样本**与 **4 个 2026 公开逆向 Benchmark** 上反复实测打磨：

- **四大公开 Benchmark 实战（`AgentRE-Bench`、`CREBench`、`BinaryAudit`、`BIOPSY-Bench`）**：
  - **CREBench（`constxor` + PRNG/分片密钥）**：静态自动检出双份 XOR 掩码的 AES/SM4 S-Box 与 `.text` 内联 ChaCha20 魔数，配合 Unicorn `@arg0` 读出密钥并 100% 字节级精准解出并验证 Flag（`AES-128-CBC`、`SM4-CBC`）。
  - **BinaryAudit（400 KB stripped `dnsmasq` 真实大程序）**：`rikune xrefs` / `slice --api-anchor execl` 不到 1 秒精准锁定隐藏在 `dhcp_reply`（`0x2e0d0`）的混淆后门，且在干净阴性对照上保持 **0 误报**。
  - **AgentRE-Bench（V3.1 Stripped PE32+）**：在 Levels 15/16/18/19/22 上实现 **100% 密钥提取命中**（RC4、XOR、自定义 AES S-Box、PEB/Hell's Gate/Reflective DLL/Code Cave）。
  - **BIOPSY-Bench（嵌入式路由器固件）**：直接从 7–14 MB 真实固件中雕刻 `SquashFS`、CRC 校验 `U-Boot uImage`、`FDT`、`CPIO` 与 `XZ` 分区。
- **高难度 `crackmes.one` 实战（8/8 打穿）**：
  - **多层加密 VM 与密码学**：159 KB MSVC PE64 双层嵌套加密 VM + 异常椭圆曲线 Schnorr（`ouroboros.exe`），以及 **4.8 MB Aegis v1.44 保护壳**（97 个虚拟化函数，13 秒全脱 11 个加密段，Unicorn 实跑 **9,762 万条指令**正反验证通过）。
  - **自定义 PEB 加密壳 + 量化神经网络**：774 KB 自定义反调试 PEB 壳 + 4,096 神经元 QNN（`NNcrackme-t.exe`）—— **1 条 `--stop-on-smc --derive-image` 自动脱壳直达 OEP 并自动持久化 134 条动态重建 `imp_*` IAT 标注**。
  - **5.25 MB 多引擎 XYVM 巨兽**：`.rzdb` 缓存 8.2× 提速、`0.58s` 全自动解出 13/13 `.xyvm1` ROR13 与 UTF-16LE DLL 哈希、纯 CLI 零补丁穿过 Ring-3 PEB/TLS/`bcrypt.dll` SHA-256 & HMAC 并恢复真 OEP。
  - **混合 WebAssembly / JS / Python 混淆脚本**：纯 Python WASM 1.0 解析 + Z3 MBA 求解（`syferit-defender`、`syfer-drift`），以及 `carve --derive` 一键从 5.33 MB 混淆 Python 外壳静默剥出 5.43 MB 二阶段脚本。

---

## 实测 Benchmark（10/10 通过）

在 Apple Silicon（macOS ARM64、Python 3.12、Rizin 0.9、Unicorn 2.1.4）实测（**352 个单测/E2E** + **10/10 基准总计 ~2.0s**）：

| 基准用例 | 结果 | 耗时 | 约 Token | 验证内容 |
| :--- | :---: | ---: | ---: | :--- |
| `crackme_full_loop` | PASS | ~300 ms | ~2,906 | 3 处隐藏消息全自动批量解密 + `validate_candidate` 正反实证 + 报告导出 |
| `xor_batch_string_decrypt` | PASS | ~105 ms | ~310 | 3 处加密 IOC 全自动调用点还原 + IDAPython 导出 |
| `stage2_emulate_to_derive_lineage` | PASS | ~115 ms | ~231 | Unicorn 解密 26B 二阶段 ELF 并自动派生接入血缘树 |
| `patch_binary_diff` | PASS | ~170 ms | ~205 | 字节级 Diff 精准定位新增 `validate_bounds` 与修改函数 |
| `api_hash_static_and_unicorn` | PASS | ~100 ms | ~213 | 静态 ROR13（`VirtualAlloc`/`LoadLibraryA`）+ Unicorn 动态反查自定义哈希（`GetProcAddress`） |
| `crypto_anchor_aes_slice` | PASS | ~800 ms | ~1,744 | AES S-Box 常量锚点直达 `entry0 -> encrypt_block -> aes_sub_byte`（0 诱饵） |
| `win64_peb_dynamic_api_chain` | PASS | ~2 ms | ~349 | `gs:[0x60]` PEB + `LoadLibraryA -> GetProcAddress -> VirtualAlloc` → 写入 `"IREV"` |
| `smc_self_decrypt_oep` | PASS | ~2 ms | ~180 | 自解密 x86_64 Shellcode 自动 OEP 停机并复跑二阶段载荷得 `0x1337` |
| `indirect_trace_and_branch_patch` | PASS | ~6 ms | ~225 | 间接函数表动态追踪（3 目标）+ 非破坏性分支翻转补丁验证 `0 -> 1` |
| `pattern_data_xref_and_carve` | PASS | ~4 ms | ~145 | 通配符字节搜索 + 静态 Data Xref + 内嵌 gzip 雕刻派生入血缘树 |

---

## 开发与测试

```bash
uv run ruff check src tests benchmarks bridges
uv run mypy src
uv run pytest -v
uv run python benchmarks/runner.py
uv run python benchmarks/agent_eval.py --self-test
```

更多架构与迁移细节见 [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)、[`CHANGELOG.md`](./CHANGELOG.md) 与 [`SECURITY.md`](./SECURITY.md)。采用 [MIT](./LICENSE) 协议开源。
