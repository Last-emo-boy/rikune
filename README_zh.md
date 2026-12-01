# Rikune v2

**可验证的 AI 逆向工程核心引擎（Verified Reverse-Engineering Core Engine）** —— 原生跨平台支持 PE / ELF / Mach-O 静态分析（含密码学常量指纹与 Go `.gopclntab` / Rust / C++ 符号恢复）、面向 Token 经济学的调用图切片、多后端反编译（Rizin、Ghidra 与实时 IDA/Ghidra GUI 桥接）、活符号/类型回注、样本派生血缘，以及 Unicorn 微仿真 + `angr`/`Z3` 实证闭环，同时提供 **CLI** 与 **MCP** 双接口。

> [English README](./README.md) · 旧版 v1 TypeScript/Node 平台已封存在 `v1-legacy` git tag。

## 为什么做 Rikune v2？

单工具官方 MCP 桥（IDA MCP、Binary Ninja MCP、GhidraMCP、r2mcp）本质是 GUI 数据库的远程遥控器，而通用 Coding Agent 本身也能用 shell 调基础工具。Rikune v2 专注填补两者之间的空白：

1. **实证优先闭环（不再让 AI 靠猜）**：将真实 PE / ELF / Mach-O 内存段映射到 Unicorn，内置跨 ABI 的 libc / WinAPI Stubs、合成 Windows `TEB`/`PEB`（`gs:[0x60]` / `fs:[0x30]`）、动态 `GetProcAddress` 与自修改代码（SMC / OEP）断点；一键批量解密全部调用点（`emulate_batch_decrypt`）、静态/动态反查 API Hash（`resolve_api_hashes`），并用可选 `angr`/`Z3` + Unicorn 交叉复核验证逻辑。
2. **Token 经济学调用图导航**：不再盲倒上千个函数；按信号打分，从字符串、敏感 API 或检测到的密码学常量（AES / ChaCha20 / SHA256 / CRC32 / SM4 / TEA）反向锚定，只切片出最短 `Entry -> Sink` 子图与精简伪代码。
3. **活符号/类型回注与商业 IDE 双向共生**：已验证的重命名、C 函数原型/结构体、注释与解码值自动叠加到后续反编译中；支持防注入导出至 IDA Python / Ghidra / Rizin / Markdown，也可通过 [`bridges/`](./bridges/README.md) 伴生脚本直接与活着的 IDA Pro / Ghidra GUI 双向实时同步。
4. **样本派生血缘**：支持真实 `upx -d` 脱壳或直接捕获 Unicorn 仿真内存 / OEP 载荷注册为父子派生子样本（`sample_lineage`）。
5. **轻盈原生、内置安全护栏**：纯 Python + `uv`，原生运行在 macOS（Apple Silicon / Intel）、Linux 与 Windows；所有工具均为真实可执行原语（当前 **32 个正交 MCP 工具** + 轻量 `tool_search` + 3 个原生 Prompts + 3 个只读 Resources，零空壳插件），内置不可信二进制 Prompt Injection 检测护栏。

## 快速开始

```bash
# 安装核心引擎（PE/ELF/Mach-O、Capstone、YARA-X、Unicorn、CLI、MCP）
uv sync --extra dev

# 可选：安装 angr + Z3 符号求解扩展
uv sync --extra symbolic

# 查看当前可用后端与引擎状态
uv run rikune status
```

### 常用 CLI 命令

```bash
# 样本导入与静态分诊（含密码学常量指纹与 Go/Rust 识别）
uv run rikune open /path/to/binary
uv run rikune triage /path/to/binary --json

# 按 VA 读取静态数据表/字节码、按节区过滤字符串、RIP 相对智能反汇编
uv run rikune mem /path/to/binary --addr 0x14001f000 --length 64 --format u64
uv run rikune strings /path/to/binary --section .rdata --exclude-exec
uv run rikune disasm /path/to/binary --addr 0x140001bb0 --count 30

# 函数排名（融合 PE64 .pdata、Go pclntab 与 Rust/C++ demangle）、直接 IAT/加密锚点切片与反编译
uv run rikune functions /path/to/binary
uv run rikune slice /path/to/binary --api-anchor suspicious --crypto-anchors --json
uv run rikune decompile /path/to/binary validate_candidate

# Unicorn 微仿真（支持 --pre-call 串联初始化、--read-mem、--end-addr 与 --stop-on-smc）
uv run rikune emulate /path/to/binary 0x140001f00 --pre-call 0x140002290 --read-mem out:0x1400277d0:8 --json
uv run rikune batch-decrypt /path/to/binary emit_encoded --json
uv run rikune api-hash /path/to/binary --scan-fn resolve_imports --json
uv run rikune export /path/to/binary --format ida -o apply_symbols.py
uv run rikune unpack /path/to/packed.exe --json

# 启动薄 MCP Server（支持 stdio / streamable-http）
uv run rikune mcp --transport stdio
```

### MCP 接入配置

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

AI Agent 推荐配合加载 [`SKILL.md`](./SKILL.md) 驱动「静态分诊 → 锚点切片 → 反编译 → 微仿真/求解实证 → 活注解回注 → 导出」工作流。

## 实测 Benchmark（10/10 通过）

在 Apple Silicon（macOS ARM64、Python 3.12、Rizin 0.9、Unicorn 2.1.4）实测：

| 基准用例 | 结果 | 耗时 | 约 Token | 验证内容 |
| :--- | :---: | ---: | ---: | :--- |
| `crackme_full_loop` | PASS | ~288 ms | ~2,859 | 3 处隐藏消息全自动批量解密 + `validate_candidate` 正反实证 + 报告导出 |
| `xor_batch_string_decrypt` | PASS | ~67 ms | ~310 | 3 处加密 IOC 全自动调用点还原 + IDAPython 导出 |
| `stage2_emulate_to_derive_lineage` | PASS | ~64 ms | ~231 | Unicorn 解密 26B 二阶段 ELF 并自动派生接入血缘树 |
| `patch_binary_diff` | PASS | ~133 ms | ~205 | 精准定位新增 `validate_bounds` 与修改后的 `process_packet` |
| `api_hash_static_and_unicorn` | PASS | ~73 ms | ~213 | 静态 ROR13（`VirtualAlloc`/`LoadLibraryA`）+ Unicorn 动态反查自定义哈希（`GetProcAddress`） |
| `crypto_anchor_aes_slice` | PASS | ~828 ms | ~1,682 | AES S-Box 常量锚点直达 `entry0 -> encrypt_block -> aes_sub_byte`（0 诱饵） |
| `win64_peb_dynamic_api_chain` | PASS | ~1.2 ms | ~321 | `gs:[0x60]` PEB + `LoadLibraryA -> GetProcAddress -> VirtualAlloc` → 写入 `"IREV"` |
| `smc_self_decrypt_oep` | PASS | ~1.2 ms | ~180 | 自解密 x86_64 Shellcode 自动 OEP 停机并复跑二阶段载荷得 `0x1337` |
| `indirect_trace_and_branch_patch` | PASS | ~5.1 ms | ~225 | 间接函数表动态追踪（3 目标）+ 非破坏性分支翻转补丁验证 `0 -> 1` |
| `pattern_data_xref_and_carve` | PASS | ~3.7 ms | ~145 | 通配符字节搜索 + 静态 Data Xref + 内嵌 gzip 雕刻派生入血缘树 |

## 可选 Docker 隔离运行

分析真实不可信恶意样本时，推荐使用容器隔离运行（已内置 Rizin 0.9.1、UPX 5.3.1 与默认 YARA 规则）：

```bash
docker build -f docker/Dockerfile.core -t rikune:core .
docker build -f docker/Dockerfile.full -t rikune:full .
```

更多架构与迁移说明见 [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)、[`bridges/README.md`](./bridges/README.md) 与 [`CHANGELOG.md`](./CHANGELOG.md)。
