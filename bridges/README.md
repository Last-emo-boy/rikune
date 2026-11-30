# Rikune Live IDE Companion Bridges

Rikune includes zero-dependency Python companion bridges for **IDA Pro** and **Ghidra GUI (PyGhidra)**.
Each bridge exposes the active reverse-engineering session over a localhost HTTP JSON API matching `rikune.backends.bridge.ExternalBridgeBackend`, enabling both live decompilation/CFG/xref queries and **two-way annotation sync** (`rename`, `comment`, `decoded_value`, `tag`, `type`) straight back into your live IDE database.

| Bridge Script | Target IDE | Default Address |
| --- | --- | --- |
| `bridges/ida_rikune_bridge.py` | IDA Pro (IDAPython 3) | `http://127.0.0.1:18765` |
| `bridges/ghidra_rikune_bridge.py` | Ghidra GUI (PyGhidra / Python 3) | `http://127.0.0.1:18766` |

---

## 1-Minute Setup

### IDA Pro

1. *(Optional)* Set a shared secret before launching IDA:
   ```bash
   export RIKUNE_BRIDGE_API_KEY="change-me-to-a-random-token"
   ```
2. Open your binary in IDA Pro and either:
   - **Quick run:** `File -> Script file...` -> select `bridges/ida_rikune_bridge.py`, **or**
   - **Auto-load plugin:** Copy `bridges/ida_rikune_bridge.py` into your IDA `plugins/` directory (`~/.idapro/plugins/` on Linux/macOS or `%APPDATA%\Hex-Rays\IDA Pro\plugins\` on Windows).
3. Point Rikune at the running bridge:
   ```bash
   export RIKUNE_BRIDGE_URL="http://127.0.0.1:18765"
   export RIKUNE_BRIDGE_API_KEY="change-me-to-a-random-token"
   ```

All IDA database reads execute via `ida_kernwin.execute_sync(..., MFF_READ)` and all annotation writes execute via `ida_kernwin.execute_sync(..., MFF_WRITE)` on IDA's main UI thread.

### Ghidra GUI (PyGhidra)

1. *(Optional)* Set a shared secret before launching Ghidra:
   ```bash
   export RIKUNE_BRIDGE_API_KEY="change-me-to-a-random-token"
   ```
2. Open your program in Ghidra's **CodeBrowser** (with PyGhidra enabled, Ghidra 11.3+).
3. Open **Window -> Script Manager**, add this repository's `bridges/` folder via **Manage Script Directories**, and run `ghidra_rikune_bridge.py`.
   - Click the red **Cancel** button in Ghidra's task bar whenever you want to stop the bridge.
4. Point Rikune at the running bridge:
   ```bash
   export RIKUNE_BRIDGE_URL="http://127.0.0.1:18766"
   export RIKUNE_BRIDGE_API_KEY="change-me-to-a-random-token"
   ```

All annotation writes are wrapped in an atomic Ghidra database transaction (`startTransaction` / `endTransaction`).

---

## Environment Variables

| Variable | Used By | Default | Description |
| --- | --- | --- | --- |
| `RIKUNE_BRIDGE_URL` | Rikune (`ExternalBridgeBackend`) | *(unset)* | Base URL of the live IDE bridge (e.g. `http://127.0.0.1:18765`). |
| `RIKUNE_BRIDGE_API_KEY` | Both Rikune and Bridge | *(unset)* | Optional shared secret for authenticating requests. |
| `RIKUNE_BRIDGE_HOST` | Bridge server | `127.0.0.1` | Host interface to bind on. Keep as `127.0.0.1` unless tunneling. |
| `RIKUNE_BRIDGE_PORT` | Bridge server | `18765` (IDA) / `18766` (Ghidra) | TCP port to listen on. |

---

## Security Notes

- **Loopback by default:** Both bridges bind strictly to `127.0.0.1`. Do **not** bind to `0.0.0.0` on untrusted networks; use SSH port forwarding (`ssh -L 18765:127.0.0.1:18765 ...`) for remote setups.
- **API key authentication:** Always set `RIKUNE_BRIDGE_API_KEY` on shared workstations. Bridges verify `Authorization: Bearer <key>` and/or `X-API-Key: <key>` in constant time with `hmac.compare_digest` and return `HTTP 401` on mismatch.
- **Request size limit:** JSON payloads larger than 10 MiB are rejected with `HTTP 413`.
- **Safe client transport:** `ExternalBridgeBackend` only permits `http://` and `https://` URLs and bypasses system proxies for loopback addresses.

---

## HTTP JSON Protocol Reference

### Request Headers

- **Authentication (when `RIKUNE_BRIDGE_API_KEY` is configured):**
  - `Authorization: Bearer <api_key>`
  - `X-API-Key: <api_key>`
- **Optional sample context (sent by Rikune on sample-scoped calls):**
  - `X-Rikune-Sample-SHA256: <sha256>`
  - `X-Rikune-Sample-Name: <filename>`

### Endpoints

#### `GET /health`
Health probe verifying the bridge is ready.

Response (`200 OK`):
```json
{
  "ok": true,
  "backend": "ida",
  "version": "ida-9.0"
}
```

#### `GET /functions`
Returns all functions in the active database. Supports an optional `?limit=N` query parameter.

Response (`200 OK`):
```json
{
  "functions": [
    {
      "address": "0x401000",
      "name": "main",
      "size": 120,
      "calling_convention": "amd64",
      "signature": "int main(int argc, char **argv)",
      "callers_count": 1,
      "callees_count": 2,
      "is_import": false,
      "is_thunk": false
    }
  ]
}
```

#### `POST /decompile`
Decompiles a function by hex address or symbol name.

Request:
```json
{
  "target": "0x401000",
  "include_disasm": false
}
```

Response (`200 OK`):
```json
{
  "address": "0x401000",
  "name": "main",
  "signature": "int main(int argc, char **argv)",
  "pseudocode": "int main(int argc, char **argv) {\n  return decrypt_cfg();\n}",
  "disassembly": null,
  "callers": [{"address": "0x400f00", "name": "_start", "type": "call"}],
  "callees": [{"address": "0x401100", "name": "decrypt_cfg", "type": "call"}]
}
```

#### `POST /disassemble`
Returns formatted disassembly for a function.

Request:
```json
{
  "target": "0x401000"
}
```

Response (`200 OK`):
```json
{
  "address": "0x401000",
  "name": "main",
  "disassembly": "0x401000: push rbp\n0x401001: mov rbp, rsp\n0x401004: ret"
}
```

#### `POST /xrefs`
Returns callers (inbound) and callees (outbound) for a target function or address.

Request:
```json
{
  "target": "0x401000"
}
```

Response (`200 OK`):
```json
{
  "address": "0x401000",
  "name": "main",
  "callers": [{"address": "0x400f00", "name": "_start", "type": "call"}],
  "callees": [{"address": "0x401100", "name": "decrypt_cfg", "type": "call"}]
}
```

#### `POST /cfg`
Returns the control-flow graph (basic blocks and outgoing edges) of a function.

Request:
```json
{
  "target": "0x401000"
}
```

Response (`200 OK`):
```json
{
  "address": "0x401000",
  "name": "main",
  "blocks": [
    {
      "address": "0x401000",
      "size": 16,
      "instructions": ["push rbp", "cmp edi, 1", "jz 0x401020"],
      "jump_target": "0x401020",
      "fail_target": "0x401010"
    }
  ]
}
```

#### `POST /annotations`
Applies Rikune annotations back into the live IDA Pro or Ghidra database.

Supported `kind` values:
- `rename`: renames the function or label at `address`
- `comment`: adds/appends an address comment
- `decoded_value`: adds/appends a decoded-value comment (e.g. decrypted string or C2 URL)
- `tag`: attaches a tag to the function (or address comment if outside a function)
- `type`: applies a C function prototype or data type declaration at `address`

Request:
```json
{
  "annotations": [
    {
      "address": "0x401100",
      "kind": "rename",
      "value": "rc4_decrypt_config",
      "verified": true,
      "source": "unicorn"
    },
    {
      "address": "0x401124",
      "kind": "decoded_value",
      "value": "https://c2.example.invalid/gate",
      "verified": true,
      "source": "unicorn"
    },
    {
      "address": "0x401140",
      "kind": "comment",
      "value": "Key schedule verified via Z3",
      "verified": true,
      "source": "angr"
    },
    {
      "address": "0x401000",
      "kind": "tag",
      "value": "anti-debug",
      "verified": false,
      "source": "analyst"
    },
    {
      "address": "0x401100",
      "kind": "type",
      "value": "int rc4_decrypt_config(unsigned char *buf, int len)",
      "verified": true,
      "source": "analyst"
    }
  ]
}
```

Response (`200 OK`):
```json
{
  "ok": true,
  "applied": 5,
  "failed": 0,
  "errors": []
}
```
