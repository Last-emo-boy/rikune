"""Offline Android JNIEnv* / JavaVM* micro-emulator and JNI export mapper."""

from __future__ import annotations

import contextlib
import struct
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import lief
from pydantic import BaseModel, Field
from unicorn import (
    UC_ARCH_ARM64,
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_MEM_INVALID,
    UC_MODE_64,
    UC_MODE_ARM,
    UC_MODE_LITTLE_ENDIAN,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
)
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from rikune.core.models import BinaryMetadata
from rikune.static.formats import parse_binary_metadata
from rikune.verify.stubs import StubEngine
from rikune.verify.unicorn_emu import (
    _MEM_ACCESS_NAMES,
    HEAP_BASE,
    HEAP_SIZE,
    PAGE_SIZE,
    SENTINEL_BASE,
    STACK_BASE,
    STACK_SIZE,
    _align_down,
    _align_up,
    _load_binary_segments,
    _map_range_safe,
    _parse_binary_with_owner,
    _read_pc,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

JNI_OK = 0
JNI_ERR = -1
JNI_VERSION_1_6 = 0x00010006
JNI_ABORT = 2

JNI_NATIVE_INTERFACE_SLOTS = 235
JNI_INVOKE_INTERFACE_SLOTS = 16
JNI_TRAMP_SLOT_SIZE = 16

JNI_BASE = 0x5FFD_0000_0000
JNI_TABLES_ADDR = JNI_BASE + 0x0000
JNI_TABLES_SIZE = 0x2000
JNI_ENV_STRUCT_ADDR = JNI_TABLES_ADDR + 0x0000
JNI_VM_STRUCT_ADDR = JNI_TABLES_ADDR + 0x0010
JNI_NATIVE_TABLE_ADDR = JNI_TABLES_ADDR + 0x0020
JNI_INVOKE_TABLE_ADDR = JNI_TABLES_ADDR + 0x1000

JNI_TRAMP_BASE = JNI_BASE + 0x10000
JNI_NATIVE_TRAMP_BASE = JNI_TRAMP_BASE
JNI_INVOKE_TRAMP_BASE = JNI_TRAMP_BASE + 0x1000
JNI_TRAMP_SIZE = 0x2000

JNI_HEAP_BASE = JNI_BASE + 0x20000
JNI_HEAP_SIZE = 0x100_000  # 1 MiB

_MAX_CSTR_LEN = 65536
_MAX_BYTE_ARRAY_LEN = 16 * 1024 * 1024
_MAX_REGISTER_NATIVES = 4096
_MAX_LOGGED_JNI_CALLS = 500
_MASK64 = 0xFFFF_FFFF_FFFF_FFFF

_ARM64_ARG_REGS = (
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
)
_X64_SYSV_ARG_REGS = (
    UC_X86_REG_RDI,
    UC_X86_REG_RSI,
    UC_X86_REG_RDX,
    UC_X86_REG_RCX,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
)

# Canonical Android NDK jni.h slot names for JNINativeInterface (0..234)
_JNI_NATIVE_SLOT_NAMES: dict[int, str] = {
    4: "GetVersion",
    6: "FindClass",
    15: "ExceptionOccurred",
    17: "ExceptionClear",
    21: "DeleteLocalRef",
    31: "GetObjectClass",
    33: "GetMethodID",
    113: "GetStaticMethodID",
    167: "NewStringUTF",
    168: "GetStringUTFLength",
    169: "GetStringUTFChars",
    170: "ReleaseStringUTFChars",
    171: "GetArrayLength",
    176: "NewByteArray",
    184: "GetByteArrayElements",
    192: "ReleaseByteArrayElements",
    200: "GetByteArrayRegion",
    208: "SetByteArrayRegion",
    215: "RegisterNatives",
    216: "UnregisterNatives",
    219: "GetJavaVM",
    228: "ExceptionCheck",
}

# Canonical Android NDK jni.h slot names for JNIInvokeInterface
_JNI_INVOKE_SLOT_NAMES: dict[int, str] = {
    3: "DestroyJavaVM",
    4: "AttachCurrentThread",
    5: "DetachCurrentThread",
    6: "GetEnv",
    7: "AttachCurrentThreadAsDaemon",
}


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class JniRegisteredMethod(BaseModel):
    java_class: str
    method_name: str
    signature: str
    native_address: int


class JniExportEntry(BaseModel):
    symbol: str
    address: int
    java_class: str | None = None
    method_name: str | None = None


class JniEmulationResult(BaseModel):
    ok: bool
    arch: str
    start_address: int
    instructions_executed: int
    return_value: int | None = None
    return_string: str | None = None
    return_bytes_hex: str | None = None
    jni_calls: list[dict[str, Any]] = Field(default_factory=list)
    registered_natives: list[JniRegisteredMethod] = Field(default_factory=list)
    error: str | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _normalize_jni_arch(arch: str) -> Literal["arm64", "x86_64"]:
    a = arch.lower()
    if a in ("arm64", "aarch64"):
        return "arm64"
    if a in ("x86_64", "amd64", "x64"):
        return "x86_64"
    raise ValueError(f"Unsupported JNI emulation architecture (requires arm64 or x86_64): {arch}")


def _as_i32(value: int) -> int:
    v = value & 0xFFFFFFFF
    return v - 0x1_0000_0000 if v >= 0x8000_0000 else v


def _as_str(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")
    return value.rstrip("\x00")


def _make_ret_trampoline(arch: Literal["arm64", "x86_64"]) -> bytes:
    if arch == "arm64":
        # ret; nop; nop; nop
        return struct.pack("<IIII", 0xD65F03C0, 0xD503201F, 0xD503201F, 0xD503201F)
    # x86_64: ret; nop * 15
    return b"\xc3" + b"\x90" * (JNI_TRAMP_SLOT_SIZE - 1)


def _map_unmapped_for_uc(uc: Uc, start: int, size: int) -> None:
    """Map [start, start+size) page-aligned without overlapping existing Unicorn regions."""
    existing = [(int(begin), int(end) + 1) for begin, end, _perms in uc.mem_regions()]
    p_start = _align_down(start)
    p_end = _align_up(start + max(1, size))
    cur = p_start
    for m_start, m_end in sorted(existing):
        if m_end <= cur:
            continue
        if m_start >= p_end:
            break
        if m_start > cur:
            uc.mem_map(cur, m_start - cur, UC_PROT_ALL)
        cur = max(cur, m_end)
    if cur < p_end:
        uc.mem_map(cur, p_end - cur, UC_PROT_ALL)


# ---------------------------------------------------------------------------
# Static JNI Export Scanner
# ---------------------------------------------------------------------------


def decode_jni_symbol(symbol: str) -> tuple[str | None, str | None]:
    """Decode a JNI `Java_<pkg>_<class>_<method>[__<sig>]` symbol into `(java_class, method_name)`."""
    clean = symbol.strip()
    if "@@" in clean:
        clean = clean.split("@@", 1)[0]
    elif "@" in clean:
        clean = clean.split("@", 1)[0]

    if not clean.startswith("Java_"):
        return None, None

    rest = clean[5:]
    if not rest:
        return None, None

    tokens: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(rest)

    while i < n:
        ch = rest[i]
        if ch == "_":
            if i + 1 < n:
                nxt = rest[i + 1]
                if nxt == "1":
                    cur.append("_")
                    i += 2
                    continue
                if nxt == "2":
                    cur.append(";")
                    i += 2
                    continue
                if nxt == "3":
                    cur.append("[")
                    i += 2
                    continue
                if nxt == "0" and i + 6 <= n:
                    hex_part = rest[i + 2 : i + 6]
                    try:
                        cur.append(chr(int(hex_part, 16)))
                        i += 6
                        continue
                    except ValueError:
                        pass
                if nxt == "_":
                    # Overloaded JNI method signature delimiter (`__<args>`).
                    break
            tokens.append("".join(cur))
            cur = []
            i += 1
        else:
            cur.append(ch)
            i += 1

    tokens.append("".join(cur))

    if len(tokens) == 1:
        return None, tokens[0] or None

    method_name = tokens[-1] or None
    class_parts = [part for part in tokens[:-1] if part]
    java_class = ".".join(class_parts) if class_parts else None
    return java_class, method_name


def scan_jni_exports(
    path: Path,
    *,
    metadata: BinaryMetadata | None = None,
) -> dict[str, Any]:
    """Scan an ELF `.so` (or BinaryMetadata) for static `Java_*` exports and `JNI_OnLoad`/`JNI_OnUnload`."""
    target = Path(path)
    meta = metadata
    if meta is None and target.is_file():
        meta = parse_binary_metadata(target)

    symbols_by_name: dict[str, int] = {}

    def _record_symbol(raw_name: str, address: int) -> None:
        name = _as_str(raw_name).strip()
        if not name:
            return
        if "@@" in name:
            name = name.split("@@", 1)[0]
        elif "@" in name:
            name = name.split("@", 1)[0]
        if not (name.startswith("Java_") or name in ("JNI_OnLoad", "JNI_OnUnload")):
            return
        prev = symbols_by_name.get(name)
        if prev is None or (prev == 0 and address > 0):
            symbols_by_name[name] = int(address)

    if meta is not None:
        for exp in meta.exports:
            _record_symbol(exp.name, int(exp.address))

    if target.is_file():
        try:
            header = target.read_bytes()[:4]
        except OSError:
            header = b""
        if header == b"\x7fELF":
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                parsed = lief.parse(str(target))
            if isinstance(parsed, lief.ELF.Binary):
                for fn in parsed.exported_functions:
                    _record_symbol(_as_str(fn.name), int(fn.address or fn.value))
                for dsym in parsed.dynamic_symbols:
                    if dsym.value or dsym.exported:
                        _record_symbol(_as_str(dsym.name), int(dsym.value))
                for ssym in parsed.symtab_symbols:
                    if ssym.value:
                        _record_symbol(_as_str(ssym.name), int(ssym.value))

    jni_onload = symbols_by_name.get("JNI_OnLoad")
    jni_onunload = symbols_by_name.get("JNI_OnUnload")

    entries: list[JniExportEntry] = []
    for sym_name, addr in sorted(symbols_by_name.items(), key=lambda item: (item[1], item[0])):
        if not sym_name.startswith("Java_"):
            continue
        java_class, method_name = decode_jni_symbol(sym_name)
        entries.append(
            JniExportEntry(
                symbol=sym_name,
                address=addr,
                java_class=java_class,
                method_name=method_name,
            )
        )

    return {
        "file_format": meta.file_format if meta is not None else "unknown",
        "arch": meta.arch if meta is not None else "unknown",
        "jni_onload": jni_onload,
        "jni_onunload": jni_onunload,
        "exports": [entry.model_dump() for entry in entries],
        "count": len(entries),
    }


# ---------------------------------------------------------------------------
# Synthetic JNIEnv* / JavaVM* Micro-Emulator Environment
# ---------------------------------------------------------------------------


class JniEnvironment:
    """Installs a synthetic 64-bit `JNIEnv*` and `JavaVM*` environment into an ARM64/x86_64 Unicorn instance."""

    def __init__(
        self,
        uc: Uc,
        *,
        arch: str = "arm64",
        map_range: Callable[[int, int], None] | None = None,
    ) -> None:
        self.uc = uc
        self.arch: Literal["arm64", "x86_64"] = _normalize_jni_arch(arch)
        self._map_range = map_range

        self.env_ptr = JNI_ENV_STRUCT_ADDR
        self.javavm_ptr = JNI_VM_STRUCT_ADDR
        self._heap_cursor = JNI_HEAP_BASE
        self._heap_end = JNI_HEAP_BASE + JNI_HEAP_SIZE

        self._next_obj_handle = 0x7101_0001
        self._next_class_handle = 0x7102_0001
        self._next_string_handle = 0x7103_0001
        self._next_array_handle = 0x7104_0001
        self._next_method_handle = 0x7105_0001

        self._objects: dict[int, str] = {}
        self._classes: dict[int, str] = {}
        self._strings: dict[int, bytes] = {}
        self._byte_arrays: dict[int, bytearray] = {}
        self._methods: dict[int, dict[str, Any]] = {}

        self.jni_calls: list[dict[str, Any]] = []
        self.registered_natives: list[JniRegisteredMethod] = []

        self.this_obj = self.new_object("java/lang/Object")

        self._native_handlers: dict[int, Callable[[], int]] = {
            4: self._jni_get_version,
            6: self._jni_find_class,
            15: self._jni_exception_occurred,
            17: self._jni_exception_clear,
            21: self._jni_delete_local_ref,
            31: self._jni_get_object_class,
            33: self._jni_get_method_id,
            113: self._jni_get_static_method_id,
            167: self._jni_new_string_utf,
            168: self._jni_get_string_utf_length,
            169: self._jni_get_string_utf_chars,
            170: self._jni_release_string_utf_chars,
            171: self._jni_get_array_length,
            176: self._jni_new_byte_array,
            184: self._jni_get_byte_array_elements,
            192: self._jni_release_byte_array_elements,
            200: self._jni_get_byte_array_region,
            208: self._jni_set_byte_array_region,
            215: self._jni_register_natives,
            216: self._jni_unregister_natives,
            219: self._jni_get_java_vm,
            228: self._jni_exception_check,
        }
        self._invoke_handlers: dict[int, Callable[[], int]] = {
            3: self._vm_destroy_java_vm,
            4: self._vm_attach_current_thread,
            5: self._vm_detach_current_thread,
            6: self._vm_get_env,
            7: self._vm_attach_current_thread_as_daemon,
        }

        self._install()

    # ------------------------------------------------------------------
    # Handle Management API
    # ------------------------------------------------------------------

    def new_object(self, class_name: str = "java/lang/Object") -> int:
        handle = self._next_obj_handle
        self._next_obj_handle += 1
        self._objects[handle] = class_name
        return handle

    def new_class(self, class_name: str) -> int:
        handle = self._next_class_handle
        self._next_class_handle += 1
        self._classes[handle] = class_name
        self._objects[handle] = "java/lang/Class"
        return handle

    def new_string(self, value: str | bytes) -> int:
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        handle = self._next_string_handle
        self._next_string_handle += 1
        self._strings[handle] = raw
        self._objects[handle] = "java/lang/String"
        return handle

    def new_byte_array(self, data: bytes | bytearray) -> int:
        handle = self._next_array_handle
        self._next_array_handle += 1
        self._byte_arrays[handle] = bytearray(data)
        self._objects[handle] = "[B"
        return handle

    def get_string(self, handle: int) -> str | None:
        raw = self._strings.get(handle)
        if raw is None:
            return None
        return raw.decode("utf-8", errors="replace")

    def get_byte_array(self, handle: int) -> bytes | None:
        buf = self._byte_arrays.get(handle)
        if buf is None:
            return None
        return bytes(buf)

    def get_class_name(self, handle: int) -> str | None:
        return self._classes.get(handle)

    # ------------------------------------------------------------------
    # Memory & ABI Plumbing
    # ------------------------------------------------------------------

    def _map(self, start: int, size: int) -> None:
        if self._map_range is not None:
            self._map_range(start, size)
        else:
            _map_unmapped_for_uc(self.uc, start, size)

    def _install(self) -> None:
        self._map(JNI_TABLES_ADDR, JNI_TABLES_SIZE)
        self._map(JNI_TRAMP_BASE, JNI_TRAMP_SIZE)
        self._map(JNI_HEAP_BASE, JNI_HEAP_SIZE)

        ret_slot = _make_ret_trampoline(self.arch)

        # Populate JNINativeInterface table (235 pointers) and trampolines.
        native_ptrs = bytearray()
        native_tramps = bytearray()
        for slot in range(JNI_NATIVE_INTERFACE_SLOTS):
            tramp_addr = JNI_NATIVE_TRAMP_BASE + slot * JNI_TRAMP_SLOT_SIZE
            native_ptrs.extend(struct.pack("<Q", tramp_addr))
            native_tramps.extend(ret_slot)

        # Populate JNIInvokeInterface table (16 pointers) and trampolines.
        invoke_ptrs = bytearray()
        invoke_tramps = bytearray()
        for slot in range(JNI_INVOKE_INTERFACE_SLOTS):
            tramp_addr = JNI_INVOKE_TRAMP_BASE + slot * JNI_TRAMP_SLOT_SIZE
            invoke_ptrs.extend(struct.pack("<Q", tramp_addr))
            invoke_tramps.extend(ret_slot)

        self.uc.mem_write(JNI_ENV_STRUCT_ADDR, struct.pack("<Q", JNI_NATIVE_TABLE_ADDR))
        self.uc.mem_write(JNI_VM_STRUCT_ADDR, struct.pack("<Q", JNI_INVOKE_TABLE_ADDR))
        self.uc.mem_write(JNI_NATIVE_TABLE_ADDR, bytes(native_ptrs))
        self.uc.mem_write(JNI_INVOKE_TABLE_ADDR, bytes(invoke_ptrs))
        self.uc.mem_write(JNI_NATIVE_TRAMP_BASE, bytes(native_tramps))
        self.uc.mem_write(JNI_INVOKE_TRAMP_BASE, bytes(invoke_tramps))

        self.uc.hook_add(
            UC_HOOK_CODE,
            self._on_trampoline,
            begin=JNI_TRAMP_BASE,
            end=JNI_TRAMP_BASE + JNI_TRAMP_SIZE - 1,
        )

    def _alloc(self, size: int) -> int:
        aligned = max(16, (size + 0xF) & ~0xF)
        if self._heap_cursor + aligned > self._heap_end:
            return 0
        ptr = self._heap_cursor
        self._heap_cursor += aligned
        return ptr

    def _read_arg(self, index: int) -> int:
        if self.arch == "arm64":
            if index < len(_ARM64_ARG_REGS):
                return int(self.uc.reg_read(_ARM64_ARG_REGS[index]))
            sp = int(self.uc.reg_read(UC_ARM64_REG_SP))
            off = (index - len(_ARM64_ARG_REGS)) * 8
            return int(struct.unpack("<Q", bytes(self.uc.mem_read(sp + off, 8)))[0])

        if index < len(_X64_SYSV_ARG_REGS):
            return int(self.uc.reg_read(_X64_SYSV_ARG_REGS[index]))
        rsp = int(self.uc.reg_read(UC_X86_REG_RSP))
        off = 8 + (index - len(_X64_SYSV_ARG_REGS)) * 8
        return int(struct.unpack("<Q", bytes(self.uc.mem_read(rsp + off, 8)))[0])

    def _write_ret(self, value: int) -> None:
        masked = value & _MASK64
        if self.arch == "arm64":
            self.uc.reg_write(UC_ARM64_REG_X0, masked)
        else:
            self.uc.reg_write(UC_X86_REG_RAX, masked)

    def _read_cstr(self, addr: int, max_len: int = _MAX_CSTR_LEN) -> bytes:
        if addr == 0:
            return b""
        out = bytearray()
        cur = addr
        while len(out) < max_len:
            page_rem = PAGE_SIZE - (cur & (PAGE_SIZE - 1))
            chunk_len = min(64, page_rem, max_len - len(out))
            try:
                chunk = bytes(self.uc.mem_read(cur, chunk_len))
            except UcError:
                break
            nul = chunk.find(b"\x00")
            if nul != -1:
                out.extend(chunk[:nul])
                break
            out.extend(chunk)
            cur += chunk_len
        return bytes(out)

    def _log_call(
        self,
        interface: Literal["JNIEnv", "JavaVM"],
        slot: int,
        name: str,
        args: dict[str, Any],
        result: int,
        *,
        implemented: bool = True,
    ) -> None:
        if len(self.jni_calls) >= _MAX_LOGGED_JNI_CALLS:
            return
        self.jni_calls.append(
            {
                "interface": interface,
                "slot": slot,
                "name": name,
                "args": args,
                "return_value": result,
                "implemented": implemented,
            }
        )

    def _on_trampoline(self, _emu: Uc, address: int, _size: int, _user: Any) -> None:
        addr = int(address)
        if JNI_NATIVE_TRAMP_BASE <= addr < JNI_NATIVE_TRAMP_BASE + JNI_NATIVE_INTERFACE_SLOTS * JNI_TRAMP_SLOT_SIZE:
            offset = addr - JNI_NATIVE_TRAMP_BASE
            if offset % JNI_TRAMP_SLOT_SIZE != 0:
                return
            slot = offset // JNI_TRAMP_SLOT_SIZE
            handler = self._native_handlers.get(slot)
            if handler is not None:
                ret = handler()
            else:
                name = _JNI_NATIVE_SLOT_NAMES.get(slot, f"jni_slot_{slot}")
                ret = 0
                self._log_call("JNIEnv", slot, name, {}, ret, implemented=False)
            self._write_ret(ret)
            return

        if JNI_INVOKE_TRAMP_BASE <= addr < JNI_INVOKE_TRAMP_BASE + JNI_INVOKE_INTERFACE_SLOTS * JNI_TRAMP_SLOT_SIZE:
            offset = addr - JNI_INVOKE_TRAMP_BASE
            if offset % JNI_TRAMP_SLOT_SIZE != 0:
                return
            slot = offset // JNI_TRAMP_SLOT_SIZE
            handler = self._invoke_handlers.get(slot)
            if handler is not None:
                ret = handler()
            else:
                name = _JNI_INVOKE_SLOT_NAMES.get(slot, f"javavm_slot_{slot}")
                ret = 0
                self._log_call("JavaVM", slot, name, {}, ret, implemented=False)
            self._write_ret(ret)

    # ------------------------------------------------------------------
    # JNIInvokeInterface (JavaVM*) Handlers
    # ------------------------------------------------------------------

    def _vm_destroy_java_vm(self) -> int:
        self._log_call("JavaVM", 3, "DestroyJavaVM", {}, JNI_OK)
        return JNI_OK

    def _vm_attach_current_thread(self) -> int:
        p_env = self._read_arg(1)
        if p_env:
            with contextlib.suppress(UcError):
                self.uc.mem_write(p_env, struct.pack("<Q", self.env_ptr))
        self._log_call("JavaVM", 4, "AttachCurrentThread", {"p_env": p_env}, JNI_OK)
        return JNI_OK

    def _vm_detach_current_thread(self) -> int:
        self._log_call("JavaVM", 5, "DetachCurrentThread", {}, JNI_OK)
        return JNI_OK

    def _vm_get_env(self) -> int:
        p_env = self._read_arg(1)
        version = _as_i32(self._read_arg(2))
        if p_env:
            with contextlib.suppress(UcError):
                self.uc.mem_write(p_env, struct.pack("<Q", self.env_ptr))
        self._log_call(
            "JavaVM",
            6,
            "GetEnv",
            {"p_env": p_env, "version": version, "env_ptr": self.env_ptr},
            JNI_OK,
        )
        return JNI_OK

    def _vm_attach_current_thread_as_daemon(self) -> int:
        p_env = self._read_arg(1)
        if p_env:
            with contextlib.suppress(UcError):
                self.uc.mem_write(p_env, struct.pack("<Q", self.env_ptr))
        self._log_call("JavaVM", 7, "AttachCurrentThreadAsDaemon", {"p_env": p_env}, JNI_OK)
        return JNI_OK

    # ------------------------------------------------------------------
    # JNINativeInterface (JNIEnv*) Handlers
    # ------------------------------------------------------------------

    def _jni_get_version(self) -> int:
        self._log_call("JNIEnv", 4, "GetVersion", {}, JNI_VERSION_1_6)
        return JNI_VERSION_1_6

    def _jni_find_class(self) -> int:
        name_ptr = self._read_arg(1)
        if not name_ptr:
            self._log_call("JNIEnv", 6, "FindClass", {"name": None}, 0)
            return 0
        class_name = self._read_cstr(name_ptr).decode("utf-8", errors="replace")
        handle = self.new_class(class_name)
        self._log_call("JNIEnv", 6, "FindClass", {"name": class_name}, handle)
        return handle

    def _jni_exception_occurred(self) -> int:
        self._log_call("JNIEnv", 15, "ExceptionOccurred", {}, 0)
        return 0

    def _jni_exception_clear(self) -> int:
        self._log_call("JNIEnv", 17, "ExceptionClear", {}, 0)
        return 0

    def _jni_delete_local_ref(self) -> int:
        obj = self._read_arg(1)
        self._log_call("JNIEnv", 21, "DeleteLocalRef", {"obj": obj}, 0)
        return 0

    def _jni_get_object_class(self) -> int:
        obj = self._read_arg(1)
        class_name = self._objects.get(obj, "java/lang/Object")
        handle = self.new_class(class_name)
        self._log_call("JNIEnv", 31, "GetObjectClass", {"obj": obj, "class": class_name}, handle)
        return handle

    def _jni_get_method_id(self) -> int:
        cls = self._read_arg(1)
        name_ptr = self._read_arg(2)
        sig_ptr = self._read_arg(3)
        name = self._read_cstr(name_ptr).decode("utf-8", errors="replace")
        sig = self._read_cstr(sig_ptr).decode("utf-8", errors="replace")
        class_name = self._classes.get(cls, f"unknown_class_0x{cls:x}")
        handle = self._next_method_handle
        self._next_method_handle += 1
        self._methods[handle] = {
            "class": class_name,
            "name": name,
            "signature": sig,
            "static": False,
        }
        self._log_call(
            "JNIEnv",
            33,
            "GetMethodID",
            {"class": class_name, "name": name, "signature": sig},
            handle,
        )
        return handle

    def _jni_get_static_method_id(self) -> int:
        cls = self._read_arg(1)
        name_ptr = self._read_arg(2)
        sig_ptr = self._read_arg(3)
        name = self._read_cstr(name_ptr).decode("utf-8", errors="replace")
        sig = self._read_cstr(sig_ptr).decode("utf-8", errors="replace")
        class_name = self._classes.get(cls, f"unknown_class_0x{cls:x}")
        handle = self._next_method_handle
        self._next_method_handle += 1
        self._methods[handle] = {
            "class": class_name,
            "name": name,
            "signature": sig,
            "static": True,
        }
        self._log_call(
            "JNIEnv",
            113,
            "GetStaticMethodID",
            {"class": class_name, "name": name, "signature": sig},
            handle,
        )
        return handle

    def _jni_new_string_utf(self) -> int:
        cstr_ptr = self._read_arg(1)
        if not cstr_ptr:
            self._log_call("JNIEnv", 167, "NewStringUTF", {"value": None}, 0)
            return 0
        raw = self._read_cstr(cstr_ptr)
        handle = self.new_string(raw)
        self._log_call(
            "JNIEnv",
            167,
            "NewStringUTF",
            {"value": raw.decode("utf-8", errors="replace")},
            handle,
        )
        return handle

    def _jni_get_string_utf_length(self) -> int:
        jstr = self._read_arg(1)
        raw = self._strings.get(jstr)
        length = len(raw) if raw is not None else 0
        self._log_call("JNIEnv", 168, "GetStringUTFLength", {"jstr": jstr}, length)
        return length

    def _jni_get_string_utf_chars(self) -> int:
        jstr = self._read_arg(1)
        is_copy_ptr = self._read_arg(2)
        raw = self._strings.get(jstr)
        if raw is None:
            self._log_call(
                "JNIEnv",
                169,
                "GetStringUTFChars",
                {"jstr": jstr, "is_copy": is_copy_ptr},
                0,
            )
            return 0
        payload = raw + b"\x00"
        ptr = self._alloc(len(payload))
        if ptr:
            with contextlib.suppress(UcError):
                self.uc.mem_write(ptr, payload)
        if is_copy_ptr:
            with contextlib.suppress(UcError):
                self.uc.mem_write(is_copy_ptr, b"\x00")
        self._log_call(
            "JNIEnv",
            169,
            "GetStringUTFChars",
            {"jstr": jstr, "value": raw.decode("utf-8", errors="replace")},
            ptr,
        )
        return ptr

    def _jni_release_string_utf_chars(self) -> int:
        jstr = self._read_arg(1)
        chars_ptr = self._read_arg(2)
        self._log_call(
            "JNIEnv",
            170,
            "ReleaseStringUTFChars",
            {"jstr": jstr, "chars": chars_ptr},
            0,
        )
        return 0

    def _jni_get_array_length(self) -> int:
        jarr = self._read_arg(1)
        buf = self._byte_arrays.get(jarr)
        length = len(buf) if buf is not None else 0
        self._log_call("JNIEnv", 171, "GetArrayLength", {"jarr": jarr}, length)
        return length

    def _jni_new_byte_array(self) -> int:
        length = _as_i32(self._read_arg(1))
        if length < 0 or length > _MAX_BYTE_ARRAY_LEN:
            self._log_call("JNIEnv", 176, "NewByteArray", {"length": length}, 0)
            return 0
        handle = self.new_byte_array(bytes(length))
        self._log_call("JNIEnv", 176, "NewByteArray", {"length": length}, handle)
        return handle

    def _jni_get_byte_array_elements(self) -> int:
        jarr = self._read_arg(1)
        is_copy_ptr = self._read_arg(2)
        buf = self._byte_arrays.get(jarr)
        if buf is None:
            self._log_call(
                "JNIEnv",
                184,
                "GetByteArrayElements",
                {"jarr": jarr, "is_copy": is_copy_ptr},
                0,
            )
            return 0
        ptr = self._alloc(max(1, len(buf)))
        if ptr and buf:
            with contextlib.suppress(UcError):
                self.uc.mem_write(ptr, bytes(buf))
        if is_copy_ptr:
            with contextlib.suppress(UcError):
                self.uc.mem_write(is_copy_ptr, b"\x00")
        self._log_call(
            "JNIEnv",
            184,
            "GetByteArrayElements",
            {"jarr": jarr, "length": len(buf)},
            ptr,
        )
        return ptr

    def _jni_release_byte_array_elements(self) -> int:
        jarr = self._read_arg(1)
        elems_ptr = self._read_arg(2)
        mode = _as_i32(self._read_arg(3))
        buf = self._byte_arrays.get(jarr)
        if buf is not None and elems_ptr and mode != JNI_ABORT and len(buf) > 0:
            with contextlib.suppress(UcError):
                updated = bytes(self.uc.mem_read(elems_ptr, len(buf)))
                self._byte_arrays[jarr] = bytearray(updated)
        self._log_call(
            "JNIEnv",
            192,
            "ReleaseByteArrayElements",
            {"jarr": jarr, "elems": elems_ptr, "mode": mode},
            0,
        )
        return 0

    def _jni_get_byte_array_region(self) -> int:
        jarr = self._read_arg(1)
        start = _as_i32(self._read_arg(2))
        length = _as_i32(self._read_arg(3))
        buf_ptr = self._read_arg(4)
        arr = self._byte_arrays.get(jarr)
        if arr is not None and buf_ptr and start >= 0 and length > 0:
            slice_bytes = bytes(arr[start : start + length])
            if slice_bytes:
                with contextlib.suppress(UcError):
                    self.uc.mem_write(buf_ptr, slice_bytes)
        self._log_call(
            "JNIEnv",
            200,
            "GetByteArrayRegion",
            {"jarr": jarr, "start": start, "length": length, "buf": buf_ptr},
            0,
        )
        return 0

    def _jni_set_byte_array_region(self) -> int:
        jarr = self._read_arg(1)
        start = _as_i32(self._read_arg(2))
        length = _as_i32(self._read_arg(3))
        buf_ptr = self._read_arg(4)
        arr = self._byte_arrays.get(jarr)
        if arr is not None and buf_ptr and start >= 0 and length > 0 and start < len(arr):
            copy_len = min(length, len(arr) - start)
            with contextlib.suppress(UcError):
                incoming = bytes(self.uc.mem_read(buf_ptr, copy_len))
                arr[start : start + copy_len] = incoming
        self._log_call(
            "JNIEnv",
            208,
            "SetByteArrayRegion",
            {"jarr": jarr, "start": start, "length": length, "buf": buf_ptr},
            0,
        )
        return 0

    def _jni_register_natives(self) -> int:
        jcls = self._read_arg(1)
        methods_ptr = self._read_arg(2)
        n_methods = _as_i32(self._read_arg(3))
        java_class = self._classes.get(jcls, f"unknown_class_0x{jcls:x}")

        recorded: list[dict[str, Any]] = []
        if methods_ptr and n_methods > 0:
            count = min(n_methods, _MAX_REGISTER_NATIVES)
            for idx in range(count):
                entry_addr = methods_ptr + idx * 24
                try:
                    raw_struct = bytes(self.uc.mem_read(entry_addr, 24))
                except UcError:
                    break
                name_ptr, sig_ptr, fn_ptr = struct.unpack("<QQQ", raw_struct)
                method_name = self._read_cstr(name_ptr).decode("utf-8", errors="replace")
                signature = self._read_cstr(sig_ptr).decode("utf-8", errors="replace")
                entry = JniRegisteredMethod(
                    java_class=java_class,
                    method_name=method_name,
                    signature=signature,
                    native_address=int(fn_ptr),
                )
                self.registered_natives.append(entry)
                recorded.append(entry.model_dump())

        self._log_call(
            "JNIEnv",
            215,
            "RegisterNatives",
            {"java_class": java_class, "count": len(recorded), "methods": recorded},
            JNI_OK,
        )
        return JNI_OK

    def _jni_unregister_natives(self) -> int:
        jcls = self._read_arg(1)
        java_class = self._classes.get(jcls, f"unknown_class_0x{jcls:x}")
        self._log_call("JNIEnv", 216, "UnregisterNatives", {"java_class": java_class}, JNI_OK)
        return JNI_OK

    def _jni_get_java_vm(self) -> int:
        vm_out = self._read_arg(1)
        if vm_out:
            with contextlib.suppress(UcError):
                self.uc.mem_write(vm_out, struct.pack("<Q", self.javavm_ptr))
        self._log_call("JNIEnv", 219, "GetJavaVM", {"vm_out": vm_out}, JNI_OK)
        return JNI_OK

    def _jni_exception_check(self) -> int:
        self._log_call("JNIEnv", 228, "ExceptionCheck", {}, 0)
        return 0


# ---------------------------------------------------------------------------
# High-Level JNI Function & JNI_OnLoad Micro-Emulator
# ---------------------------------------------------------------------------


def _setup_jni_call_frame(
    uc: Uc,
    arch: Literal["arm64", "x86_64"],
    args: list[int],
    *,
    stack_base: int,
    sentinel: int,
) -> None:
    sp = stack_base + STACK_SIZE - 0x1000
    if arch == "arm64":
        for reg, val in zip(_ARM64_ARG_REGS, args, strict=False):
            uc.reg_write(reg, val & _MASK64)
        extra = args[len(_ARM64_ARG_REGS) :]
        if extra:
            frame_bytes = ((len(extra) * 8) + 15) & ~0xF
            sp -= frame_bytes
            for idx, val in enumerate(extra):
                uc.mem_write(sp + idx * 8, struct.pack("<Q", val & _MASK64))
        uc.reg_write(UC_ARM64_REG_SP, sp)
        uc.reg_write(UC_ARM64_REG_LR, sentinel)
        return

    # x86_64 SysV ABI: RDI, RSI, RDX, RCX, R8, R9, then stack args above return address.
    for reg, val in zip(_X64_SYSV_ARG_REGS, args, strict=False):
        uc.reg_write(reg, val & _MASK64)
    extra = args[len(_X64_SYSV_ARG_REGS) :]
    if extra:
        # Keep RSP 16-byte aligned before pushing the 8-byte return sentinel.
        if len(extra) % 2 == 1:
            sp -= 8
        for val in reversed(extra):
            sp -= 8
            uc.mem_write(sp, struct.pack("<Q", val & _MASK64))
    sp -= 8
    uc.mem_write(sp, struct.pack("<Q", sentinel))
    uc.reg_write(UC_X86_REG_RSP, sp)
    uc.reg_write(UC_X86_REG_RBP, sp)


def _create_jni_uc(arch: Literal["arm64", "x86_64"]) -> Uc:
    if arch == "arm64":
        return Uc(UC_ARCH_ARM64, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    return Uc(UC_ARCH_X86, UC_MODE_64)


def emulate_jni_function(
    sample_path: Path | None = None,
    *,
    code_bytes: bytes | None = None,
    arch: str = "arm64",
    start_address: int = 0x100000,
    java_args: list[Any] | None = None,
    mode: Literal["jni_method", "jni_onload"] = "jni_method",
    max_instructions: int = 50000,
) -> JniEmulationResult:
    """Micro-emulate an Android JNI native method or `JNI_OnLoad` with a synthetic `JNIEnv*` / `JavaVM*`."""
    if sample_path is None and code_bytes is None:
        return JniEmulationResult(
            ok=False,
            arch=arch,
            start_address=start_address,
            instructions_executed=0,
            error="Either sample_path or code_bytes must be provided.",
        )

    metadata: BinaryMetadata | None = None
    _lief_owner: Any = None
    parsed_bin: Any = None
    effective_arch_str = arch

    if sample_path is not None:
        target = Path(sample_path)
        if not target.is_file():
            return JniEmulationResult(
                ok=False,
                arch=arch,
                start_address=start_address,
                instructions_executed=0,
                error=f"Sample file not found: {target}",
            )
        metadata = parse_binary_metadata(target)
        if metadata.arch.lower() in ("arm64", "aarch64", "x86_64", "amd64", "x64"):
            effective_arch_str = metadata.arch

    try:
        effective_arch = _normalize_jni_arch(effective_arch_str)
    except ValueError as exc:
        return JniEmulationResult(
            ok=False,
            arch=effective_arch_str,
            start_address=start_address,
            instructions_executed=0,
            error=str(exc),
        )

    uc = _create_jni_uc(effective_arch)
    mapped: list[tuple[int, int]] = []

    if sample_path is not None and metadata is not None:
        _lief_owner, parsed_bin = _parse_binary_with_owner(Path(sample_path), metadata)
        mapped = _load_binary_segments(
            uc,
            Path(sample_path),
            metadata,
            parsed=parsed_bin,
            is_64=True,
        )

    if code_bytes is not None:
        _map_range_safe(uc, mapped, start_address, max(len(code_bytes), PAGE_SIZE))
        if code_bytes:
            uc.mem_write(start_address, code_bytes)

    _map_range_safe(uc, mapped, STACK_BASE, STACK_SIZE)
    _map_range_safe(uc, mapped, HEAP_BASE, HEAP_SIZE)
    _map_range_safe(uc, mapped, SENTINEL_BASE, PAGE_SIZE)

    # Install libc import stubs when running against a loaded binary.
    if parsed_bin is not None and metadata is not None:
        stub_engine = StubEngine(
            uc,
            arch=effective_arch,
            calling_convention="sysv",
            is_64=True,
            heap_cursor=HEAP_BASE + PAGE_SIZE,
            heap_end=HEAP_BASE + HEAP_SIZE,
            map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
            image_base=metadata.image_base or 0x100000,
        )
        stub_engine.install_binary_imports(parsed_bin, metadata)

    jni = JniEnvironment(
        uc,
        arch=effective_arch,
        map_range=lambda start, size: _map_range_safe(uc, mapped, start, size),
    )

    if mode == "jni_onload":
        native_args = [jni.javavm_ptr, 0]
    else:
        native_args = [jni.env_ptr, jni.this_obj]
        for idx, arg in enumerate(java_args or []):
            if arg is None:
                native_args.append(0)
            elif isinstance(arg, bool):
                native_args.append(1 if arg else 0)
            elif isinstance(arg, int):
                native_args.append(arg)
            elif isinstance(arg, str):
                native_args.append(jni.new_string(arg))
            elif isinstance(arg, (bytes, bytearray)):
                native_args.append(jni.new_byte_array(bytes(arg)))
            else:
                return JniEmulationResult(
                    ok=False,
                    arch=effective_arch,
                    start_address=start_address,
                    instructions_executed=0,
                    error=f"Unsupported java_args[{idx}] type: {type(arg).__name__}",
                )

    _setup_jni_call_frame(
        uc,
        effective_arch,
        native_args,
        stack_base=STACK_BASE,
        sentinel=SENTINEL_BASE,
    )

    insn_count = 0
    last_mem_fault: str | None = None

    def _on_code(emu: Uc, _address: int, _size: int, _user: Any) -> None:
        nonlocal insn_count
        insn_count += 1
        if insn_count >= max_instructions:
            emu.emu_stop()

    def _on_mem_invalid(
        emu: Uc, access: int, address: int, size: int, _value: int, _user: Any
    ) -> bool:
        nonlocal last_mem_fault
        kind = _MEM_ACCESS_NAMES.get(int(access), f"INVALID({access})")
        pc = _read_pc(emu, effective_arch)
        last_mem_fault = f"{kind} at 0x{int(address):x} (size={int(size)}, pc=0x{pc:x})"
        return False

    uc.hook_add(UC_HOOK_CODE, _on_code)
    uc.hook_add(UC_HOOK_MEM_INVALID, _on_mem_invalid)

    ok = True
    error: str | None = None
    try:
        uc.emu_start(start_address, SENTINEL_BASE, count=max_instructions)
    except UcError as exc:
        ok = False
        error = f"{exc}: {last_mem_fault}" if last_mem_fault else str(exc)

    ret_reg = UC_ARM64_REG_X0 if effective_arch == "arm64" else UC_X86_REG_RAX
    ret_val = int(uc.reg_read(ret_reg))
    ret_str = jni.get_string(ret_val)
    ret_bytes = jni.get_byte_array(ret_val)

    return JniEmulationResult(
        ok=ok,
        arch=effective_arch,
        start_address=start_address,
        instructions_executed=insn_count,
        return_value=ret_val,
        return_string=ret_str,
        return_bytes_hex=ret_bytes.hex() if ret_bytes is not None else None,
        jni_calls=list(jni.jni_calls),
        registered_natives=list(jni.registered_natives),
        error=error,
    )
