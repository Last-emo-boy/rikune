"""Tests for Milestone 20: MIPS32/ARM32 + Linux syscalls, stack-buffer batch-decrypt, FastNativeBackend, and firmware inspection."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from rikune.backends.fast_native import FastNativeBackend
from rikune.config import RikuneConfig
from rikune.engine import RikuneEngine
from rikune.static.firmware import inspect_firmware_bytes
from rikune.verify.unicorn_emu import emulate_bytes


def test_mips32_big_endian_and_linux_syscall_emulation() -> None:
    # MIPS32 big-endian function:
    #   addu $v0, $a0, $a1    (0x00851021)
    #   jr   $ra              (0x03e00008)
    #   nop                   (0x00000000)
    code_be = struct.pack(">III", 0x00851021, 0x03E00008, 0x00000000)
    res = emulate_bytes(code_be, arch="mips", endianness="big", args=[0x1200, 0x34])
    assert res.ok
    assert res.return_value == 0x1234

    # MIPS32 little-endian Linux syscall: write(1, msg_ptr, 4) then exit_group(7)
    #   li $v0, 4004          (addiu $v0, $zero, 4004 -> 0x24020fa4)
    #   li $a0, 1             (addiu $a0, $zero, 1    -> 0x24040001)
    #   # $a1 already holds msg_ptr from args[1], $a2 holds len=4 from args[2]
    #   syscall               (0x0000000c)
    #   li $v0, 4246          (addiu $v0, $zero, 4246 -> 0x24021096)
    #   li $a0, 7             (addiu $a0, $zero, 7    -> 0x24040007)
    #   syscall               (0x0000000c)
    sc_le = struct.pack("<IIIIII", 0x24020FA4, 0x24040001, 0x0000000C, 0x24021096, 0x24040007, 0x0000000C)
    sc_res = emulate_bytes(sc_le, arch="mipsel", endianness="little", args=[0, b"MIPS", 4])
    assert sc_res.ok
    assert sc_res.stop_reason == "syscall_exit:7"
    assert sc_res.memory_reads["__syscall_stdout__"]["ascii"] == "MIPS"
    assert sc_res.memory_reads["__syscalls__"]["exit_code"] == 7


def test_arm32_function_and_linux_swi_emulation() -> None:
    # ARM32 little-endian:
    #   eor r0, r0, r1  (0xe0200001)
    #   bx  lr          (0xe12fff1e)
    code = struct.pack("<II", 0xE0200001, 0xE12FFF1E)
    res = emulate_bytes(code, arch="arm32", endianness="little", args=[0xAA00, 0x0055])
    assert res.ok
    assert res.return_value == 0xAA55

    # ARM32 Linux swi #0: getpid (r7=20 -> 0xe3a07014), swi #0 (0xef000000), bx lr (0xe12fff1e)
    swi_code = struct.pack("<III", 0xE3A07014, 0xEF000000, 0xE12FFF1E)
    swi_res = emulate_bytes(swi_code, arch="arm32", endianness="little")
    assert swi_res.ok
    assert swi_res.return_value == 1337


def test_x86_64_linux_syscall_write_and_exit_group() -> None:
    # x86_64:
    #   mov rsi, rdi        (48 89 fe)       ; arg0 buffer -> rsi
    #   mov edi, 1          (bf 01 00 00 00) ; fd = stdout
    #   mov edx, 6          (ba 06 00 00 00) ; len = 6
    #   mov eax, 1          (b8 01 00 00 00) ; SYS_write
    #   syscall             (0f 05)
    #   mov edi, 42         (bf 2a 00 00 00) ; exit code 42
    #   mov eax, 231        (b8 e7 00 00 00) ; SYS_exit_group
    #   syscall             (0f 05)
    code = bytes.fromhex(
        "4889fe"
        "bf01000000"
        "ba06000000"
        "b801000000"
        "0f05"
        "bf2a000000"
        "b8e7000000"
        "0f05"
    )
    res = emulate_bytes(code, arch="x86_64", args=[b"RIKUNE"])
    assert res.ok
    assert res.stop_reason == "syscall_exit:42"
    assert res.memory_reads["__syscall_stdout__"]["ascii"] == "RIKUNE"
    assert res.memory_reads["__syscalls__"]["total"] == 2


def test_fast_native_backend_end_to_end(compiled_crackme: Path, tmp_path: Path) -> None:
    fast = FastNativeBackend()
    assert fast.is_available()
    cfg = RikuneConfig(home=tmp_path / "home")
    eng = RikuneEngine(cfg)
    try:
        rec = eng.open_sample(compiled_crackme)
        assert eng.backends.status().get("fast") is True
        fns = eng.list_functions(rec.sha256, backend="fast", limit=50)
        assert len(fns) >= 1
        target = hex(fns[0].address)
        dec = eng.decompile(rec.sha256, target, backend="fast")
        assert dec.backend == "fast"
        assert dec.pseudocode.strip() != ""
        cfg_res = eng.cfg(rec.sha256, target, backend="fast")
        assert cfg_res.backend == "fast"
        assert len(cfg_res.blocks) >= 1
        diff_res = eng.diff_binaries(rec.sha256, rec.sha256, backend="fast")
        assert diff_res.backend == "fast"
        assert diff_res.summary.get("modified", 0) == 0
    finally:
        eng.close()


def test_firmware_inspection_and_triage_integration(tmp_path: Path) -> None:
    # 1. Valid U-Boot uImage
    kdata = b"KERNEL_PAYLOAD_BYTES" * 4
    hdr = bytearray(64)
    struct.pack_into(
        ">IIIIIIIBBBB",
        hdr,
        0,
        0x27051956,
        0,
        1700000000,
        len(kdata),
        0x80060000,
        0x80060000,
        zlib.crc32(kdata) & 0xFFFFFFFF,
        5,
        5,  # MIPS
        2,
        3,  # LZMA
    )
    hdr[32:43] = b"OpenWrt-5.4"
    struct.pack_into(">I", hdr, 4, zlib.crc32(hdr) & 0xFFFFFFFF)
    uimage = bytes(hdr) + kdata

    # 2. Valid SquashFS v4 LE
    sqsh = bytearray(128)
    sqsh[0:4] = b"hsqs"
    struct.pack_into("<IIIIHHHHHH", sqsh, 4, 42, 1700000000, 131072, 0, 4, 17, 0, 0, 4, 0)
    struct.pack_into("<Q", sqsh, 40, len(sqsh))

    # 3. Valid CPIO SVR4 archive containing an ELF binary + TRAILER!!!
    def _cpio_entry(name: str, payload: bytes) -> bytes:
        nb = name.encode() + b"\x00"
        header = (
            f"070701{0:08x}{0o100755:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(payload):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(nb):08x}{0:08x}"
        ).encode("ascii")
        head = header + nb
        head += b"\x00" * ((4 - (len(head) % 4)) % 4)
        body = payload + b"\x00" * ((4 - (len(payload) % 4)) % 4)
        return head + body

    cpio_blob = _cpio_entry("bin/busybox", b"\x7fELF" + b"\x00" * 60) + _cpio_entry("TRAILER!!!", b"")

    raw_fw = b"\x00" * 32 + uimage + b"\xff" * 16 + bytes(sqsh) + b"\x00" * 16 + cpio_blob
    info = inspect_firmware_bytes(raw_fw)
    assert info is not None
    assert info["uimages"][0]["name"] == "OpenWrt-5.4"
    assert info["uimages"][0]["arch"] == "mips"
    assert info["uimages"][0]["compression"] == "lzma"
    assert info["squashfs"][0]["inodes"] == 42
    assert info["squashfs"][0]["compression"] == "xz"
    assert info["cpio_files"][0]["path"] == "bin/busybox"
    assert info["cpio_files"][0]["is_elf"] is True

    # Also verify triage surfaces firmware_image finding cleanly
    fw_file = tmp_path / "openwrt.bin"
    fw_file.write_bytes(raw_fw)
    eng = RikuneEngine(RikuneConfig(home=tmp_path / "home"))
    try:
        report = eng.static_triage(str(fw_file))
        assert "firmware" in report.metadata.extra
        assert any(f.kind == "firmware_image" for f in report.findings)
    finally:
        eng.close()


def test_batch_decrypt_recovers_stack_constructed_ciphertext(tmp_path: Path) -> None:
    import shutil
    import subprocess

    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        return

    src = tmp_path / "stack_cipher.c"
    bin_path = tmp_path / "stack_cipher"
    # "STACKOK!" XOR 0x5a = [0x09, 0x0e, 0x1b, 0x19, 0x11, 0x15, 0x11, 0x7b]
    src.write_text(
        """
#include <stdint.h>
#include <stddef.h>

__attribute__((noinline))
void decrypt_inplace(uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        buf[i] ^= 0x5a;
    }
    buf[n] = 0;
}

__attribute__((noinline))
int run_stack_case(void) {
    volatile uint8_t local_buf[16];
    local_buf[0] = 0x09;
    local_buf[1] = 0x0e;
    local_buf[2] = 0x1b;
    local_buf[3] = 0x19;
    local_buf[4] = 0x11;
    local_buf[5] = 0x15;
    local_buf[6] = 0x11;
    local_buf[7] = 0x7b;
    local_buf[8] = 0x00;
    decrypt_inplace((uint8_t *)local_buf, 8);
    return local_buf[0];
}

int main(void) {
    return run_stack_case();
}
""",
        encoding="utf-8",
    )
    proc = subprocess.run([cc, "-O1", str(src), "-o", str(bin_path)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr

    eng = RikuneEngine(RikuneConfig(home=tmp_path / "home"))
    try:
        rec = eng.open_sample(bin_path)
        res = eng.batch_decrypt(rec.sha256, "decrypt_inplace", backend="fast")
        assert res.total_call_sites >= 1
        assert any(s.decoded_text == "STACKOK!" for s in res.results), res.model_dump()
    finally:
        eng.close()

