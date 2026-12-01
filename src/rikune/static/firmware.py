"""Zero-dependency embedded firmware image inspector (U-Boot uImage, SquashFS v4, FDT, CPIO)."""

from __future__ import annotations

import struct
import zlib
from typing import Any

_SQUASHFS_COMPRESSIONS: dict[int, str] = {
    1: "gzip",
    2: "lzma",
    3: "lzo",
    4: "xz",
    5: "lz4",
    6: "zstd",
}

_UIMAGE_ARCH: dict[int, str] = {
    2: "arm",
    3: "x86",
    5: "mips",
    7: "powerpc",
    22: "arm64",
    26: "riscv",
}

_UIMAGE_COMP: dict[int, str] = {
    0: "none",
    1: "gzip",
    2: "bzip2",
    3: "lzma",
    4: "lzo",
    5: "lz4",
    6: "zstd",
}


def inspect_firmware_bytes(data: bytes, *, max_entries: int = 32) -> dict[str, Any] | None:
    """Scan raw firmware bytes for U-Boot uImage, SquashFS v4, FDT, and CPIO headers."""
    if len(data) < 64:
        return None

    uimages: list[dict[str, Any]] = []
    squashfs_list: list[dict[str, Any]] = []
    fdts: list[dict[str, Any]] = []
    cpio_entries: list[dict[str, Any]] = []

    # 1. U-Boot legacy uImage (CRC32-verified header)
    pos = 0
    while len(uimages) < max_entries:
        idx = data.find(b"\x27\x05\x19\x56", pos)
        if idx == -1 or idx + 64 > len(data):
            break
        pos = idx + 4
        _, expected_hcrc, ih_time, ih_size, ih_load, ih_ep, _, ih_os, ih_arch, ih_type, ih_comp = (
            struct.unpack_from(">IIIIIIIBBBB", data, idx)
        )
        if ih_size == 0 or idx + 64 + ih_size > len(data):
            continue
        if ih_os > 30 or ih_arch > 35 or ih_type == 0 or ih_type > 45 or ih_comp > 6:
            continue
        hdr = bytearray(data[idx : idx + 64])
        hdr[4:8] = b"\x00\x00\x00\x00"
        if (zlib.crc32(hdr) & 0xFFFFFFFF) != expected_hcrc:
            continue
        name = data[idx + 32 : idx + 64].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        uimages.append(
            {
                "offset": idx,
                "offset_hex": hex(idx),
                "name": name,
                "arch": _UIMAGE_ARCH.get(ih_arch, f"arch_{ih_arch}"),
                "compression": _UIMAGE_COMP.get(ih_comp, f"comp_{ih_comp}"),
                "payload_size": int(ih_size),
                "load_address": hex(ih_load),
                "entry_point": hex(ih_ep),
                "timestamp": int(ih_time),
            }
        )
        pos = idx + 64

    # 2. SquashFS v4 superblocks (LE `hsqs` and BE `sqsh`)
    for magic, endian in ((b"hsqs", "<"), (b"sqsh", ">")):
        pos = 0
        while len(squashfs_list) < max_entries:
            idx = data.find(magic, pos)
            if idx == -1 or idx + 96 > len(data):
                break
            pos = idx + 4
            inodes, mtime, block_size, _, comp, block_log, _, _, v_maj, v_min = struct.unpack_from(
                f"{endian}IIIIHHHHHH", data, idx + 4
            )
            if v_maj != 4 or v_min > 2 or inodes == 0 or not (1 <= comp <= 6):
                continue
            if block_size < 4096 or block_size > (1 << 20) or (1 << block_log) != block_size:
                continue
            bytes_used = struct.unpack_from(f"{endian}Q", data, idx + 40)[0]
            if bytes_used < 96 or idx + bytes_used > len(data):
                continue
            squashfs_list.append(
                {
                    "offset": idx,
                    "offset_hex": hex(idx),
                    "endianness": "little" if endian == "<" else "big",
                    "inodes": int(inodes),
                    "block_size": int(block_size),
                    "compression": _SQUASHFS_COMPRESSIONS.get(comp, f"comp_{comp}"),
                    "bytes_used": int(bytes_used),
                    "mtime": int(mtime),
                }
            )
            pos = idx + 96

    # 3. Flattened Device Tree (FDT / DTB)
    pos = 0
    while len(fdts) < max_entries:
        idx = data.find(b"\xd0\x0d\xfe\xed", pos)
        if idx == -1 or idx + 40 > len(data):
            break
        pos = idx + 4
        _, totalsize, off_struct, off_strings, _, version, last_comp = struct.unpack_from(
            ">IIIIIII", data, idx
        )
        if (
            40 <= totalsize <= len(data) - idx
            and version in (16, 17)
            and last_comp <= version
            and 40 <= off_struct < totalsize
            and 40 <= off_strings < totalsize
        ):
            fdts.append(
                {
                    "offset": idx,
                    "offset_hex": hex(idx),
                    "total_size": int(totalsize),
                    "version": int(version),
                }
            )
            pos = idx + totalsize

    # 4. CPIO SVR4 newc (`070701`) member listing (up to 64 files)
    cpio_pos = data.find(b"070701")
    if cpio_pos != -1 and cpio_pos + 110 <= len(data):
        cur = cpio_pos
        while cur + 110 <= len(data) and len(cpio_entries) < 64:
            if data[cur : cur + 6] != b"070701":
                break
            hdr_hex = data[cur + 6 : cur + 110]
            if not all(b in b"0123456789abcdefABCDEF" for b in hdr_hex):
                break
            try:
                mode = int(data[cur + 14 : cur + 22], 16)
                filesize = int(data[cur + 54 : cur + 62], 16)
                namesize = int(data[cur + 94 : cur + 102], 16)
            except ValueError:
                break
            name_start = cur + 110
            name_end = name_start + namesize
            if namesize == 0 or name_end > len(data):
                break
            filename = data[name_start:name_end].rstrip(b"\x00").decode("utf-8", errors="replace")
            if filename == "TRAILER!!!":
                break
            data_start = (name_end + 3) & ~3
            data_end = data_start + filesize
            if data_end > len(data):
                break
            is_elf = filesize >= 4 and data[data_start : data_start + 4] == b"\x7fELF"
            cpio_entries.append(
                {
                    "path": filename,
                    "size": filesize,
                    "mode": oct(mode),
                    "data_offset": data_start,
                    "is_elf": is_elf,
                }
            )
            cur = (data_end + 3) & ~3

    if not (uimages or squashfs_list or fdts or cpio_entries):
        return None

    return {
        "uimages": uimages,
        "squashfs": squashfs_list,
        "fdts": fdts,
        "cpio_files": cpio_entries,
    }
