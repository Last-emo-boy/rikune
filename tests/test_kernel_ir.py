"""Unit tests for Lane 3: Kernel, Cloud-Native & Accelerator Bytecode Inspector."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from rikune.static.kernel_ir import (
    KernelIrReport,
    detect_kernel_ir,
    inspect_kernel_ir,
)

# ---------------------------------------------------------------------------
# Binary Synthesis Helpers
# ---------------------------------------------------------------------------


def _build_elf64(
    e_machine: int,
    sections: list[tuple[str, int, int, bytes, int, int]],
    *,
    endian: str = "<",
    e_flags: int = 0,
) -> bytes:
    """Build a minimal valid ELF64 file.

    Each entry in *sections* is ``(name, sh_type, sh_flags, content, sh_link, sh_entsize)``.
    The NULL section (index 0) and ``.shstrtab`` (final section) are added automatically.
    """
    shstrtab = bytearray(b"\x00")
    name_offsets: list[int] = [0]
    for name, *_ in sections:
        name_offsets.append(len(shstrtab))
        shstrtab.extend(name.encode("ascii") + b"\x00")
    shstrtab_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    all_sections: list[tuple[int, int, int, bytes, int, int]] = [
        (0, 0, 0, b"", 0, 0),  # SHT_NULL
    ]
    for idx, (_, sh_type, sh_flags, content, sh_link, sh_entsize) in enumerate(sections, start=1):
        all_sections.append((name_offsets[idx], sh_type, sh_flags, content, sh_link, sh_entsize))
    all_sections.append((shstrtab_name_off, 3, 0, bytes(shstrtab), 0, 0))

    body = bytearray(b"\x00" * 64)
    sec_offsets: list[int] = []
    for _, _, _, content, _, _ in all_sections:
        if not content:
            sec_offsets.append(0)
            continue
        while len(body) % 8 != 0:
            body.append(0)
        sec_offsets.append(len(body))
        body.extend(content)

    while len(body) % 8 != 0:
        body.append(0)
    shoff = len(body)
    shnum = len(all_sections)
    shstrndx = shnum - 1

    for (sh_name, sh_type, sh_flags, content, sh_link, sh_entsize), off in zip(
        all_sections, sec_offsets, strict=True
    ):
        body.extend(
            struct.pack(
                f"{endian}IIQQQQIIQQ",
                sh_name,
                sh_type,
                sh_flags,
                0,  # sh_addr
                off,
                len(content),
                sh_link,
                0,  # sh_info
                8,  # sh_addralign
                sh_entsize,
            )
        )

    ei_data = 1 if endian == "<" else 2
    e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), 2, ei_data, 1]) + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        f"{endian}HHIQQQIHHHHHH",
        1,  # ET_REL
        e_machine,
        1,  # EV_CURRENT
        0,  # e_entry
        0,  # e_phoff
        shoff,
        e_flags,
        64,  # e_ehsize
        0,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        shnum,
        shstrndx,
    )
    body[:64] = ehdr
    return bytes(body)


def _bpf_insn(opcode: int, dst: int, src: int, off: int, imm: int) -> bytes:
    regs = (dst & 0x0F) | ((src & 0x0F) << 4)
    return struct.pack("<BBhi", opcode, regs, off, imm)


def _bpf_ld_imm64(dst: int, imm64: int, *, src: int = 0) -> bytes:
    lo = imm64 & 0xFFFFFFFF
    hi = (imm64 >> 32) & 0xFFFFFFFF
    # Pack unsigned 32-bit halves into signed int32 fields
    lo_s = struct.unpack("<i", struct.pack("<I", lo))[0]
    hi_s = struct.unpack("<i", struct.pack("<I", hi))[0]
    return _bpf_insn(0x18, dst, src, 0, lo_s) + _bpf_insn(0x00, 0, 0, 0, hi_s)


def _build_btf_section() -> bytes:
    """Synthesize a valid ``.BTF`` section with INT, STRUCT, ENUM, FUNC_PROTO, FUNC, VAR, DATASEC."""
    strtab = bytearray(b"\x00")

    def add_str(s: str) -> int:
        if not s:
            return 0
        off = len(strtab)
        strtab.extend(s.encode("ascii") + b"\x00")
        return off

    types = bytearray()

    def add_type(name: str, kind: int, vlen: int, size_or_type: int, extra: bytes = b"") -> None:
        info = ((kind & 0x1F) << 24) | (vlen & 0xFFFF)
        types.extend(struct.pack("<III", add_str(name), info, size_or_type))
        types.extend(extra)

    # type_id 1: BTF_KIND_INT "u32" (size 4, 4B encoding)
    add_type("u32", 1, 0, 4, struct.pack("<I", 32))
    # type_id 2: BTF_KIND_STRUCT "xdp_event" (size 16, vlen=2, 24B members)
    members = struct.pack("<III", add_str("pid"), 1, 0) + struct.pack("<III", add_str("len"), 1, 32)
    add_type("xdp_event", 4, 2, 16, members)
    # type_id 3: BTF_KIND_ENUM "action_kind" (size 4, vlen=2, 16B values)
    enums = struct.pack("<Ii", add_str("XDP_DROP"), 1) + struct.pack("<Ii", add_str("XDP_PASS"), 2)
    add_type("action_kind", 6, 2, 4, enums)
    # type_id 4: BTF_KIND_FUNC_PROTO (anonymous, vlen=1, 8B param)
    add_type("", 13, 1, 1, struct.pack("<II", add_str("ctx"), 1))
    # type_id 5: BTF_KIND_FUNC "xdp_filter" (points to func_proto=4)
    add_type("xdp_filter", 12, 0, 4)
    # type_id 6: BTF_KIND_VAR "events_ringbuf" (type=2, 4B linkage)
    add_type("events_ringbuf", 14, 0, 2, struct.pack("<I", 1))
    # type_id 7: BTF_KIND_DATASEC ".maps" (vlen=1 referencing var type_id=6)
    add_type(".maps", 15, 1, 32, struct.pack("<III", 6, 0, 32))

    hdr = struct.pack(
        "<HBBIIIII",
        0xEB9F,  # magic
        1,  # version
        0,  # flags
        24,  # hdr_len
        0,  # type_off
        len(types),  # type_len
        len(types),  # str_off
        len(strtab),  # str_len
    )
    return hdr + bytes(types) + bytes(strtab)


def _build_fatbin_entry(
    kind: int,
    payload: bytes,
    *,
    sm_arch: int = 89,
    compress_zlib: bool = False,
) -> bytes:
    """Build a 64-byte header CUDA Fatbin entry (optionally zlib-compressed)."""
    uncompressed_size = len(payload)
    flags16 = 0x0101
    flags64 = 0
    raw = payload
    if compress_zlib:
        raw = zlib.compress(payload)
        flags64 |= 0x0010

    # Pad payload to 8-byte alignment
    pad = (-len(raw)) % 8
    padded = raw + b"\x00" * pad

    hdr = bytearray(64)
    struct.pack_into("<HHIQ", hdr, 0x00, kind, flags16, 64, len(padded))
    struct.pack_into("<I", hdr, 0x10, uncompressed_size if compress_zlib else 0)
    struct.pack_into("<I", hdr, 0x1C, sm_arch)
    struct.pack_into("<Q", hdr, 0x28, flags64)
    struct.pack_into("<Q", hdr, 0x30, uncompressed_size if compress_zlib else 0)
    return bytes(hdr) + padded


def _build_fatbin_container(entries: list[bytes]) -> bytes:
    body = b"".join(entries)
    hdr = struct.pack("<IHHQ", 0xBA55ED50, 1, 16, len(body))
    return hdr + body


# ---------------------------------------------------------------------------
# Format 1 Tests: eBPF ELF + Disassembler + BTF
# ---------------------------------------------------------------------------


def test_ebpf_elf_disasm_helpers_and_btf(tmp_path: Path) -> None:
    """Verify EM_BPF detection, eBPF disassembly (incl. LD_IMM64), helper flags, maps, and BTF."""
    xdp_code = b"".join(
        [
            _bpf_ld_imm64(1, 0x1122334455667788, src=1),  # 0x0000: lddw r1, 0x1122334455667788 ; map_fd
            _bpf_insn(0xBF, 2, 10, 0, 0),  # 0x0002: mov r2, r10
            _bpf_insn(0x07, 2, 0, 0, -8),  # 0x0003: add r2, -8
            _bpf_insn(0x7B, 10, 1, -8, 0),  # 0x0004: stxdw [r10-8], r1
            _bpf_insn(0x79, 3, 10, -8, 0),  # 0x0005: ldxdw r3, [r10-8]
            _bpf_insn(0x85, 0, 0, 0, 1),  # 0x0006: call bpf_map_lookup_elem
            _bpf_insn(0x15, 0, 0, 2, 0),  # 0x0007: jeq r0, 0, +2
            _bpf_insn(0x85, 0, 0, 0, 36),  # 0x0008: call bpf_probe_write_user (HIGH)
            _bpf_insn(0x85, 0, 0, 0, 58),  # 0x0009: call bpf_override_return (HIGH)
            _bpf_insn(0xB7, 0, 0, 0, 2),  # 0x000a: mov r0, 2
            _bpf_insn(0x95, 0, 0, 0, 0),  # 0x000b: exit
        ]
    )

    # Build .strtab (section index 4) and .symtab (section index 5) referencing maps (section index 2)
    strtab = b"\x00packet_counts\x00"
    sym_null = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    sym_map = struct.pack("<IBBHQQ", 1, (1 << 4) | 1, 0, 2, 0, 32)  # STB_GLOBAL | STT_OBJECT, shndx=2
    symtab = sym_null + sym_map

    elf_bytes = _build_elf64(
        e_machine=247,  # EM_BPF
        sections=[
            ("xdp", 1, 0x6, xdp_code, 0, 0),  # idx 1: SHF_ALLOC | SHF_EXECINSTR
            ("maps", 1, 0x3, b"\x00" * 32, 0, 0),  # idx 2
            ("license", 1, 0x2, b"GPL\x00", 0, 0),  # idx 3
            (".strtab", 3, 0x0, strtab, 0, 0),  # idx 4
            (".symtab", 2, 0x0, symtab, 4, 24),  # idx 5 -> sh_link=4 (.strtab)
            (".BTF", 1, 0x0, _build_btf_section(), 0, 0),  # idx 6
        ],
    )
    ebpf_path = tmp_path / "filter.bpf.o"
    ebpf_path.write_bytes(elf_bytes)

    assert detect_kernel_ir(ebpf_path) == "ebpf_elf"

    report = inspect_kernel_ir(ebpf_path)
    assert isinstance(report, KernelIrReport)
    assert report.detected is True
    assert report.artifact_type == "ebpf_elf"
    assert report.arch_or_target == "bpfel"

    # Program disassembly & helper resolution
    assert len(report.ebpf_programs) == 1
    prog = report.ebpf_programs[0]
    assert prog.section == "xdp"
    assert prog.insn_count == 11
    assert prog.helpers_called == [
        "bpf_map_lookup_elem",
        "bpf_probe_write_user",
        "bpf_override_return",
    ]
    assert prog.privileged_helpers == ["bpf_probe_write_user", "bpf_override_return"]
    assert any("lddw r1, 0x1122334455667788" in line for line in prog.disasm_preview)
    assert any("stxdw [r10-8], r1" in line for line in prog.disasm_preview)
    assert any("ldxdw r3, [r10-8]" in line for line in prog.disasm_preview)
    assert any("call bpf_map_lookup_elem" in line for line in prog.disasm_preview)
    assert any("call bpf_probe_write_user" in line for line in prog.disasm_preview)
    assert prog.disasm_preview[-1].endswith("exit")

    # High-severity findings for privileged helpers
    priv_findings = [f for f in report.findings if f.kind == "ebpf_privileged_helper"]
    assert len(priv_findings) == 2
    assert all(f.severity == "high" for f in priv_findings)

    # Maps recovered from both .symtab and .BTF DATASEC
    assert "packet_counts" in report.ebpf_maps
    assert "events_ringbuf" in report.ebpf_maps

    # BTF type graph decoded accurately across every trailing payload size
    btf_by_name = {t.name: t for t in report.btf_types}
    assert btf_by_name["u32"].kind == "int"
    assert btf_by_name["u32"].size == 4
    assert btf_by_name["xdp_event"].kind == "struct"
    assert btf_by_name["xdp_event"].size == 16
    assert btf_by_name["action_kind"].kind == "enum"
    assert btf_by_name["xdp_filter"].kind == "func"
    assert btf_by_name["events_ringbuf"].kind == "var"
    assert btf_by_name[".maps"].kind == "datasec"


# ---------------------------------------------------------------------------
# Format 2 Tests: Raw & Wrapped LLVM Bitcode (.bc)
# ---------------------------------------------------------------------------


def test_llvm_bitcode_raw_and_wrapped(tmp_path: Path) -> None:
    """Verify raw BC\\xc0\\xde and Darwin 0x0B17C0DE wrapper parsing and target triple extraction."""
    raw_stream = (
        b"BC\xc0\xde\x35\x14\x00\x00\x05\x00\x00\x00"
        b"\x00nvptx64-nvidia-cuda\x00"
        b"e-i64:64-i128:128-v16:16-v32:32-n16:32:64\x00"
        b"clang version 18.1.8\x00"
        b"_Z12launchKernelPf\x00compute_checksum\x00"
    )
    raw_bc = tmp_path / "device.bc"
    raw_bc.write_bytes(raw_stream)

    assert detect_kernel_ir(raw_bc) == "llvm_bitcode"
    raw_report = inspect_kernel_ir(raw_bc)
    assert raw_report.detected is True
    assert raw_report.artifact_type == "llvm_bitcode"
    assert raw_report.arch_or_target == "nvptx64-nvidia-cuda"
    assert raw_report.llvm_metadata["wrapped"] is False
    assert raw_report.llvm_metadata["target_triple"] == "nvptx64-nvidia-cuda"
    assert "clang version 18.1.8" in raw_report.llvm_metadata["producer"]
    assert "_Z12launchKernelPf" in raw_report.llvm_metadata["symbols"]
    assert "compute_checksum" in raw_report.llvm_metadata["symbols"]

    # Wrapped Darwin LLVM bitcode (0x0B17C0DE + 20-byte header)
    inner_bc = (
        b"BC\xc0\xde\x21\x0c\x00\x00"
        b"\x00aarch64-apple-darwin\x00"
        b"Apple clang version 16.0.0\x00"
        b"verify_signature\x00"
    )
    wrapper_hdr = struct.pack("<IIIII", 0x0B17C0DE, 0, 20, len(inner_bc), 0x0100000C)
    wrapped_bc = tmp_path / "darwin_wrapped.bc"
    wrapped_bc.write_bytes(wrapper_hdr + inner_bc)

    assert detect_kernel_ir(wrapped_bc) == "llvm_bitcode"
    wrapped_report = inspect_kernel_ir(wrapped_bc)
    assert wrapped_report.detected is True
    assert wrapped_report.artifact_type == "llvm_bitcode"
    assert wrapped_report.arch_or_target == "aarch64-apple-darwin"
    assert wrapped_report.llvm_metadata["wrapped"] is True
    assert wrapped_report.llvm_metadata["bitcode_offset"] == 20
    assert wrapped_report.llvm_metadata["bitcode_size"] == len(inner_bc)
    assert wrapped_report.llvm_metadata["cpu_name"] == "arm64"
    assert "Apple clang version 16.0.0" in wrapped_report.llvm_metadata["producer"]


def test_llvm_bitcode_bitshifted_triple_recovery(tmp_path: Path) -> None:
    """Verify LLVM target triple recovery even when bit-shifted inside a bitstream."""
    plain = b"   x86_64-unknown-linux-gnu   clang version 19.1.0   "
    # Shift payload left by 3 bits (simulating unaligned bitstream encoding)
    bits = int.from_bytes(plain, "little") << 3
    shifted = bits.to_bytes(len(plain) + 1, "little")
    bc_path = tmp_path / "shifted.bc"
    bc_path.write_bytes(b"BC\xc0\xde\x00\x00" + shifted)

    report = inspect_kernel_ir(bc_path)
    assert report.detected is True
    assert report.arch_or_target == "x86_64-unknown-linux-gnu"
    assert "clang version 19.1.0" in report.llvm_metadata["producer"]


# ---------------------------------------------------------------------------
# Format 3 Tests: CUDA Fatbin (Standalone + Embedded ELF) & Standalone PTX
# ---------------------------------------------------------------------------


def test_cuda_fatbin_standalone_and_embedded_elf(tmp_path: Path) -> None:
    """Verify standalone Fatbin (plain + zlib PTX) and ELF-embedded .nv_fatbin inspection."""
    ptx_plain = (
        b".version 8.0\n"
        b".target sm_89\n"
        b".address_size 64\n\n"
        b".visible .entry matrix_mul_kernel(\n"
        b"    .param .u64 A,\n"
        b"    .param .u64 B\n"
        b")\n{\n    ret;\n}\n"
        b".entry helper_reduce_kernel()\n{\n    ret;\n}\n"
    )

    ptx_compressed = (
        b".version 7.8\n"
        b".target sm_80\n"
        b".address_size 64\n\n"
        b".visible .entry fused_softmax_kernel(.param .u64 x)\n{\n    ret;\n}\n"
    )

    fatbin_bytes = _build_fatbin_container(
        [
            _build_fatbin_entry(1, ptx_plain, sm_arch=89, compress_zlib=False),
            _build_fatbin_entry(1, ptx_compressed, sm_arch=80, compress_zlib=True),
        ]
    )

    # 1. Standalone Fatbin
    fatbin_path = tmp_path / "kernels.fatbin"
    fatbin_path.write_bytes(fatbin_bytes)

    assert detect_kernel_ir(fatbin_path) == "cuda_fatbin"
    fb_report = inspect_kernel_ir(fatbin_path)
    assert fb_report.detected is True
    assert fb_report.artifact_type == "cuda_fatbin"
    assert fb_report.arch_or_target == "sm_89, sm_80"
    assert len(fb_report.cuda_entries) == 2

    e0, e1 = fb_report.cuda_entries
    assert e0.kind == "ptx"
    assert e0.sm_arch == "sm_89"
    assert e0.compressed is False
    assert e0.kernels == ["matrix_mul_kernel", "helper_reduce_kernel"]

    assert e1.kind == "ptx"
    assert e1.sm_arch == "sm_80"
    assert e1.compressed is True
    assert e1.kernels == ["fused_softmax_kernel"]

    # 2. Normal x86_64 ELF carrying embedded .nv_fatbin section
    single_fatbin = _build_fatbin_container(
        [_build_fatbin_entry(1, ptx_plain, sm_arch=89, compress_zlib=False)]
    )
    cuda_elf_bytes = _build_elf64(
        e_machine=62,  # EM_X86_64
        sections=[
            (".text", 1, 0x6, b"\xc3" * 16, 0, 0),
            (".nv_fatbin", 1, 0x2, single_fatbin, 0, 0),
        ],
    )
    cuda_elf_path = tmp_path / "cuda_host.elf"
    cuda_elf_path.write_bytes(cuda_elf_bytes)

    assert detect_kernel_ir(cuda_elf_path) == "cuda_fatbin"
    elf_fb_report = inspect_kernel_ir(cuda_elf_path)
    assert elf_fb_report.detected is True
    assert elf_fb_report.artifact_type == "cuda_fatbin"
    assert elf_fb_report.arch_or_target == "sm_89"
    assert len(elf_fb_report.cuda_entries) == 1
    assert "matrix_mul_kernel" in elf_fb_report.cuda_entries[0].kernels


def test_standalone_ptx_detection_and_inspection(tmp_path: Path) -> None:
    """Verify standalone PTX text detection and GPU kernel extraction."""
    ptx_path = tmp_path / "hopper.ptx"
    ptx_path.write_text(
        "// Generated by NVIDIA NVVM Compiler\n"
        ".version 8.2\n"
        ".target sm_90\n"
        ".address_size 64\n\n"
        ".visible .entry gemm_hopper_kernel(.param .u64 ptr)\n"
        "{\n"
        "    ret;\n"
        "}\n",
        encoding="utf-8",
    )

    assert detect_kernel_ir(ptx_path) == "ptx"
    report = inspect_kernel_ir(ptx_path)
    assert report.detected is True
    assert report.artifact_type == "ptx"
    assert report.arch_or_target == "sm_90"
    assert len(report.cuda_entries) == 1
    assert report.cuda_entries[0].kernels == ["gemm_hopper_kernel"]


# ---------------------------------------------------------------------------
# Negative & Edge-Case Tests
# ---------------------------------------------------------------------------


def _build_minimal_pe(sections: list[tuple[str, bytes]]) -> bytes:
    """Build a minimal valid PE header + COFF section table for testing."""
    e_lfanew = 0x80
    opt_hdr_size = 0x10
    sec_table_off = e_lfanew + 24 + opt_hdr_size
    data_start = ((sec_table_off + len(sections) * 40 + 511) // 512) * 512

    buf = bytearray(data_start)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, e_lfanew + 4, 0x8664)  # IMAGE_FILE_MACHINE_AMD64
    struct.pack_into("<H", buf, e_lfanew + 6, len(sections))
    struct.pack_into("<H", buf, e_lfanew + 20, opt_hdr_size)

    for i, (name, content) in enumerate(sections):
        raw_ptr = len(buf)
        buf.extend(content)
        while len(buf) % 512 != 0:
            buf.append(0)
        off = sec_table_off + i * 40
        name_bytes = name.encode("ascii")[:8].ljust(8, b"\x00")
        buf[off : off + 8] = name_bytes
        struct.pack_into("<II", buf, off + 16, len(content), raw_ptr)

    return bytes(buf)


def test_cuda_cubin_and_pe_embedded_fatbin(tmp_path: Path) -> None:
    """Verify CUBIN ELF entry inside Fatbin, PE-embedded .nv_fatb, and normal PE negative check."""
    # Synthesize a CUBIN ELF (EM_CUDA=190, e_flags=86 -> sm_86) with a kernel function symbol
    cubin_strtab = b"\x00conv2d_cubin_kernel\x00"
    cubin_symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
        "<IBBHQQ", 1, (1 << 4) | 2, 0, 1, 0, 16
    )
    cubin_elf = _build_elf64(
        e_machine=190,
        e_flags=86,
        sections=[
            (".text.conv2d_cubin_kernel", 1, 0x6, b"\x00" * 16, 0, 0),
            (".strtab", 3, 0x0, cubin_strtab, 0, 0),
            (".symtab", 2, 0x0, cubin_symtab, 2, 24),
        ],
    )
    fatbin = _build_fatbin_container([_build_fatbin_entry(2, cubin_elf, sm_arch=86)])

    cuda_pe = tmp_path / "cuda_plugin.dll"
    cuda_pe.write_bytes(_build_minimal_pe([(".text", b"\xc3" * 16), (".nv_fatb", fatbin)]))
    assert detect_kernel_ir(cuda_pe) == "cuda_fatbin"
    pe_report = inspect_kernel_ir(cuda_pe)
    assert pe_report.detected is True
    assert pe_report.arch_or_target == "sm_86"
    assert len(pe_report.cuda_entries) == 1
    assert pe_report.cuda_entries[0].kind == "cubin_elf"
    assert "conv2d_cubin_kernel" in pe_report.cuda_entries[0].kernels

    # Normal PE must not be falsely detected
    normal_pe = tmp_path / "normal.exe"
    normal_pe.write_bytes(_build_minimal_pe([(".text", b"\xc3" * 16), (".rdata", b"hello\x00")]))
    assert detect_kernel_ir(normal_pe) is None
    assert inspect_kernel_ir(normal_pe).detected is False


def test_normal_x86_64_elf_not_detected(tmp_path: Path) -> None:
    """Normal x86_64 ELF without .nv_fatbin must return None / detected=False."""
    elf_bytes = _build_elf64(
        e_machine=62,  # EM_X86_64
        sections=[
            (".text", 1, 0x6, b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3", 0, 0),
            (".rodata", 1, 0x2, b"hello world\x00", 0, 0),
        ],
    )
    elf_path = tmp_path / "normal_x64.elf"
    elf_path.write_bytes(elf_bytes)

    assert detect_kernel_ir(elf_path) is None
    report = inspect_kernel_ir(elf_path)
    assert report.detected is False
    assert report.artifact_type == "none"


def test_non_matching_and_malformed_inputs(tmp_path: Path) -> None:
    """Verify zero false positives on Mach-O/plain text and graceful handling of empty/missing files."""
    # Mach-O 64-bit little-endian stub
    macho = tmp_path / "sample.macho"
    macho.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 60)
    assert detect_kernel_ir(macho) is None

    # Plain text file
    txt = tmp_path / "notes.txt"
    txt.write_text("just a regular text file\n", encoding="utf-8")
    assert detect_kernel_ir(txt) is None

    # Empty & missing files
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert detect_kernel_ir(empty) is None
    assert inspect_kernel_ir(empty).detected is False

    missing = tmp_path / "does_not_exist.bin"
    assert detect_kernel_ir(missing) is None
    assert inspect_kernel_ir(missing).detected is False

    # Truncated BPF_LD_IMM64 & malformed .BTF inside EM_BPF must not crash
    truncated_ebpf = _build_elf64(
        e_machine=247,
        sections=[
            ("kprobe/do_sys_openat2", 1, 0x6, _bpf_insn(0x18, 1, 0, 0, 42), 0, 0),
            (".BTF", 1, 0x0, struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, 100, 0, 0), 0, 0),
        ],
    )
    trunc_path = tmp_path / "truncated.bpf.o"
    trunc_path.write_bytes(truncated_ebpf)
    report = inspect_kernel_ir(trunc_path)
    assert report.detected is True
    assert report.artifact_type == "ebpf_elf"
    assert len(report.ebpf_programs) == 1
    assert "truncated" in report.ebpf_programs[0].disasm_preview[0]
    assert any(f.kind == "ebpf_kernel_hook" for f in report.findings)
