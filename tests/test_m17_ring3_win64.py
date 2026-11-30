"""Tests for Win64 Ring-3 GDT, KUSER_SHARED_DATA, TEB/TLS, synthetic bcrypt.dll, and CRT/C++ stubs."""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Callable

import pytest
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, Uc
from unicorn.x86_const import (
    UC_X86_REG_CS,
    UC_X86_REG_DS,
    UC_X86_REG_ES,
    UC_X86_REG_MXCSR,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RSP,
    UC_X86_REG_SS,
)

from rikune.verify.peb import (
    BCRYPT_EXPORTS,
    INIT_THREAD_EPOCH_DEFAULT,
    KERNEL32_EXPORTS,
    KUSER_SHARED_DATA_ADDR,
    NTDLL_EXPORTS,
    SYNTHETIC_BCRYPT_BASE_64,
    SYNTHETIC_DLL_IMAGE_SIZE,
    SYNTHETIC_KERNEL32_BASE_64,
    SYNTHETIC_NTDLL_BASE_64,
    SYNTHETIC_TRAMPOLINE_RVA,
    SYNTHETIC_TRAMPOLINE_STRIDE,
    setup_windows_peb,
)
from rikune.verify.stubs import StubEngine, normalize_symbol_name
from rikune.verify.unicorn_emu import emulate_bytes


def _make_map_helper(uc: Uc) -> Callable[[int, int], None]:
    mapped: list[tuple[int, int]] = []

    def _map(start: int, size: int) -> None:
        p_start = start & ~0xFFF
        p_end = ((start + max(1, size) + 0xFFF) // 0x1000) * 0x1000
        if any(a <= p_start and p_end <= b for a, b in mapped):
            return
        uc.mem_map(p_start, p_end - p_start, UC_PROT_ALL)
        mapped.append((p_start, p_end))

    return _map


def _setup_x64_harness(
    *,
    on_mem_write: Callable[[int, int], None] | None = None,
) -> tuple[Uc, StubEngine, Callable[..., int], int, int]:
    """Create a standalone Win64 Unicorn + StubEngine harness with an `_invoke` helper."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    map_fn = _make_map_helper(uc)

    code_base = 0x10000
    data_base = 0x20000
    stack_base = 0x70000
    heap_base = 0x80000
    sentinel = 0xB0000
    for addr, sz in (
        (code_base, 0x1000),
        (data_base, 0x4000),
        (stack_base, 0x4000),
        (heap_base, 0x20000),
        (sentinel, 0x1000),
    ):
        map_fn(addr, sz)

    engine = StubEngine(
        uc,
        arch="x86_64",
        calling_convention="win64",
        is_64=True,
        heap_cursor=heap_base,
        heap_end=heap_base + 0x20000,
        map_range=map_fn,
        image_base=0x140000000,
        on_mem_write=on_mem_write,
    )
    engine.setup_peb(
        image_base=0x140000000,
        stack_base=stack_base,
        stack_top=stack_base + 0x4000,
    )

    # call rax; ret
    uc.mem_write(code_base, bytes.fromhex("ffd0c3"))

    def _invoke(
        target: int,
        rcx: int = 0,
        rdx: int = 0,
        r8: int = 0,
        r9: int = 0,
        stack_args: tuple[int, ...] = (),
    ) -> int:
        sp = stack_base + 0x3000
        # Caller's return address sits at [sp]; callee shadow space at [sp-0x08..],
        # wait: `call rax` pushes rip onto [sp-8], so args 4+ live at [sp+0x20], [sp+0x28], ...
        # Before `call rax`: [sp] = sentinel, and `call rax` pushes ret addr at sp-8,
        # so inside callee RSP = sp - 8, and callee reads arg4 at RSP + 0x28 = sp + 0x20.
        uc.mem_write(sp, struct.pack("<Q", sentinel))
        for i, val in enumerate(stack_args):
            uc.mem_write(sp + 0x20 + i * 8, struct.pack("<Q", val))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RAX, target)
        uc.reg_write(UC_X86_REG_RCX, rcx)
        uc.reg_write(UC_X86_REG_RDX, rdx)
        uc.reg_write(UC_X86_REG_R8, r8)
        uc.reg_write(UC_X86_REG_R9, r9)
        uc.emu_start(code_base, sentinel, count=100)
        return int(uc.reg_read(UC_X86_REG_RAX))

    return uc, engine, _invoke, data_base, heap_base


# ---------------------------------------------------------------------------
# 1. Win64 Ring-3 GDT (CS=0x33, SS=0x2B) and MXCSR
# ---------------------------------------------------------------------------


def test_win64_ring3_gdt_cs_ss_and_mxcsr() -> None:
    """Verify CS&3 == 3, SS&3 == 3 (0x303), segment selectors, and MXCSR == 0x1F80."""
    # mov ax, cs; and eax, 3; mov dx, ss; and edx, 3; shl edx, 8; or eax, edx; ret
    code = bytes.fromhex("668cc883e003668cd283e203c1e20809d0c3")
    res = emulate_bytes(code, arch="x86_64", calling_convention="win64")
    assert res.ok is True, res.error
    assert res.return_value == 0x303

    # Verify MXCSR is initialized to 0x1F80 via stmxcsr [rsp-4]; mov eax, [rsp-4]; ret
    mxcsr_code = bytes.fromhex("0fae5c24fc8b4424fcc3")
    res_mxcsr = emulate_bytes(mxcsr_code, arch="x86_64", calling_convention="win64")
    assert res_mxcsr.ok is True, res_mxcsr.error
    assert res_mxcsr.return_value == 0x1F80

    # Also verify exact selectors directly on a fresh Uc
    uc, _engine, _invoke, _data, _heap = _setup_x64_harness()
    assert int(uc.reg_read(UC_X86_REG_CS)) == 0x33
    assert int(uc.reg_read(UC_X86_REG_SS)) == 0x2B
    assert int(uc.reg_read(UC_X86_REG_DS)) == 0x2B
    assert int(uc.reg_read(UC_X86_REG_ES)) == 0x2B
    assert int(uc.reg_read(UC_X86_REG_MXCSR)) == 0x1F80


# ---------------------------------------------------------------------------
# 2. KUSER_SHARED_DATA at 0x7FFE0000
# ---------------------------------------------------------------------------


def test_kuser_shared_data_nt_major_version_and_fields() -> None:
    """Verify x86_64 code reading [0x7ffe026c] gets NtMajorVersion == 10 and other Win10 fields."""
    # mov eax, dword ptr [0x7ffe026c]; ret
    code = bytes.fromhex("8b04256c02fe7fc3")
    res = emulate_bytes(
        code,
        arch="x86_64",
        calling_convention="win64",
        read_memory={"kuser": (KUSER_SHARED_DATA_ADDR, 0x330)},
    )
    assert res.ok is True, res.error
    assert res.return_value == 10

    kuser = bytes.fromhex(res.memory_reads["kuser"]["hex"])
    assert struct.unpack_from("<I", kuser, 0x004)[0] == 0x0FA0_0000  # TickCountMultiplier
    assert struct.unpack_from("<I", kuser, 0x260)[0] == 19045  # NtBuildNumber
    assert struct.unpack_from("<I", kuser, 0x264)[0] == 1  # NtProductType (WinNt)
    assert struct.unpack_from("<I", kuser, 0x26C)[0] == 10  # NtMajorVersion
    assert struct.unpack_from("<I", kuser, 0x270)[0] == 0  # NtMinorVersion
    assert struct.unpack_from("<Q", kuser, 0x320)[0] == 10_000  # TickCountQuad


# ---------------------------------------------------------------------------
# 3. TEB StackBase/StackLimit and TEB+0x58 TLS + _Init_thread_epoch
# ---------------------------------------------------------------------------


def test_teb_tls_pointer_and_init_thread_epoch_and_stack_bounds() -> None:
    """Verify TEB+0x58 -> tls_slot_0 -> +0x18 == 0x80000000 and non-zero stack bounds."""
    # mov rax, gs:[0x58]    ; ThreadLocalStoragePointer
    # mov rax, [rax]        ; tls_slot_0
    # mov eax, [rax+0x18]   ; _Init_thread_epoch (INT_MIN)
    # mov rdx, gs:[0x08]    ; StackBase
    # mov rcx, gs:[0x10]    ; StackLimit
    # ret
    code = bytes.fromhex(
        "65488b042558000000"
        "488b00"
        "8b4018"
        "65488b142508000000"
        "65488b0c2510000000"
        "c3"
    )
    res = emulate_bytes(code, arch="x86_64", calling_convention="win64")
    assert res.ok is True, res.error
    assert res.return_value == INIT_THREAD_EPOCH_DEFAULT == 0x8000_0000
    assert res.registers["rdx"] > res.registers["rcx"] > 0

    # Also verify default stack bounds when setup_windows_peb is called without stack_base/stack_top
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    layout = setup_windows_peb(uc, is_64=True, map_range=_make_map_helper(uc))
    stack_base_val = struct.unpack("<Q", bytes(uc.mem_read(layout.teb_addr + 0x08, 8)))[0]
    stack_limit_val = struct.unpack("<Q", bytes(uc.mem_read(layout.teb_addr + 0x10, 8)))[0]
    assert stack_base_val > stack_limit_val > 0
    assert layout.tls_addr != 0


# ---------------------------------------------------------------------------
# 4. Synthetic bcrypt.dll + Real SHA-256 / HMAC / Properties / SRWLock E2E
# ---------------------------------------------------------------------------


def test_bcrypt_sha256_and_hmac_e2e_in_unicorn() -> None:
    """Run real SHA-256 and HMAC-SHA256 via BCrypt* stubs and verify digests match hashlib/hmac."""
    writes: list[tuple[int, int]] = []
    uc, engine, invoke, data_base, _heap_base = _setup_x64_harness(
        on_mem_write=lambda addr, size: writes.append((addr, size))
    )

    # Verify bcrypt.dll PE header and exports are mapped at SYNTHETIC_BCRYPT_BASE_64
    bcrypt_hdr = bytes(uc.mem_read(SYNTHETIC_BCRYPT_BASE_64, 0x100))
    assert bcrypt_hdr[0:2] == b"MZ"
    assert engine.peb_layout is not None
    assert engine.peb_layout.modules["bcrypt.dll"] == SYNTHETIC_BCRYPT_BASE_64

    # Resolve export trampolines directly from bcrypt.dll to test trampoline -> stub dispatch
    def _bcrypt_tramp(api_name: str) -> int:
        idx = BCRYPT_EXPORTS.index(api_name)
        return SYNTHETIC_BCRYPT_BASE_64 + SYNTHETIC_TRAMPOLINE_RVA + idx * SYNTHETIC_TRAMPOLINE_STRIDE

    w_sha256 = data_base + 0x000
    w_digest_len = data_base + 0x040
    w_obj_len = data_base + 0x080
    h_alg_out = data_base + 0x100
    h_hash_out = data_base + 0x110
    prop_out = data_base + 0x120
    pcb_out = data_base + 0x130
    msg_buf = data_base + 0x200
    digest_out = data_base + 0x300
    key_buf = data_base + 0x380
    hmac_out = data_base + 0x400
    rng_out = data_base + 0x480

    uc.mem_write(w_sha256, "SHA256".encode("utf-16le") + b"\x00\x00")
    uc.mem_write(w_digest_len, "HashDigestLength".encode("utf-16le") + b"\x00\x00")
    uc.mem_write(w_obj_len, "ObjectLength".encode("utf-16le") + b"\x00\x00")
    uc.mem_write(msg_buf, b"hello")
    uc.mem_write(key_buf, b"super-secret-key")

    # 1. Plain SHA-256: Open -> GetProperty -> CreateHash -> HashData -> FinishHash -> Destroy -> Close
    assert invoke(_bcrypt_tramp("BCryptOpenAlgorithmProvider"), h_alg_out, w_sha256, 0, 0) == 0
    h_alg = struct.unpack("<Q", bytes(uc.mem_read(h_alg_out, 8)))[0]
    assert h_alg != 0

    assert (
        invoke(
            _bcrypt_tramp("BCryptGetProperty"),
            h_alg,
            w_digest_len,
            prop_out,
            4,
            stack_args=(pcb_out, 0),
        )
        == 0
    )
    assert struct.unpack("<I", bytes(uc.mem_read(prop_out, 4)))[0] == 32
    assert struct.unpack("<I", bytes(uc.mem_read(pcb_out, 4)))[0] == 4

    assert (
        invoke(
            _bcrypt_tramp("BCryptGetProperty"),
            h_alg,
            w_obj_len,
            prop_out,
            4,
            stack_args=(pcb_out, 0),
        )
        == 0
    )
    assert struct.unpack("<I", bytes(uc.mem_read(prop_out, 4)))[0] == 0x200

    assert (
        invoke(
            _bcrypt_tramp("BCryptCreateHash"),
            h_alg,
            h_hash_out,
            0,
            0,
            stack_args=(0, 0, 0),
        )
        == 0
    )
    h_hash = struct.unpack("<Q", bytes(uc.mem_read(h_hash_out, 8)))[0]
    assert h_hash != 0

    assert invoke(_bcrypt_tramp("BCryptHashData"), h_hash, msg_buf, 5, 0) == 0
    assert invoke(_bcrypt_tramp("BCryptFinishHash"), h_hash, digest_out, 32, 0) == 0
    assert bytes(uc.mem_read(digest_out, 32)) == hashlib.sha256(b"hello").digest()
    assert (digest_out, 32) in writes

    assert invoke(_bcrypt_tramp("BCryptDestroyHash"), h_hash) == 0
    assert invoke(_bcrypt_tramp("BCryptCloseAlgorithmProvider"), h_alg, 0) == 0

    # 2. HMAC-SHA256 (dwFlags = 0x8 + secret key in BCryptCreateHash)
    assert invoke(_bcrypt_tramp("BCryptOpenAlgorithmProvider"), h_alg_out, w_sha256, 0, 0x8) == 0
    h_hmac_alg = struct.unpack("<Q", bytes(uc.mem_read(h_alg_out, 8)))[0]
    assert (
        invoke(
            _bcrypt_tramp("BCryptCreateHash"),
            h_hmac_alg,
            h_hash_out,
            0,
            0,
            stack_args=(key_buf, len(b"super-secret-key"), 0),
        )
        == 0
    )
    h_hmac = struct.unpack("<Q", bytes(uc.mem_read(h_hash_out, 8)))[0]
    assert invoke(_bcrypt_tramp("BCryptHashData"), h_hmac, msg_buf, 5, 0) == 0
    assert invoke(_bcrypt_tramp("BCryptFinishHash"), h_hmac, hmac_out, 32, 0) == 0
    expected_hmac = hmac.new(b"super-secret-key", b"hello", hashlib.sha256).digest()
    assert bytes(uc.mem_read(hmac_out, 32)) == expected_hmac

    # 3. BCryptGenRandom writes deterministic non-zero bytes
    assert invoke(_bcrypt_tramp("BCryptGenRandom"), 0, rng_out, 16, 2) == 0
    assert bytes(uc.mem_read(rng_out, 16)) != b"\x00" * 16

    # 4. SRWLock / ConditionVariable stubs
    for api_name, expected in (
        ("InitializeSRWLock", 0),
        ("AcquireSRWLockExclusive", 0),
        ("ReleaseSRWLockExclusive", 0),
        ("AcquireSRWLockShared", 0),
        ("ReleaseSRWLockShared", 0),
        ("SleepConditionVariableSRW", 1),
        ("WakeAllConditionVariable", 0),
        ("WakeConditionVariable", 0),
    ):
        slot = engine.allocate_stub_slot(api_name)
        assert slot is not None
        assert invoke(slot, data_base) == expected


@pytest.mark.parametrize(
    ("alg_name", "expected_len", "hashlib_fn"),
    [
        ("SHA512", 64, hashlib.sha512),
        ("SHA1", 20, hashlib.sha1),
        ("MD5", 16, hashlib.md5),
    ],
)
def test_bcrypt_additional_hash_algorithms(
    alg_name: str,
    expected_len: int,
    hashlib_fn: Callable[[bytes], object],
) -> None:
    """Verify SHA512, SHA1, and MD5 HashDigestLength and real digests."""
    uc, engine, invoke, data_base, _heap_base = _setup_x64_harness()
    w_alg = data_base + 0x000
    w_prop = data_base + 0x040
    h_alg_out = data_base + 0x100
    h_hash_out = data_base + 0x110
    prop_out = data_base + 0x120
    msg_buf = data_base + 0x200
    out_buf = data_base + 0x300

    uc.mem_write(w_alg, alg_name.encode("utf-16le") + b"\x00\x00")
    uc.mem_write(w_prop, "HashDigestLength".encode("utf-16le") + b"\x00\x00")
    uc.mem_write(msg_buf, b"rikune")

    open_fn = engine.allocate_stub_slot("BCryptOpenAlgorithmProvider")
    get_prop_fn = engine.allocate_stub_slot("BCryptGetProperty")
    create_fn = engine.allocate_stub_slot("BCryptCreateHash")
    hash_fn = engine.allocate_stub_slot("BCryptHashData")
    finish_fn = engine.allocate_stub_slot("BCryptFinishHash")
    assert open_fn and get_prop_fn and create_fn and hash_fn and finish_fn

    assert invoke(open_fn, h_alg_out, w_alg, 0, 0) == 0
    h_alg = struct.unpack("<Q", bytes(uc.mem_read(h_alg_out, 8)))[0]
    assert invoke(get_prop_fn, h_alg, w_prop, prop_out, 4, stack_args=(0, 0)) == 0
    assert struct.unpack("<I", bytes(uc.mem_read(prop_out, 4)))[0] == expected_len

    assert invoke(create_fn, h_alg, h_hash_out, 0, 0, stack_args=(0, 0, 0)) == 0
    h_hash = struct.unpack("<Q", bytes(uc.mem_read(h_hash_out, 8)))[0]
    assert invoke(hash_fn, h_hash, msg_buf, 6, 0) == 0
    assert invoke(finish_fn, h_hash, out_buf, expected_len, 0) == 0
    expected_digest = hashlib_fn(b"rikune").digest()  # type: ignore[attr-defined]
    assert bytes(uc.mem_read(out_buf, expected_len)) == expected_digest


# ---------------------------------------------------------------------------
# 5. CRT/C++ stubs, implemented flag, summary_payload, reverse lookup, on_mem_write
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mangled", "expected"),
    [
        ("_Znwm", "operator new"),
        ("_Znwj", "operator new"),
        ("??2@YAPEAX_K@Z", "operator new"),
        ("??_U@YAPEAX_K@Z", "operator new"),
        ("__imp_??2@YAPEAX_K@Z", "operator new"),
        ("_ZdlPv", "operator delete"),
        ("_ZdaPv", "operator delete"),
        ("??3@YAXPEAX@Z", "operator delete"),
        ("??_V@YAXPEAX@Z", "operator delete"),
    ],
)
def test_operator_new_delete_normalization(mangled: str, expected: str) -> None:
    assert normalize_symbol_name(mangled) == expected


def test_crt_cpp_stubs_implemented_flag_summary_and_reverse_lookup() -> None:
    """Test memchr, strchr, strrchr, wcschr, wcslen, strcpy, strncpy, strcat, atoi, operator new/delete, implemented flag, summary_payload, and resolve_address_to_symbol."""
    writes: list[tuple[int, int]] = []
    uc, engine, invoke, data_base, heap_base = _setup_x64_harness(
        on_mem_write=lambda addr, size: writes.append((addr, size))
    )

    s_buf = data_base + 0x000
    w_buf = data_base + 0x080
    dst_buf = data_base + 0x100
    num_buf = data_base + 0x200
    uc.mem_write(s_buf, b"abracadabra\x00")
    uc.mem_write(w_buf, "hello_wide".encode("utf-16le") + b"\x00\x00")
    uc.mem_write(num_buf, b"  -42xyz\x00")

    memchr_slot = engine.allocate_stub_slot("memchr")
    strchr_slot = engine.allocate_stub_slot("strchr")
    strrchr_slot = engine.allocate_stub_slot("strrchr")
    wcschr_slot = engine.allocate_stub_slot("wcschr")
    wcslen_slot = engine.allocate_stub_slot("wcslen")
    strcpy_slot = engine.allocate_stub_slot("strcpy")
    strncpy_slot = engine.allocate_stub_slot("strncpy")
    strcat_slot = engine.allocate_stub_slot("strcat")
    atoi_slot = engine.allocate_stub_slot("atoi")
    op_new_slot = engine.allocate_stub_slot("??2@YAPEAX_K@Z")
    op_del_slot = engine.allocate_stub_slot("_ZdlPv")
    memcpy_slot = engine.allocate_stub_slot("memcpy")
    memset_slot = engine.allocate_stub_slot("memset")

    assert all(
        x is not None
        for x in (
            memchr_slot,
            strchr_slot,
            strrchr_slot,
            wcschr_slot,
            wcslen_slot,
            strcpy_slot,
            strncpy_slot,
            strcat_slot,
            atoi_slot,
            op_new_slot,
            op_del_slot,
            memcpy_slot,
            memset_slot,
        )
    )
    assert (
        memchr_slot is not None
        and strchr_slot is not None
        and strrchr_slot is not None
        and wcschr_slot is not None
        and wcslen_slot is not None
        and strcpy_slot is not None
        and strncpy_slot is not None
        and strcat_slot is not None
        and atoi_slot is not None
        and op_new_slot is not None
        and op_del_slot is not None
        and memcpy_slot is not None
        and memset_slot is not None
    )

    # memchr / strchr / strrchr
    assert invoke(memchr_slot, s_buf, ord("c"), 11) == s_buf + 4
    assert invoke(memchr_slot, s_buf, ord("z"), 11) == 0
    assert invoke(strchr_slot, s_buf, ord("r")) == s_buf + 2
    assert invoke(strrchr_slot, s_buf, ord("r")) == s_buf + 9
    assert invoke(strchr_slot, s_buf, 0) == s_buf + 11

    # wcslen / wcschr
    assert invoke(wcslen_slot, w_buf) == 10
    assert invoke(wcschr_slot, w_buf, ord("w")) == w_buf + 6 * 2
    assert invoke(wcschr_slot, w_buf, ord("z")) == 0

    # strcpy / strcat / strncpy / atoi
    assert invoke(strcpy_slot, dst_buf, s_buf) == dst_buf
    assert bytes(uc.mem_read(dst_buf, 12)) == b"abracadabra\x00"
    assert invoke(strcat_slot, dst_buf, s_buf) == dst_buf
    assert bytes(uc.mem_read(dst_buf, 23)) == b"abracadabraabracadabra\x00"
    assert invoke(strncpy_slot, dst_buf, num_buf, 12) == dst_buf
    assert bytes(uc.mem_read(dst_buf, 12)) == b"  -42xyz\x00\x00\x00\x00"
    assert invoke(atoi_slot, num_buf) == (-42 & 0xFFFF_FFFF_FFFF_FFFF)

    # C++ operator new & operator delete
    alloc_ptr = invoke(op_new_slot, 64)
    assert heap_base <= alloc_ptr < heap_base + 0x20000
    assert invoke(op_del_slot, alloc_ptr) == 0

    # memcpy / memset fire on_mem_write
    assert invoke(memset_slot, alloc_ptr, 0xAB, 16) == alloc_ptr
    assert (alloc_ptr, 16) in writes
    assert invoke(memcpy_slot, alloc_ptr + 16, s_buf, 5) == alloc_ptr + 16
    assert (alloc_ptr + 16, 5) in writes

    # Unknown dynamic stub gets implemented: False
    unk_slot = engine.allocate_dynamic_stub("SomeUnknownWinApi")
    assert unk_slot is not None
    assert invoke(unk_slot) == 0

    assert engine.calls[0]["implemented"] is True
    assert engine.calls[-1]["symbol"] == "SomeUnknownWinApi"
    assert engine.calls[-1]["implemented"] is False

    # summary_payload bounds calls and lists unimplemented symbols
    summary = engine.summary_payload(max_calls=5)
    assert summary["count"] == len(engine.calls)
    assert len(summary["calls"]) == 5
    assert summary["truncated"] is True
    assert summary["unimplemented_symbols"] == ["SomeUnknownWinApi"]

    # resolve_address_to_symbol resolves both stub slots and synthetic DLL export trampolines
    assert engine.resolve_address_to_symbol(memchr_slot) == "memchr"
    assert engine.resolve_address_to_symbol(op_new_slot) == "operator new"
    assert engine.resolve_address_to_symbol(unk_slot) == "SomeUnknownWinApi"

    k32_va = (
        SYNTHETIC_KERNEL32_BASE_64
        + SYNTHETIC_TRAMPOLINE_RVA
        + KERNEL32_EXPORTS.index("VirtualAlloc") * SYNTHETIC_TRAMPOLINE_STRIDE
    )
    nt_va = (
        SYNTHETIC_NTDLL_BASE_64
        + SYNTHETIC_TRAMPOLINE_RVA
        + NTDLL_EXPORTS.index("NtClose") * SYNTHETIC_TRAMPOLINE_STRIDE
    )
    bc_va = (
        SYNTHETIC_BCRYPT_BASE_64
        + SYNTHETIC_TRAMPOLINE_RVA
        + BCRYPT_EXPORTS.index("BCryptHashData") * SYNTHETIC_TRAMPOLINE_STRIDE
    )
    assert engine.resolve_address_to_symbol(k32_va) == "kernel32.dll!VirtualAlloc"
    assert engine.resolve_address_to_symbol(nt_va) == "ntdll.dll!NtClose"
    assert engine.resolve_address_to_symbol(bc_va) == "bcrypt.dll!BCryptHashData"
    assert engine.resolve_address_to_symbol(SYNTHETIC_BCRYPT_BASE_64 + SYNTHETIC_DLL_IMAGE_SIZE) is None
    assert engine.resolve_address_to_symbol(0x1234_5678) is None
