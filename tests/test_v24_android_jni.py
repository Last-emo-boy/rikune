"""Tests for Wave 2 (v24-android-jni-emu): Android JNIEnv*/JavaVM* micro-emulator & export scanner."""

from __future__ import annotations

import struct
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_X0

from rikune.core.models import BinaryMetadata, ExportEntry
from rikune.verify.jni import (
    JNI_VERSION_1_6,
    JniEmulationResult,
    JniEnvironment,
    JniExportEntry,
    JniRegisteredMethod,
    decode_jni_symbol,
    emulate_jni_function,
    scan_jni_exports,
)


def _arm64_adr(rd: int, pc_rel_offset: int) -> int:
    """Encode ARM64 `adr Xd, #pc_rel_offset`."""
    imm = pc_rel_offset & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return (0 << 31) | (immlo << 29) | (0b10000 << 24) | (immhi << 5) | (rd & 0x1F)


def _arm64_ldr_uimm(rt: int, rn: int, byte_offset: int) -> int:
    """Encode ARM64 64-bit `ldr Xt, [Xn, #byte_offset]`."""
    assert byte_offset % 8 == 0
    imm12 = (byte_offset // 8) & 0xFFF
    return 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def test_x86_64_jni_string_transform() -> None:
    """x86_64 JNI method: GetStringUTFChars -> XOR first byte with 0x20 -> NewStringUTF."""
    # jstring native_flip_case(JNIEnv *env, jobject thiz, jstring input)
    # SysV x86_64: rdi = env, rsi = thiz, rdx = input
    code = bytes(
        [
            0x53,  # push rbx
            0x41, 0x54,  # push r12
            0x48, 0x83, 0xEC, 0x08,  # sub rsp, 8
            0x48, 0x89, 0xFB,  # mov rbx, rdi        (save env)
            0x48, 0x8B, 0x03,  # mov rax, [rbx]      (JNINativeInterface*)
            0x48, 0x89, 0xD6,  # mov rsi, rdx        (arg1 = input jstring)
            0x31, 0xD2,  # xor edx, edx        (arg2 = isCopy = NULL)
            0xFF, 0x90, *struct.pack("<I", 169 * 8),  # call [rax + 169*8] (GetStringUTFChars)
            0x49, 0x89, 0xC4,  # mov r12, rax        (save char* ptr)
            0x41, 0x80, 0x34, 0x24, 0x20,  # xor byte ptr [r12], 0x20
            0x48, 0x89, 0xDF,  # mov rdi, rbx        (arg0 = env)
            0x4C, 0x89, 0xE6,  # mov rsi, r12        (arg1 = ptr)
            0x48, 0x8B, 0x03,  # mov rax, [rbx]      (JNINativeInterface*)
            0xFF, 0x90, *struct.pack("<I", 167 * 8),  # call [rax + 167*8] (NewStringUTF)
            0x48, 0x83, 0xC4, 0x08,  # add rsp, 8
            0x41, 0x5C,  # pop r12
            0x5B,  # pop rbx
            0xC3,  # ret
        ]
    )

    res = emulate_jni_function(
        code_bytes=code,
        arch="x86_64",
        start_address=0x200000,
        java_args=["hello_rikune"],
        mode="jni_method",
    )

    assert isinstance(res, JniEmulationResult)
    assert res.ok is True, res.error
    assert res.arch == "x86_64"
    assert res.instructions_executed > 0
    assert res.return_string == "Hello_rikune"
    assert res.return_bytes_hex is None

    call_names = [c["name"] for c in res.jni_calls]
    assert call_names == ["GetStringUTFChars", "NewStringUTF"]


def test_arm64_jni_onload_register_natives() -> None:
    """ARM64 JNI_OnLoad: vm->GetEnv -> env->FindClass -> env->RegisterNatives -> return 0x10006."""
    start_addr = 0x100000
    num_insns = 26
    code_size = num_insns * 4
    # Align embedded data section to 8 bytes.
    data_base_off = (code_size + 7) & ~7

    class_name_bytes = b"com/biz/Signer\x00"
    method_name_bytes = b"signPayload\x00"
    method_sig_bytes = b"(Ljava/lang/String;)Ljava/lang/String;\x00"

    class_name_off = data_base_off
    method_name_off = class_name_off + len(class_name_bytes)
    method_sig_off = method_name_off + len(method_name_bytes)
    methods_table_off = (method_sig_off + len(method_sig_bytes) + 7) & ~7

    # Instruction index 11 is `adr x1, class_name_off`; index 17 is `adr x2, methods_table_off`.
    adr_class_pc_off = class_name_off - (11 * 4)
    adr_methods_pc_off = methods_table_off - (17 * 4)

    insns = [
        0xD10083FF,  # 0:  sub sp, sp, #32
        0xA9017BFD,  # 1:  stp x29, x30, [sp, #16]
        0xF90007F3,  # 2:  str x19, [sp, #8]
        _arm64_ldr_uimm(8, 0, 0),  # 3:  ldr x8, [x0]           (JNIInvokeInterface*)
        _arm64_ldr_uimm(8, 8, 6 * 8),  # 4:  ldr x8, [x8, #48]      (GetEnv)
        0x910003E1,  # 5:  mov x1, sp             (&env at [sp])
        0xD28000C2,  # 6:  movz x2, #0x0006
        0xF2A00022,  # 7:  movk x2, #0x0001, lsl #16 (0x10006)
        0xD63F0100,  # 8:  blr x8                 (vm->GetEnv)
        0xF94003F3,  # 9:  ldr x19, [sp]          (x19 = env)
        0xAA1303E0,  # 10: mov x0, x19
        _arm64_adr(1, adr_class_pc_off),  # 11: adr x1, "com/biz/Signer"
        _arm64_ldr_uimm(8, 0, 0),  # 12: ldr x8, [x0]           (JNINativeInterface*)
        _arm64_ldr_uimm(8, 8, 6 * 8),  # 13: ldr x8, [x8, #48]      (FindClass)
        0xD63F0100,  # 14: blr x8                 (env->FindClass)
        0xAA0003E1,  # 15: mov x1, x0             (cls)
        0xAA1303E0,  # 16: mov x0, x19            (env)
        _arm64_adr(2, adr_methods_pc_off),  # 17: adr x2, methods_table
        0xD2800023,  # 18: movz x3, #1            (nMethods = 1)
        _arm64_ldr_uimm(8, 0, 0),  # 19: ldr x8, [x0]           (JNINativeInterface*)
        _arm64_ldr_uimm(8, 8, 215 * 8),  # 20: ldr x8, [x8, #1720]    (RegisterNatives)
        0xD63F0100,  # 21: blr x8                 (env->RegisterNatives)
        0xD28000C0,  # 22: movz x0, #0x0006
        0xF2A00020,  # 23: movk x0, #0x0001, lsl #16 (return 0x10006)
        0xF94007F3,  # 24: ldr x19, [sp, #8]
        0xA9417BFD,  # 25: ldp x29, x30, [sp, #16]
    ]
    # Append epilogue: add sp, sp, #32; ret
    insns.extend([0x910083FF, 0xD65F03C0])
    # Recompute data_base_off with exact instruction count (28 instructions = 112 bytes, 8-byte aligned).
    code_size = len(insns) * 4
    data_base_off = (code_size + 7) & ~7
    class_name_off = data_base_off
    method_name_off = class_name_off + len(class_name_bytes)
    method_sig_off = method_name_off + len(method_name_bytes)
    methods_table_off = (method_sig_off + len(method_sig_bytes) + 7) & ~7
    insns[11] = _arm64_adr(1, class_name_off - (11 * 4))
    insns[17] = _arm64_adr(2, methods_table_off - (17 * 4))

    blob = bytearray()
    for word in insns:
        blob.extend(struct.pack("<I", word))
    blob.extend(b"\x00" * (data_base_off - len(blob)))
    blob.extend(class_name_bytes)
    blob.extend(method_name_bytes)
    blob.extend(method_sig_bytes)
    blob.extend(b"\x00" * (methods_table_off - len(blob)))
    # JNINativeMethod: { const char* name; const char* signature; void* fnPtr; }
    blob.extend(
        struct.pack(
            "<QQQ",
            start_addr + method_name_off,
            start_addr + method_sig_off,
            0x123400,
        )
    )

    res = emulate_jni_function(
        code_bytes=bytes(blob),
        arch="arm64",
        start_address=start_addr,
        mode="jni_onload",
    )

    assert res.ok is True, res.error
    assert res.arch == "arm64"
    assert res.return_value == JNI_VERSION_1_6
    assert len(res.registered_natives) == 1
    reg = res.registered_natives[0]
    assert isinstance(reg, JniRegisteredMethod)
    assert (reg.java_class, reg.method_name, reg.signature, reg.native_address) == (
        "com/biz/Signer",
        "signPayload",
        "(Ljava/lang/String;)Ljava/lang/String;",
        0x123400,
    )
    assert [c["name"] for c in res.jni_calls] == ["GetEnv", "FindClass", "RegisterNatives"]


def test_scan_jni_exports_decodes_static_exports_and_lifecycle(tmp_path: Path) -> None:
    """scan_jni_exports decodes Java_com_example_app_Crypto_sign_1v2 and finds JNI_OnLoad/OnUnload."""
    dummy_so = tmp_path / "libcrypto.so"
    dummy_so.write_bytes(b"")

    meta = BinaryMetadata(
        file_format="elf",
        arch="arm64",
        bits=64,
        exports=[
            ExportEntry(name="JNI_OnLoad", address=0x1040),
            ExportEntry(name="JNI_OnUnload", address=0x1080),
            ExportEntry(name="Java_com_example_app_Crypto_sign_1v2", address=0x2100),
            ExportEntry(
                name="Java_com_example_app_Net_send_1buf__Ljava_lang_String_2_3B",
                address=0x2200,
            ),
            ExportEntry(name="helper_non_jni", address=0x3000),
        ],
    )

    report = scan_jni_exports(dummy_so, metadata=meta)

    assert report["jni_onload"] == 0x1040
    assert report["jni_onunload"] == 0x1080
    assert report["count"] == 2
    assert report["arch"] == "arm64"

    entries = [JniExportEntry.model_validate(item) for item in report["exports"]]
    by_sym = {e.symbol: e for e in entries}

    sign_entry = by_sym["Java_com_example_app_Crypto_sign_1v2"]
    assert sign_entry.address == 0x2100
    assert sign_entry.java_class == "com.example.app.Crypto"
    assert sign_entry.method_name == "sign_v2"

    overloaded = by_sym["Java_com_example_app_Net_send_1buf__Ljava_lang_String_2_3B"]
    assert overloaded.java_class == "com.example.app.Net"
    assert overloaded.method_name == "send_buf"

    # Direct decode checks for _1, _2, _3 escapes.
    assert decode_jni_symbol("Java_com_pkg_My_1Cls_fn_1a_2b_3c") == ("com.pkg.My_Cls", "fn_a;b[c")
    assert decode_jni_symbol("Java_com_pkg_Outer_00024Inner_run") == ("com.pkg.Outer$Inner", "run")
    assert decode_jni_symbol("not_jni") == (None, None)


def test_x86_64_byte_array_elements_and_unimplemented_slot() -> None:
    """Exercise byte-array slots (GetArrayLength, NewByteArray, Get/SetByteArrayRegion, Elements) + unimplemented slot."""
    # jbyteArray native_xor_first(JNIEnv *env, jobject thiz, jbyteArray input)
    # 1. len = env->GetArrayLength(env, input)                  [slot 171]
    # 2. out = env->NewByteArray(env, len)                      [slot 176]
    # 3. ptr = env->GetByteArrayElements(env, input, NULL)      [slot 184]
    # 4. ptr[0] ^= 0xFF
    # 5. env->SetByteArrayRegion(env, out, 0, len, ptr)         [slot 208]
    # 6. env->ReleaseByteArrayElements(env, input, ptr, 2)      [slot 192, JNI_ABORT]
    # 7. env->unimplemented_slot_99(env)                        [slot 99 -> returns 0 cleanly]
    # 8. return out
    code = bytes(
        [
            0x53,  # push rbx (env)
            0x41, 0x54,  # push r12 (input)
            0x41, 0x55,  # push r13 (len)
            0x41, 0x56,  # push r14 (out)
            0x41, 0x57,  # push r15 (ptr)
            0x48, 0x89, 0xFB,  # mov rbx, rdi
            0x49, 0x89, 0xD4,  # mov r12, rdx
            # 1. GetArrayLength(env, input)
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x4C, 0x89, 0xE6,  # mov rsi, r12
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 171 * 8),
            0x49, 0x89, 0xC5,  # mov r13, rax
            # 2. NewByteArray(env, len)
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x4C, 0x89, 0xEE,  # mov rsi, r13
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 176 * 8),
            0x49, 0x89, 0xC6,  # mov r14, rax
            # 3. GetByteArrayElements(env, input, NULL)
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x4C, 0x89, 0xE6,  # mov rsi, r12
            0x31, 0xD2,  # xor edx, edx
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 184 * 8),
            0x49, 0x89, 0xC7,  # mov r15, rax
            # 4. ptr[0] ^= 0xFF
            0x41, 0x80, 0x37, 0xFF,  # xor byte ptr [r15], 0xff
            # 5. SetByteArrayRegion(env, out, 0, len, ptr)
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x4C, 0x89, 0xF6,  # mov rsi, r14
            0x31, 0xD2,  # xor edx, edx
            0x4C, 0x89, 0xE9,  # mov rcx, r13
            0x4D, 0x89, 0xF8,  # mov r8, r15
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 208 * 8),
            # 6. ReleaseByteArrayElements(env, input, ptr, JNI_ABORT=2)
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x4C, 0x89, 0xE6,  # mov rsi, r12
            0x4C, 0x89, 0xFA,  # mov rdx, r15
            0xB9, 0x02, 0x00, 0x00, 0x00,  # mov ecx, 2
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 192 * 8),
            # 7. Call unimplemented slot 99 cleanly (must return 0, not crash)
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 99 * 8),
            # 8. return out (add rax to confirm unimplemented slot returned 0)
            0x4C, 0x01, 0xF0,  # add rax, r14
            0x41, 0x5F,  # pop r15
            0x41, 0x5E,  # pop r14
            0x41, 0x5D,  # pop r13
            0x41, 0x5C,  # pop r12
            0x5B,  # pop rbx
            0xC3,  # ret
        ]
    )

    res = emulate_jni_function(
        code_bytes=code,
        arch="x86_64",
        start_address=0x210000,
        java_args=[b"\x11\x22\x33\x44"],
        mode="jni_method",
    )

    assert res.ok is True, res.error
    assert res.return_bytes_hex == "ee223344"
    unimpl = [c for c in res.jni_calls if c["slot"] == 99]
    assert len(unimpl) == 1
    assert unimpl[0]["implemented"] is False
    assert unimpl[0]["return_value"] == 0


def test_standalone_jni_environment_installs_into_custom_arm64_uc() -> None:
    """JniEnvironment can be installed directly into any external ARM64 Unicorn instance."""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    code_addr = 0x400000
    stack_addr = 0x500000
    sentinel = 0x600000
    uc.mem_map(code_addr, 0x1000, UC_PROT_ALL)
    uc.mem_map(stack_addr, 0x4000, UC_PROT_ALL)
    uc.mem_map(sentinel, 0x1000, UC_PROT_ALL)

    jni = JniEnvironment(uc, arch="arm64")

    # ARM64: call env->GetVersion(env) (slot 4 = offset 32) and return result.
    insns = [
        0xD10043FF,  # sub sp, sp, #16
        0xA9007BFD,  # stp x29, x30, [sp]
        _arm64_ldr_uimm(8, 0, 0),  # ldr x8, [x0]
        _arm64_ldr_uimm(8, 8, 4 * 8),  # ldr x8, [x8, #32] (GetVersion)
        0xD63F0100,  # blr x8
        0xA9407BFD,  # ldp x29, x30, [sp]
        0x910043FF,  # add sp, sp, #16
        0xD65F03C0,  # ret
    ]
    uc.mem_write(code_addr, b"".join(struct.pack("<I", w) for w in insns))
    uc.reg_write(UC_ARM64_REG_X0, jni.env_ptr)
    uc.reg_write(UC_ARM64_REG_SP, stack_addr + 0x3000)
    uc.reg_write(UC_ARM64_REG_LR, sentinel)

    uc.emu_start(code_addr, sentinel, count=100)
    assert int(uc.reg_read(UC_ARM64_REG_X0)) == JNI_VERSION_1_6
    assert jni.jni_calls[0]["name"] == "GetVersion"


def test_x86_64_jni_commit_byte_array_and_metadata_slots() -> None:
    """Exercise ReleaseByteArrayElements commit (mode=0), GetByteArrayRegion, GetStringUTFLength, GetObjectClass, GetMethodID, GetStaticMethodID, DeleteLocalRef."""
    start_addr = 0x220000
    # Signature: jbyteArray fn(JNIEnv *env, jobject thiz, jbyteArray arr, jstring s)
    # rdi = env, rsi = thiz, rdx = arr, rcx = s
    # We'll place strings at fixed offset +0x200 from start_addr.
    str_base = start_addr + 0x200
    name_off = 0
    sig_off = 16

    code = bytearray(
        [
            0x53,  # push rbx (env)
            0x41, 0x54,  # push r12 (thiz)
            0x41, 0x55,  # push r13 (arr)
            0x41, 0x56,  # push r14 (s)
            0x41, 0x57,  # push r15 (cls / elems)
            0x48, 0x83, 0xEC, 0x20,  # sub rsp, 32 (local buffer + alignment)
            0x48, 0x89, 0xFB,  # mov rbx, rdi
            0x49, 0x89, 0xF4,  # mov r12, rsi
            0x49, 0x89, 0xD5,  # mov r13, rdx
            0x49, 0x89, 0xCE,  # mov r14, rcx
            # 1. cls = env->GetObjectClass(env, thiz) [slot 31]
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x4C, 0x89, 0xE6,  # mov rsi, r12
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 31 * 8),
            0x49, 0x89, 0xC7,  # mov r15, rax (cls)
            # 2. env->GetMethodID(env, cls, "run", "()V") [slot 33]
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x4C, 0x89, 0xFE,  # mov rsi, r15
            0x48, 0xBA, *struct.pack("<Q", str_base + name_off),  # mov rdx, name
            0x48, 0xB9, *struct.pack("<Q", str_base + sig_off),  # mov rcx, sig
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 33 * 8),
            # 3. env->GetStaticMethodID(env, cls, "run", "()V") [slot 113]
            0x48, 0x89, 0xDF,  # mov rdi, rbx
            0x4C, 0x89, 0xFE,  # mov rsi, r15
            0x48, 0xBA, *struct.pack("<Q", str_base + name_off),
            0x48, 0xB9, *struct.pack("<Q", str_base + sig_off),
            0x48, 0x8B, 0x03,  # mov rax, [rbx]
            0xFF, 0x90, *struct.pack("<I", 113 * 8),
            # 4. env->DeleteLocalRef(env, cls) [slot 21]
            0x48, 0x89, 0xDF,
            0x4C, 0x89, 0xFE,
            0x48, 0x8B, 0x03,
            0xFF, 0x90, *struct.pack("<I", 21 * 8),
            # 5. slen = env->GetStringUTFLength(env, s) [slot 168]
            0x48, 0x89, 0xDF,
            0x4C, 0x89, 0xF6,  # mov rsi, r14
            0x48, 0x8B, 0x03,
            0xFF, 0x90, *struct.pack("<I", 168 * 8),
            0x88, 0x44, 0x24, 0x10,  # mov byte ptr [rsp+16], al (save slen=5)
            # 6. env->ReleaseStringUTFChars(env, s, NULL) [slot 170]
            0x48, 0x89, 0xDF,
            0x4C, 0x89, 0xF6,
            0x31, 0xD2,
            0x48, 0x8B, 0x03,
            0xFF, 0x90, *struct.pack("<I", 170 * 8),
            # 7. env->GetByteArrayRegion(env, arr, 0, 2, rsp) [slot 200]
            0x48, 0x89, 0xDF,
            0x4C, 0x89, 0xEE,  # mov rsi, r13 (arr)
            0x31, 0xD2,  # start = 0
            0xB9, 0x02, 0x00, 0x00, 0x00,  # len = 2
            0x49, 0x89, 0xE0,  # mov r8, rsp
            0x48, 0x8B, 0x03,
            0xFF, 0x90, *struct.pack("<I", 200 * 8),
            # 8. elems = env->GetByteArrayElements(env, arr, NULL) [slot 184]
            0x48, 0x89, 0xDF,
            0x4C, 0x89, 0xEE,
            0x31, 0xD2,
            0x48, 0x8B, 0x03,
            0xFF, 0x90, *struct.pack("<I", 184 * 8),
            0x49, 0x89, 0xC7,  # mov r15, rax (elems)
            # Overwrite elems[0] with [rsp] ^ [rsp+16] (0x10 ^ 5 = 0x15), elems[1] with [rsp+1] + 1 (0x21)
            0x0F, 0xB6, 0x04, 0x24,  # movzx eax, byte ptr [rsp]
            0x32, 0x44, 0x24, 0x10,  # xor al, byte ptr [rsp+16]
            0x41, 0x88, 0x07,  # mov byte ptr [r15], al
            0x0F, 0xB6, 0x44, 0x24, 0x01,  # movzx eax, byte ptr [rsp+1]
            0xFE, 0xC0,  # inc al
            0x41, 0x88, 0x47, 0x01,  # mov byte ptr [r15+1], al
            # 9. env->ReleaseByteArrayElements(env, arr, elems, 0) [slot 192, commit]
            0x48, 0x89, 0xDF,
            0x4C, 0x89, 0xEE,
            0x4C, 0x89, 0xFA,
            0x31, 0xC9,  # mode = 0 (commit & free)
            0x48, 0x8B, 0x03,
            0xFF, 0x90, *struct.pack("<I", 192 * 8),
            # Return arr handle
            0x4C, 0x89, 0xE8,  # mov rax, r13
            0x48, 0x83, 0xC4, 0x20,
            0x41, 0x5F,
            0x41, 0x5E,
            0x41, 0x5D,
            0x41, 0x5C,
            0x5B,
            0xC3,
        ]
    )
    assert len(code) <= 0x200
    code.extend(b"\x00" * (0x200 - len(code)))
    code.extend(b"run\x00".ljust(16, b"\x00"))
    code.extend(b"()V\x00".ljust(16, b"\x00"))

    res = emulate_jni_function(
        code_bytes=bytes(code),
        arch="x86_64",
        start_address=start_addr,
        java_args=[b"\x10\x20", "abcde"],
        mode="jni_method",
    )

    assert res.ok is True, res.error
    assert res.return_bytes_hex == "1521"
    names = [c["name"] for c in res.jni_calls]
    assert names == [
        "GetObjectClass",
        "GetMethodID",
        "GetStaticMethodID",
        "DeleteLocalRef",
        "GetStringUTFLength",
        "ReleaseStringUTFChars",
        "GetByteArrayRegion",
        "GetByteArrayElements",
        "ReleaseByteArrayElements",
    ]

