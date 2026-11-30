"""End-to-end tests for automated batch call-site decryption via Unicorn micro-emulation."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

from rikune.backends.rizin import RizinBackend
from rikune.config import RikuneConfig
from rikune.core.store import SQLiteStore
from rikune.static.formats import parse_binary_metadata
from rikune.verify.batch_decrypt import BatchDecryptResult, batch_decrypt_callsites

EXPECTED_CRACKME_MESSAGES = {
    "usage: complex_crackme <24-byte token>",
    "Access accepted. Case token unlocked.",
    "Access denied. Evidence mismatch.",
}

_DECRYPTORS_C = r"""
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

/* "c2.alpha.example:8443" XOR (0x41 + i*7) */
static const uint8_t enc_buf_1[] = {
    0x22, 0x7a, 0x61, 0x37, 0x31, 0x14, 0x03, 0x13,
    0x57, 0xe5, 0xff, 0xef, 0xf8, 0xec, 0xcf, 0xcf,
    0x8b, 0x80, 0x8b, 0xf2, 0xfe,
};
/* "staging-key-9942" XOR (0x6b + i*7) */
static const uint8_t enc_buf_2[] = {
    0x18, 0x06, 0x18, 0xe7, 0xee, 0xe0, 0xf2, 0xb1,
    0xc8, 0xcf, 0xc8, 0x95, 0x86, 0xff, 0xf9, 0xe6,
};
/* "mutex://rikune-batch" XOR (0x29 + i*7) */
static const uint8_t enc_buf_3[] = {
    0x44, 0x45, 0x43, 0x5b, 0x3d, 0x76, 0x7c, 0x75,
    0x13, 0x01, 0x04, 0x03, 0x13, 0xe1, 0xa6, 0xf0,
    0xf8, 0xd4, 0xc4, 0xc6,
};

/* "heap-secret-one" XOR (0x53 + i*5) */
static const uint8_t enc_alloc_1[] = {
    0x3b, 0x3d, 0x3c, 0x12, 0x4a, 0x1f, 0x14, 0x15,
    0x09, 0xe5, 0xf1, 0xa7, 0xe0, 0xfa, 0xfc,
};
/* "heap-secret-two" XOR (0x91 + i*5) */
static const uint8_t enc_alloc_2[] = {
    0xf9, 0xf3, 0xfa, 0xd0, 0x88, 0xd9, 0xca, 0xd7,
    0xcb, 0xdb, 0xb7, 0xe5, 0xb9, 0xa5, 0xb8,
};

/* "memcpy-ret-payload" XOR 0x5a */
static const uint8_t enc_memcpy_1[] = {
    0x37, 0x3f, 0x37, 0x39, 0x2a, 0x23, 0x77, 0x28,
    0x3f, 0x2e, 0x77, 0x2a, 0x3b, 0x23, 0x36, 0x35,
    0x3b, 0x3e,
};
/* "second-memcpy-str" XOR 0x33 */
static const uint8_t enc_memcpy_2[] = {
    0x40, 0x56, 0x50, 0x5c, 0x5d, 0x57, 0x1e, 0x5e,
    0x56, 0x5e, 0x50, 0x43, 0x4a, 0x1e, 0x40, 0x47,
    0x41,
};

NOINLINE void decrypt_str(const uint8_t *enc, size_t len, uint8_t key, char *out) {
    for (size_t i = 0; i < len; ++i) {
        out[i] = (char)(enc[i] ^ (uint8_t)(key + (uint8_t)(i * 7U)));
    }
    out[len] = '\0';
}

NOINLINE char *decrypt_alloc(const uint8_t *enc, size_t len, uint8_t key) {
    char *buf = (char *)malloc(len + 1);
    if (!buf) {
        return NULL;
    }
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (char)(enc[i] ^ (uint8_t)(key + (uint8_t)(i * 5U)));
    }
    buf[len] = '\0';
    return buf;
}

NOINLINE char *decrypt_via_memcpy(const uint8_t *enc, size_t len, uint8_t key) {
    char tmp[64];
    if (len >= sizeof(tmp)) {
        return NULL;
    }
    for (size_t i = 0; i < len; ++i) {
        tmp[i] = (char)(enc[i] ^ key);
    }
    tmp[len] = '\0';
    char *heap_out = (char *)malloc(len + 1);
    if (!heap_out) {
        return NULL;
    }
    memcpy(heap_out, tmp, len + 1);
    return heap_out;
}

int main(int argc, char **argv) {
    char out[64];

    decrypt_str(enc_buf_1, sizeof(enc_buf_1), 0x41, out);
    puts(out);

    decrypt_str(enc_buf_2, sizeof(enc_buf_2), 0x6b, out);
    puts(out);

    if (argc > 1 && argv[1][0] == 'x') {
        decrypt_str(enc_buf_3, sizeof(enc_buf_3), 0x29, out);
        puts(out);
    }

    char *a1 = decrypt_alloc(enc_alloc_1, sizeof(enc_alloc_1), 0x53);
    if (a1) {
        puts(a1);
        free(a1);
    }
    char *a2 = decrypt_alloc(enc_alloc_2, sizeof(enc_alloc_2), 0x91);
    if (a2) {
        puts(a2);
        free(a2);
    }

    char *m1 = decrypt_via_memcpy(enc_memcpy_1, sizeof(enc_memcpy_1), 0x5a);
    if (m1) {
        puts(m1);
        free(m1);
    }
    char *m2 = decrypt_via_memcpy(enc_memcpy_2, sizeof(enc_memcpy_2), 0x33);
    if (m2) {
        puts(m2);
        free(m2);
    }
    return 0;
}
"""


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_rizin_backend(tmp_path: Path) -> tuple[RizinBackend, SQLiteStore]:
    cfg = RikuneConfig(home=tmp_path / "rikune_home")
    cfg.ensure_dirs()
    store = SQLiteStore(cfg.db_path)
    backend = RizinBackend(cfg, store=store)
    if not backend.is_available():
        store.close()
        pytest.skip("rizin not installed on host")
    return backend, store


def _compile_decryptors_fixture(
    tmp_path: Path,
    *,
    arch: str | None = None,
    opt: str = "-O1",
) -> Path:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available")
    src = tmp_path / "decryptors.c"
    src.write_text(_DECRYPTORS_C, encoding="utf-8")
    tag = f"{arch or 'native'}_{opt.lstrip('-')}"
    out_bin = tmp_path / f"decryptors_{tag}"
    cmd = [cc, opt]
    if arch:
        cmd.extend(["-arch", arch])
    cmd.extend(["-o", str(out_bin), str(src)])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        if arch:
            pytest.skip(f"Cross-compilation for {arch} not supported: {proc.stderr.strip()}")
        raise RuntimeError(f"Compilation failed: {proc.stderr}")
    return out_bin


# ---------------------------------------------------------------------------
# 1. Real compiled complex_crackme: emit_encoded (3 call-sites + annotations)
# ---------------------------------------------------------------------------


def test_batch_decrypt_crackme_emit_encoded_e2e(
    compiled_crackme: Path,
    tmp_path: Path,
) -> None:
    backend, store = _make_rizin_backend(tmp_path)
    try:
        sha = _sha256_file(compiled_crackme)
        meta = parse_binary_metadata(compiled_crackme)

        res: BatchDecryptResult = batch_decrypt_callsites(
            compiled_crackme,
            sha,
            meta,
            backend,
            "emit_encoded",
            store=store,
            persist_annotations=True,
        )

        assert res.sample_sha256 == sha
        assert "emit_encoded" in res.target_name
        assert res.total_call_sites == 3
        assert res.succeeded == 3
        assert res.annotations_written == 3
        assert len(res.results) == 3

        decoded_set = {r.decoded_text for r in res.results}
        assert decoded_set == EXPECTED_CRACKME_MESSAGES

        # Distinct call-site addresses, valid recovered keys (0x3c, 0x5d, 0xa7)
        call_sites = [r.call_site for r in res.results]
        assert len(set(call_sites)) == 3
        for rec in res.results:
            assert rec.emulation_ok is True, rec.error
            assert rec.decoded_hex is not None and len(rec.decoded_hex) > 0
            assert rec.caller_address > 0
            assert rec.recovered_args

        key_reg = "x2" if meta.arch == "arm64" else "rdx"
        recovered_keys = {r.recovered_args.get(key_reg) for r in res.results}
        assert recovered_keys == {0x3C, 0x5D, 0xA7}

        # Verify all 3 annotations were persisted cleanly at the exact call-site addresses
        anns = store.list_annotations(sha, kind="decoded_value")
        assert len(anns) == 3
        assert {a.value for a in anns} == EXPECTED_CRACKME_MESSAGES
        assert {a.address for a in anns} == set(call_sites)
        assert all(a.verified is True for a in anns)
        assert all(a.source == "unicorn_batch" for a in anns)

        # Also verify hex-address target resolution and persist_annotations=False
        res_by_addr = batch_decrypt_callsites(
            compiled_crackme,
            sha,
            meta,
            backend,
            hex(res.target_address),
            store=store,
            persist_annotations=False,
        )
        assert res_by_addr.target_address == res.target_address
        assert res_by_addr.succeeded == 3
        assert res_by_addr.annotations_written == 0
        assert len(store.list_annotations(sha, kind="decoded_value")) == 3
    finally:
        store.close()


def test_batch_decrypt_crackme_zero_callsites_graceful(
    compiled_crackme: Path,
    tmp_path: Path,
) -> None:
    backend, store = _make_rizin_backend(tmp_path)
    try:
        sha = _sha256_file(compiled_crackme)
        meta = parse_binary_metadata(compiled_crackme)

        res = batch_decrypt_callsites(
            compiled_crackme,
            sha,
            meta,
            backend,
            "decoy_checksum",
            store=store,
            persist_annotations=True,
        )
        assert res.total_call_sites == 0
        assert res.succeeded == 0
        assert res.results == []
        assert res.annotations_written == 0
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 2. Output-buffer, malloc-return, and memcpy-return decryptors (native arch)
# ---------------------------------------------------------------------------


def test_batch_decrypt_output_buffer_and_malloc_decryptors_native(tmp_path: Path) -> None:
    bin_path = _compile_decryptors_fixture(tmp_path)
    backend, store = _make_rizin_backend(tmp_path)
    try:
        sha = _sha256_file(bin_path)
        meta = parse_binary_metadata(bin_path)

        # A) decrypt_str(enc, len, key, out) writing into a caller stack buffer across 3 call-sites
        res_buf = batch_decrypt_callsites(
            bin_path,
            sha,
            meta,
            backend,
            "decrypt_str",
            store=store,
            persist_annotations=True,
        )
        assert res_buf.total_call_sites == 3
        assert res_buf.succeeded == 3, [r.model_dump() for r in res_buf.results]
        assert {r.decoded_text for r in res_buf.results} == {
            "c2.alpha.example:8443",
            "staging-key-9942",
            "mutex://rikune-batch",
        }
        assert res_buf.annotations_written == 3

        # B) decrypt_alloc(enc, len, key) returning a malloc'd buffer across 2 call-sites
        res_alloc = batch_decrypt_callsites(
            bin_path,
            sha,
            meta,
            backend,
            "decrypt_alloc",
            store=store,
            persist_annotations=True,
        )
        assert res_alloc.total_call_sites == 2
        assert res_alloc.succeeded == 2, [r.model_dump() for r in res_alloc.results]
        assert {r.decoded_text for r in res_alloc.results} == {
            "heap-secret-one",
            "heap-secret-two",
        }
        assert res_alloc.annotations_written == 2

        # C) decrypt_via_memcpy(enc, len, key) copying into malloc via memcpy stub (return ptr deref)
        res_memcpy = batch_decrypt_callsites(
            bin_path,
            sha,
            meta,
            backend,
            "decrypt_via_memcpy",
            store=store,
            persist_annotations=True,
        )
        assert res_memcpy.total_call_sites == 2
        assert res_memcpy.succeeded == 2, [r.model_dump() for r in res_memcpy.results]
        assert {r.decoded_text for r in res_memcpy.results} == {
            "memcpy-ret-payload",
            "second-memcpy-str",
        }
        assert res_memcpy.annotations_written == 2

        # Total verified annotations across all 3 decryptors = 3 + 2 + 2 = 7
        anns = store.list_annotations(sha, kind="decoded_value")
        assert len(anns) == 7
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 3. Cross-compiled x86_64 verification (both crackme and output-buffer decryptors)
# ---------------------------------------------------------------------------


def test_batch_decrypt_x86_64_cross_compiled_e2e(tmp_path: Path) -> None:
    cc = shutil.which("cc") or shutil.which("clang")
    if not cc:
        pytest.skip("C compiler not available")

    crackme_src = Path(__file__).resolve().parent / "fixtures" / "crackmes" / "complex_crackme.c"
    crackme_x64 = tmp_path / "complex_crackme_x64"
    proc = subprocess.run(
        [cc, "-O1", "-arch", "x86_64", "-o", str(crackme_x64), str(crackme_src)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        pytest.skip("x86_64 cross-compilation not supported on this host")

    decryptors_x64 = _compile_decryptors_fixture(tmp_path, arch="x86_64")
    backend, store = _make_rizin_backend(tmp_path)
    try:
        # 1. complex_crackme x86_64 emit_encoded
        sha_cm = _sha256_file(crackme_x64)
        meta_cm = parse_binary_metadata(crackme_x64)
        assert meta_cm.arch == "x86_64"

        res_cm = batch_decrypt_callsites(
            crackme_x64,
            sha_cm,
            meta_cm,
            backend,
            "emit_encoded",
            store=store,
            persist_annotations=True,
        )
        assert res_cm.total_call_sites == 3
        assert res_cm.succeeded == 3, [r.model_dump() for r in res_cm.results]
        assert {r.decoded_text for r in res_cm.results} == EXPECTED_CRACKME_MESSAGES
        assert res_cm.annotations_written == 3

        # 2. decrypt_str (tests callee-saved %rbx stack buffer reuse across calls!) + decrypt_alloc
        sha_dec = _sha256_file(decryptors_x64)
        meta_dec = parse_binary_metadata(decryptors_x64)
        assert meta_dec.arch == "x86_64"

        res_buf = batch_decrypt_callsites(
            decryptors_x64,
            sha_dec,
            meta_dec,
            backend,
            "decrypt_str",
        )
        assert res_buf.total_call_sites == 3
        assert res_buf.succeeded == 3, [r.model_dump() for r in res_buf.results]
        assert {r.decoded_text for r in res_buf.results} == {
            "c2.alpha.example:8443",
            "staging-key-9942",
            "mutex://rikune-batch",
        }

        res_alloc = batch_decrypt_callsites(
            decryptors_x64,
            sha_dec,
            meta_dec,
            backend,
            "decrypt_alloc",
        )
        assert res_alloc.total_call_sites == 2
        assert res_alloc.succeeded == 2, [r.model_dump() for r in res_alloc.results]
        assert {r.decoded_text for r in res_alloc.results} == {
            "heap-secret-one",
            "heap-secret-two",
        }
    finally:
        store.close()


def test_batch_decrypt_unoptimized_o0_stack_spills(tmp_path: Path) -> None:
    """Verify batch decryption works even on -O0 binaries with stack-spilled buffer pointers."""
    bin_path = _compile_decryptors_fixture(tmp_path, opt="-O0")
    backend, store = _make_rizin_backend(tmp_path)
    try:
        sha = _sha256_file(bin_path)
        meta = parse_binary_metadata(bin_path)

        res_buf = batch_decrypt_callsites(bin_path, sha, meta, backend, "decrypt_str")
        assert res_buf.total_call_sites == 3
        assert res_buf.succeeded == 3, [r.model_dump() for r in res_buf.results]
        assert {r.decoded_text for r in res_buf.results} == {
            "c2.alpha.example:8443",
            "staging-key-9942",
            "mutex://rikune-batch",
        }

        res_memcpy = batch_decrypt_callsites(bin_path, sha, meta, backend, "decrypt_via_memcpy")
        assert res_memcpy.total_call_sites == 2
        assert res_memcpy.succeeded == 2, [r.model_dump() for r in res_memcpy.results]
        assert {r.decoded_text for r in res_memcpy.results} == {
            "memcpy-ret-payload",
            "second-memcpy-str",
        }
    finally:
        store.close()
