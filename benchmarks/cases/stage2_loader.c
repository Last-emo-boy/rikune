#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__GNUC__)
#define NOINLINE __attribute__((noinline))
#else
#define NOINLINE
#endif

/* Stage-2 payload XORed with 0x5a: ELF magic + "stage2_payload_ok\0" */
static const uint8_t encrypted_stage2[] = {
    0x25, 0x1f, 0x16, 0x1c, 0x58, 0x5b, 0x5b, 0x5a,
    0x29, 0x2e, 0x3b, 0x3d, 0x3f, 0x68, 0x05, 0x2a,
    0x3b, 0x23, 0x36, 0x35, 0x3b, 0x3e, 0x05, 0x35,
    0x31, 0x5a,
};

NOINLINE size_t unpack_stage2(uint8_t *out_buf) {
    size_t i;
    size_t n = sizeof(encrypted_stage2);
    for (i = 0; i < n; ++i) {
        out_buf[i] = (uint8_t)(encrypted_stage2[i] ^ 0x5aU);
    }
    return n;
}

int main(void) {
    uint8_t stage2[64];
    size_t len = unpack_stage2(stage2);
    printf("unpacked=%zu\n", len);
    return 0;
}
