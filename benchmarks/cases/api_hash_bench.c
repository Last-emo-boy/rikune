#include <stdint.h>
#include <stdio.h>

#if defined(__GNUC__)
#define NOINLINE __attribute__((noinline))
#define RETAIN __attribute__((used))
#else
#define NOINLINE
#define RETAIN
#endif

static uint32_t rotl32(uint32_t x, unsigned int r) {
    return (x << r) | (x >> (32U - r));
}

/* Custom non-standard API hash function for Unicorn dynamic inversion */
NOINLINE RETAIN uint32_t custom_api_hash(const char *name) {
    uint32_t h = 0x13572468U;
    while (*name) {
        h = rotl32(h ^ (uint8_t)*name, 5U) * 0x45d9f3bU + 0x1337U;
        name++;
    }
    return h;
}

/* Uses standard ROR13 hashes for VirtualAlloc (0x91afca54) and LoadLibraryA (0xec0e4e8e) */
NOINLINE uint32_t resolve_hidden_apis(uint32_t selector) {
    uint32_t h_va = 0x91afca54U;
    uint32_t h_ll = 0xec0e4e8eU;
    if (selector == 1U) {
        return h_va;
    }
    if (selector == 2U) {
        return h_ll;
    }
    return h_va ^ h_ll;
}

int main(int argc, char **argv) {
    uint32_t a = resolve_hidden_apis((uint32_t)argc);
    uint32_t b = custom_api_hash(argc > 1 ? argv[1] : "VirtualAlloc");
    printf("%08x %08x\n", a, b);
    return 0;
}
