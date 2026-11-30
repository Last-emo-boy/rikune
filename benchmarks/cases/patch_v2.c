#include <stddef.h>
#include <stdio.h>
#include <string.h>

#if defined(__GNUC__)
#define NOINLINE __attribute__((noinline))
#else
#define NOINLINE
#endif

NOINLINE int parse_header(const char *buf) {
    if (!buf) return -1;
    return (int)strlen(buf);
}

NOINLINE int validate_bounds(size_t n, size_t cap) {
    return n > 0 && n < cap;
}

NOINLINE int process_packet(const char *buf, size_t n) {
    char local[32];
    if (!validate_bounds(n, sizeof(local))) {
        return -1;
    }
    memcpy(local, buf, n);
    local[n] = '\0';
    return (int)local[0];
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    int len = parse_header(argv[1]);
    if (len < 0) return 2;
    return process_packet(argv[1], (size_t)len);
}
