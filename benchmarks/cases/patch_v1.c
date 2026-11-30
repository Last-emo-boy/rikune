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

NOINLINE int process_packet(const char *buf, size_t n) {
    char local[32];
    memcpy(local, buf, n);
    return (int)local[0];
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    int len = parse_header(argv[1]);
    return process_packet(argv[1], (size_t)len);
}
