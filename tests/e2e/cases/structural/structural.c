#include "sink.h"

/* --- Multi-sink: two sinks in one function --- */

E2E_CASE long pos_multi_sink_second_cap32(long n) {
    char *big = malloc(64);
    char *small = malloc(32);
    char src[128];
    if (n <= 64) {
        memcpy(big, src, n);
        memcpy(small, src, n);
    }
    return (long)big + (long)small;
}

E2E_CASE long pos_multi_sink_mixed_cap16(long n) {
    char *buf = malloc(16);
    char src[128];
    if (n <= 32) {
        memcpy(buf, src, n);
        strncpy(buf, src, n);
    }
    return (long)buf;
}

E2E_CASE long neg_multi_sink_both_safe(unsigned long n, unsigned long m) {
    char *a = malloc(64);
    char *b = malloc(32);
    char src[128];
    if (n <= 64)
        memcpy(a, src, n);
    if (m <= 32)
        memcpy(b, src, m);
    return (long)a + (long)b;
}

/* --- Multi-alloc: two allocations, different sizes --- */

E2E_CASE long pos_multi_alloc_wrong_buf_cap16(long n) {
    char *small = malloc(16);
    char *big = malloc(64);
    char src[128];
    if (n <= 64) {
        memcpy(small, src, n);
    }
    return (long)small + (long)big;
}

E2E_CASE long neg_multi_alloc_correct(unsigned long n) {
    char *small = malloc(16);
    char *big = malloc(64);
    char src[128];
    if (n <= 64)
        memcpy(big, src, n);
    return (long)small + (long)big;
}

/* --- Nested control flow --- */

E2E_CASE long pos_nested_if_cap32(long n, int flag) {
    char *buf = malloc(32);
    char src[128];
    if (flag) {
        if (n <= 64) {
            memcpy(buf, src, n);
        }
    }
    return (long)buf;
}

E2E_CASE long pos_switch_sink_cap32(long n, int cmd) {
    char *buf = malloc(32);
    char src[128];
    switch (cmd) {
    case 1:
        if (n <= 64)
            memcpy(buf, src, n);
        break;
    case 2:
        break;
    }
    return (long)buf;
}

E2E_CASE long neg_nested_guard(unsigned long n, int flag) {
    char *buf = malloc(32);
    char src[128];
    if (flag) {
        if (n <= 32) {
            memcpy(buf, src, n);
        }
    }
    return (long)buf;
}

__attribute__((optimize("O0")))
E2E_CASE long pos_struct_field_indirect_cap32(unsigned int n, const char *src)
{
    struct Sfm *f = (struct Sfm *)malloc(128);
    f->buf = (char *)malloc(32);
    if (n <= 64)
        memcpy(f->buf, src, n);
    return f->buf[0];
}
