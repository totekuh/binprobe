/* Struct-size-awareness cases for the store-extent checker.
 *
 * When all writes through a parameter pointer fall within a known struct's
 * total size (from struct_map.json), the finding should be suppressed. */
#include "sink.h"

struct small_ctx {
    char field_a[64];
    char field_b[64];
    char field_c[128];
    char field_d[256];
    char field_e[512];
};

/* --- Negative: writes within known struct bounds ---
 * Function takes a 1024-byte struct pointer, writes to fields at offsets
 * 0, 64, 128, 256.  Guard constrains a separate length param.  All writes
 * are within the struct size (1024 bytes). */

__attribute__((optimize("O0")))
E2E_CASE long neg_struct_field_write_within_bounds(
    struct small_ctx *ctx, const char *data, unsigned int data_len)
{
    if (data_len >= 16) {
        *(int *)(((char *)ctx) + 0)   = 0x11111111;
        *(int *)(((char *)ctx) + 64)  = 0x22222222;
        *(int *)(((char *)ctx) + 128) = 0x33333333;
        *(int *)(((char *)ctx) + 256) = 0x44444444;
    }
    return (long)ctx;
}

struct tiny_ctx {
    char name[32];
    char data[32];
};

/* --- Positive: writes extending past struct size ---
 * Struct is 64 bytes total.  Write at offset 256 is 192 bytes past the end.
 * This should fire even with struct-size awareness. */

__attribute__((optimize("O0")))
E2E_CASE long pos_store_extent_beyond_struct_cap256(
    struct tiny_ctx *ctx, const char *data, unsigned int data_len)
{
    if (data_len >= 16) {
        *(int *)(((char *)ctx) + 0)   = 0xAAAAAAAA;
        *(int *)(((char *)ctx) + 32)  = 0xBBBBBBBB;
        *(int *)(((char *)ctx) + 64)  = 0xCCCCCCCC;
        *(int *)(((char *)ctx) + 256) = 0xDDDDDDDD;
    }
    return (long)ctx;
}

/* --- Negative: cross-pointer guard ---
 * Guard constrains param_2 (input length), writes go through param_1
 * (output struct).  These are different allocations.  Should be suppressed
 * by cross-pointer filter (3+ params, raw STOREs only on output param). */

struct output_hdr {
    int status;
    int flags;
    int count;
    int reserved;
};

__attribute__((optimize("O0")))
E2E_CASE long neg_cross_pointer_guard_struct(
    struct output_hdr *out, const char *input, unsigned int input_len)
{
    if (input_len >= 32) {
        out->status   = 1;
        out->flags    = 0x0F;
        out->count    = (int)input_len;
        out->reserved = 0;
    }
    return (long)out;
}
