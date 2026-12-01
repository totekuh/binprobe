/* Sink-type classification cases for the store-extent checker.
 *
 * Tests that the checker distinguishes copy_call (memcpy with constant length),
 * store_group (3+ adjacent raw STOREs), and field_store (1-2 isolated STOREs
 * at large offsets).  field_store gets low confidence or is suppressed. */
#include "sink.h"

struct big_ctx {
    char header[64];
    char payload[64];
    char trailer[128];
};

/* --- Positive: constant memcpy exceeding guard (copy_call) --- */

__attribute__((optimize("O0")))
E2E_CASE long pos_store_extent_memcpy_sink_cap64(
    struct big_ctx *out, const char *src, unsigned int len)
{
    if (len >= 32) {
        memcpy(out->header, src, 128);
    }
    return (long)out;
}

/* --- Positive: 4+ adjacent raw STOREs exceeding guard (store_group) --- */

__attribute__((optimize("O0")))
E2E_CASE long pos_store_extent_store_group_cap16(
    char *out, const char *src, unsigned int len)
{
    if (len >= 16) {
        *(int *)(out + 0)  = 0x41414141;
        *(int *)(out + 4)  = 0x42424242;
        *(int *)(out + 8)  = 0x43434343;
        *(int *)(out + 12) = 0x44444444;
        *(int *)(out + 48) = 0x45454545;
    }
    return (long)out;
}

/* --- Negative: single field STORE at large offset (field_store) ---
 * A single write to a field deep inside a struct should NOT be reported as
 * a high-confidence store-extent overflow.  It's a typed field access. */

__attribute__((optimize("O0")))
E2E_CASE long neg_field_store_isolated(
    char *out, const char *src, unsigned int len)
{
    if (len >= 16) {
        *(int *)(out + 0x200) = 0xdeadbeef;
    }
    return (long)out;
}

/* --- Negative: writes to multiple struct fields, all within bounds ---
 * Four writes inside a large struct should not be treated as overflow. */

struct wifi_node {
    char basic[256];
    char rates[256];
    char ht_caps[256];
    char vht_caps[256];
};

__attribute__((optimize("O0")))
E2E_CASE long neg_struct_within_bounds(
    struct wifi_node *node, const char *pkt, unsigned int pkt_len)
{
    if (pkt_len >= 32) {
        *(int *)(((char *)node) + 0)    = 1;
        *(int *)(((char *)node) + 0x100) = 2;
        *(int *)(((char *)node) + 0x200) = 3;
        *(int *)(((char *)node) + 0x300) = 4;
    }
    return (long)node;
}
