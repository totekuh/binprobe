/* Cross-pointer and struct-field-access cases for store-extent checker.
 *
 * Tests the cross-pointer filter (guard on one param, write through another),
 * sink-type classification (isolated field stores vs copy calls), and
 * struct-size awareness.
 *
 * pos_* = should produce a confirmed store-extent finding.
 * neg_* = should NOT produce a store-extent finding.
 */
#include "sink.h"
#include <stdint.h>

/* ---- Positive: guard and write share the same parameter ---- */

/* Guard on len (param_2), memcpy into buf (param_1) which is ALSO sized by
 * the guard. Classic store-extent: guard admits 128 into what should be a
 * smaller buffer. The function signature has 2 params, so cross-pointer
 * filter doesn't apply. */
__attribute__((optimize("O0")))
E2E_CASE long pos_store_extent_same_param_cap64(unsigned int n,
                                                 const char *src)
{
    char buf[64];
    if (n <= 128)
        memcpy(buf, src, n);
    return buf[0];
}

/* Guard on len (param_2), constant memcpy of 256 bytes into param_1.
 * Guard admits up to 128, but the CALL uses a constant 256. */
__attribute__((optimize("O0")))
E2E_CASE long pos_store_extent_const_copy_cap128(unsigned int n,
                                                  char *dst,
                                                  const char *src)
{
    if (n <= 128)
        memcpy(dst, src, 256);
    return dst[0];
}

/* ---- Negative: cross-pointer (guard on different param than write) ---- */

struct output_ctx {
    char header[64];
    uint32_t flags;
    char payload[256];
    uint32_t status;
};

/* Kernel handler pattern: func(output*, input*, len).
 * Guard constrains len (input length), writes go to output->field.
 * Different base pointers — should be suppressed by cross-pointer filter. */
__attribute__((optimize("O0")))
E2E_CASE long neg_cross_pointer_guard(struct output_ctx *out,
                                      const uint8_t *input,
                                      unsigned int len)
{
    if (len >= 64) {
        out->flags = *(const uint32_t *)input;
        out->status = len;
    }
    return (long)out;
}

struct wifi_node {
    char data[64];
    uint32_t field_at_0x40;
    char pad[192];
    uint32_t field_at_0x100;
};

/* 3-param handler like ieee80211_recv_asreq: func(node*, skb*, len).
 * Guard on len, raw STORE to node->field_at_0x100. No copy sink to node.
 * Cross-pointer filter: 3+ params, no copy sinks to this base. */
__attribute__((optimize("O0")))
E2E_CASE long neg_cross_pointer_three_params(struct wifi_node *node,
                                             const uint8_t *skb,
                                             unsigned int len)
{
    if (len >= 32) {
        node->field_at_0x40 = *(const uint32_t *)(skb + 4);
        node->field_at_0x100 = len;
    }
    return (long)node;
}

struct big_ctx {
    char prefix[256];
    uint32_t field_at_0x100;
    char suffix[512];
};

/* Isolated field store: guard on len, single write to big->field_at_0x100.
 * This is a struct field access, not a copy. Sink-type = field_store. */
__attribute__((optimize("O0")))
E2E_CASE long neg_single_field_store(struct big_ctx *big,
                                     unsigned int len)
{
    if (len >= 16) {
        big->field_at_0x100 = len;
    }
    return (long)big;
}

/* ---- Ratio filter: copy sinks with implausible guard-to-extent ratio ---- */

/* 3-param func, guard=16, memcpy at offset 0x2000. Extent ~0x2080 >> guard.
 * Ratio > 16x — guard is constraining something unrelated. Suppressed. */
__attribute__((optimize("O0")))
E2E_CASE long neg_cross_pointer_copy_huge_ratio(char *out,
                                                 const char *input,
                                                 unsigned int len)
{
    if (len >= 16)
        memcpy(out + 0x2000, input, 128);
    return out[0];
}

/* 3-param func, guard=16, memcpy of 32 bytes. Extent=32, ratio=2x.
 * Below threshold — fires. */
__attribute__((optimize("O0")))
E2E_CASE long pos_store_extent_copy_small_ratio_cap16(char *buf,
                                                       const char *src,
                                                       unsigned int len)
{
    if (len >= 16)
        memcpy(buf, src, 32);
    return buf[0];
}

/* Same-param but guard is correct: guard admits <= 64 into 64-byte stack buf.
 * No overflow — exact fit. */
__attribute__((optimize("O0")))
E2E_CASE long neg_store_extent_exact_guard(unsigned int n,
                                            const char *src)
{
    char buf[64];
    if (n <= 64)
        memcpy(buf, src, n);
    return buf[0];
}
