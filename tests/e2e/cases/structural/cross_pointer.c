/* Cross-pointer and struct-field-access negative cases.
 *
 * Exercises patterns where a guard constrains one parameter while writes go
 * through another (cross-pointer), isolated struct-field stores, and
 * implausible guard-to-extent ratios. The active checkers must NOT flag these.
 *
 * pos_* = should produce a confirmed finding (from an active checker).
 * neg_* = should NOT produce any finding.
 */
#include "sink.h"
#include <stdint.h>

/* ---- Positive: guard and write share the same parameter ---- */

/* Guard on len (param_2), memcpy into buf (param_1) which is ALSO sized by
 * the guard. The guard admits 128 into a 64-byte buffer — a guard-capacity
 * mismatch the guard-mismatch checker detects. */
__attribute__((optimize("O0")))
E2E_CASE long pos_guard_mismatch_same_param_cap64(unsigned int n,
                                                  const char *src)
{
    char buf[64];
    if (n <= 128)
        memcpy(buf, src, n);
    return buf[0];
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

/* Same-param but guard is correct: guard admits <= 64 into 64-byte stack buf.
 * No overflow — exact fit. */
__attribute__((optimize("O0")))
E2E_CASE long neg_exact_guard_fit(unsigned int n,
                                  const char *src)
{
    char buf[64];
    if (n <= 64)
        memcpy(buf, src, n);
    return buf[0];
}
