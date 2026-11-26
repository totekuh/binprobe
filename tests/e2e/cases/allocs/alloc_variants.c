/* Allocator variant cases: kmalloc, kcalloc, devm_kmalloc, copy_from/to_user,
 * field-matched capacity, and unknown wrapper allocators. */
#include "sink.h"

/* kmalloc(32, flags): size is arg0, the GFP flags in arg1 must be ignored. */
E2E_CASE long pos_kmalloc_const_cap32(unsigned int n, const char *src)
{
    char *p = kmalloc(32, 0xcc0);
    if (n <= 64)
        memcpy(p, src, n);
    return p[0];
}

/* copy_from_user into a 16B buffer, guard permits 64. */
E2E_CASE long pos_copy_from_user_cap16(unsigned int n, const void *u)
{
    char *p = malloc(16);
    if (n <= 64)
        copy_from_user(p, u, n);
    return p[0];
}

/* Field-matched capacity (the reference-bug shape): the copy destination is
 * loaded from a struct field, and the allocation that fills that field is
 * textually *after* the sink. The buffer therefore cannot share the alloc's SSA
 * return value (that would fire the direct tier), so the link is made purely by
 * field identity — store-into-field intersected with load-from-field, which is
 * order-independent. Capacity 64, guard permits 256. */
E2E_CASE long pos_field_matched_cap64(struct Sfm *s, const void *src, unsigned int n)
{
    if (n <= 0x100)
        memcpy(s->buf, src, n);
    s->buf = kmalloc(64, 0xcc0);
    return s->buf[0];
}

/* kcalloc(count=8, size=16): capacity is the product (128). Both operands are
 * constant, so the count*size path recovers 128. Guard permits 256. */
E2E_CASE long pos_kcalloc_cap128(unsigned int n, const char *src)
{
    char *p = kcalloc(8, 16, 0);
    if (n <= 256)
        memcpy(p, src, n);
    return p[0];
}

/* devm_kmalloc(dev, size, flags): the size is arg1, with the struct device at
 * arg0 and GFP flags at arg2. The arg-aware spec must read 64 from arg1 — not
 * the device pointer or the flags constant. The _cap64 assertion fails if the
 * wrong argument is read. Guard permits 128. */
E2E_CASE long pos_devm_kmalloc_cap64(void *dev, unsigned int n, const char *src)
{
    char *p = devm_kmalloc(dev, 64, 0xcc0);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* Unknown allocator wrapper with a single constant size (the real-driver shape,
 * e.g. RTMP_AllocateFragPacketBuffer(2048)). Matched only by the "alloc" name
 * heuristic; the lone constant 64 is the capacity, guard permits 128. */
E2E_CASE long pos_unknown_wrapper_const_cap64(unsigned int n, const char *src)
{
    char *p = acme_alloc(64);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}

/* copy_to_user(user, kernel, n): the bounded buffer is the KERNEL source at
 * arg1, not the user destination at arg0. Capacity 16 (the kernel buffer),
 * guard permits 64 — an over-read of kernel memory. */
E2E_CASE long pos_copy_to_user_cap16(unsigned int n, void *u)
{
    char *p = malloc(16);
    if (n <= 64)
        copy_to_user(u, p, n);
    return p[0];
}

/* xmalloc(64): userspace allocator wrapper, size at arg0. Guard permits 128. */
E2E_CASE long pos_xmalloc_cap64(unsigned int n, const char *src)
{
    char *p = xmalloc(64);
    if (n <= 128)
        memcpy(p, src, n);
    return p[0];
}
