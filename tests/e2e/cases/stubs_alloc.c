/* Allocator stubs: malloc, kernel slab, devm, network, DMA, userspace. */
#include "sink.h"

void *malloc(size_t size)
{
    return _bump(size);
}

int posix_memalign(void **out, size_t align, size_t size)
{
    (void)align;
    *out = _bump(size);
    return 0;
}

void *kmalloc(unsigned long size, int flags)
{
    (void)flags;
    return _bump(size);
}

void *kcalloc(unsigned long count, unsigned long size, int flags)
{
    (void)flags;
    return _bump(count * size);
}

void *devm_kmalloc(void *dev, unsigned long size, int flags)
{
    (void)dev;
    (void)flags;
    return _bump(size);
}

void *devm_kcalloc(void *dev, unsigned long count, unsigned long size, int flags)
{
    (void)dev;
    (void)flags;
    return _bump(count * size);
}

void alloc_buf(void **out, unsigned long size)
{
    *out = _bump(size);
}

void *xmalloc(size_t size)
{
    return _bump(size);
}

void *g_malloc(size_t size)
{
    return _bump(size);
}

void *reallocarray(void *ptr, size_t count, size_t size)
{
    (void)ptr;
    return _bump(count * size);
}

void *netdev_alloc_skb(void *dev, unsigned long size)
{
    (void)dev;
    return _bump(size);
}

void *sock_kmalloc(void *sk, unsigned long size, int priority)
{
    (void)sk;
    (void)priority;
    return _bump(size);
}

void *kzalloc_node(unsigned long size, int flags, int node)
{
    (void)flags;
    (void)node;
    return _bump(size);
}

void *dma_alloc_coherent(void *dev, unsigned long size, void *dma, int flags)
{
    (void)dev;
    (void)dma;
    (void)flags;
    return _bump(size);
}

__attribute__((noinline))
void *acme_alloc(unsigned long size)
{
    return _bump(size);
}

__attribute__((noinline))
void *acme_alloc2(unsigned long size, int flags)
{
    (void)flags;
    return _bump(size);
}
