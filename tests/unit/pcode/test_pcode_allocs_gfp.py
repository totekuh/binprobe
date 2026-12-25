"""Tests for GFP-taking allocator handling (bug 8.7a).

kmem_cache_alloc, kmem_cache_alloc_node, and kmem_cache_zalloc take a slab
cache object as arg 0 and GFP flags as arg 1.  The GFP constant (e.g. 0xcc0 =
3264) must NOT be read as a byte-size allocation.  kmem_cache_alloc_trace has an
explicit size at arg 2 and belongs in ALLOC_SPECS.
"""

from binprobe.pcode.analysis.allocs import (
    ALLOC_SPECS,
    KNOWN_ALLOCATORS,
    SKIP_ALLOCATORS,
    find_allocations,
)
from tests.unit._pcode_builders import calls, const, mkfunc, op, vn

# ---------------------------------------------------------------------------
# Spec / skip-set membership
# ---------------------------------------------------------------------------


def test_kmem_cache_alloc_in_skip():
    assert "kmem_cache_alloc" in SKIP_ALLOCATORS


def test_kmem_cache_alloc_node_in_skip():
    assert "kmem_cache_alloc_node" in SKIP_ALLOCATORS


def test_kmem_cache_zalloc_in_skip():
    assert "kmem_cache_zalloc" in SKIP_ALLOCATORS


def test_kmem_cache_alloc_trace_in_specs():
    spec = ALLOC_SPECS.get("kmem_cache_alloc_trace")
    assert spec is not None
    assert spec == {"size": 2}


# ---------------------------------------------------------------------------
# Positive: malloc still works
# ---------------------------------------------------------------------------


def test_malloc_still_found():
    """malloc(64) must still produce a 64-byte allocation."""
    func = mkfunc(
        ops=[
            op(0, "CALL", out="v10", ins=[vn("target")], addr="1000"),
        ],
        calls=calls([(0, "malloc", [const(64)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["callee"] == "malloc"
    assert allocs[0]["size"] == 64


# ---------------------------------------------------------------------------
# Negative: kmem_cache_alloc family skipped
# ---------------------------------------------------------------------------


def test_kmem_cache_alloc_skipped():
    """kmem_cache_alloc(cache_var, 0xcc0) must NOT produce an allocation."""
    func = mkfunc(
        ops=[
            op(0, "CALL", out="v10", ins=[vn("target")], addr="1000"),
        ],
        calls=calls([(0, "kmem_cache_alloc", [vn("cache"), const(0xCC0)])]),
    )
    allocs = find_allocations(func)
    assert allocs == []


def test_kmem_cache_zalloc_skipped():
    """kmem_cache_zalloc(cache_var, 0xcc0) must NOT produce an allocation."""
    func = mkfunc(
        ops=[
            op(0, "CALL", out="v10", ins=[vn("target")], addr="1000"),
        ],
        calls=calls([(0, "kmem_cache_zalloc", [vn("cache"), const(0xCC0)])]),
    )
    allocs = find_allocations(func)
    assert allocs == []


def test_kmem_cache_alloc_node_skipped():
    """kmem_cache_alloc_node(cache, flags, node) must NOT produce an alloc."""
    func = mkfunc(
        ops=[
            op(0, "CALL", out="v10", ins=[vn("target")], addr="1000"),
        ],
        calls=calls(
            [
                (0, "kmem_cache_alloc_node", [vn("cache"), const(0xCC0), const(0)]),
            ]
        ),
    )
    allocs = find_allocations(func)
    assert allocs == []


# ---------------------------------------------------------------------------
# Positive: kmem_cache_alloc_trace reads size from arg 2
# ---------------------------------------------------------------------------


def test_kmem_cache_alloc_trace_reads_size():
    """kmem_cache_alloc_trace(cache, flags, size) reads size from arg 2."""
    func = mkfunc(
        ops=[
            op(0, "CALL", out="v10", ins=[vn("target")], addr="1000"),
        ],
        calls=calls(
            [
                (0, "kmem_cache_alloc_trace", [vn("cache"), const(0xCC0), const(128)]),
            ]
        ),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["callee"] == "kmem_cache_alloc_trace"
    assert allocs[0]["size"] == 128


def test_kmem_cache_alloc_trace_variable_size_yields_none():
    """kmem_cache_alloc_trace with variable size arg yields no allocation."""
    func = mkfunc(
        ops=[
            op(0, "CALL", out="v10", ins=[vn("target")], addr="1000"),
        ],
        calls=calls(
            [
                (0, "kmem_cache_alloc_trace", [vn("cache"), const(0xCC0), vn("sz")]),
            ]
        ),
    )
    allocs = find_allocations(func)
    assert allocs == []


# ---------------------------------------------------------------------------
# Catalog import coverage (ghidra-decomp integration)
# ---------------------------------------------------------------------------


def test_catalog_covers_kernel_allocators():
    """Spot-check kernel allocators gained from ghidra-decomp catalog."""
    assert ALLOC_SPECS["kzalloc_node"] == {"size": 0}
    assert ALLOC_SPECS["kvmalloc_node"] == {"size": 0}
    assert ALLOC_SPECS["netdev_alloc_skb"] == {"size": 1}
    assert ALLOC_SPECS["sock_kmalloc"] == {"size": 1}
    assert ALLOC_SPECS["dma_alloc_coherent"] == {"size": 1}
    assert ALLOC_SPECS["napi_alloc_skb"] == {"size": 1}


def test_catalog_covers_userspace_allocators():
    """Spot-check userspace allocators from ghidra-decomp catalog."""
    assert ALLOC_SPECS["g_malloc"] == {"size": 0}
    assert ALLOC_SPECS["HeapAlloc"] == {"size": 2}
    assert ALLOC_SPECS["_Znwm"] == {"size": 0}
    assert ALLOC_SPECS["pvPortMalloc"] == {"size": 0}
    assert ALLOC_SPECS["__rust_alloc"] == {"size": 0}
    assert ALLOC_SPECS["sqlite3_malloc"] == {"size": 0}


def test_binprobe_only_entries_preserved():
    """Entries not in ghidra-decomp catalog must still be present."""
    assert ALLOC_SPECS["xmalloc"] == {"size": 0}
    assert ALLOC_SPECS["devm_kmalloc_array"] == {"count": 1, "size": 2}
    assert ALLOC_SPECS["vmalloc_node"] == {"size": 0}


def test_known_allocators_covers_non_alloc_names():
    """Names without 'alloc' substring must be in KNOWN_ALLOCATORS."""
    for name in ("_Znwm", "_Znam", "strdup", "g_memdup2", "skb_copy", "kmemdup"):
        assert name in KNOWN_ALLOCATORS, f"{name} missing from KNOWN_ALLOCATORS"


# ---------------------------------------------------------------------------
# Behavioral: catalog entries read correct arg, not flags/node/device
# ---------------------------------------------------------------------------


def test_netdev_alloc_skb_reads_size_arg1_not_device():
    """netdev_alloc_skb(dev, size): size at arg 1, device at arg 0."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "netdev_alloc_skb", [vn("vdev"), const(256)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["size"] == 256


def test_netdev_alloc_skb_variable_size_yields_none():
    """netdev_alloc_skb with variable size must not pick device constant."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "netdev_alloc_skb", [const(0x40), vn("vlen")])]),
    )
    assert find_allocations(func) == []


def test_sock_kmalloc_reads_size_arg1_not_priority():
    """sock_kmalloc(sk, size, priority): size at arg 1."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "sock_kmalloc", [vn("vsk"), const(512), const(0x20)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["size"] == 512


def test_kzalloc_node_reads_size_arg0_not_flags_or_node():
    """kzalloc_node(size, flags, node): size at arg 0."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "kzalloc_node", [const(128), const(0xCC0), const(0)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["size"] == 128


def test_heap_alloc_reads_size_arg2():
    """HeapAlloc(hHeap, flags, size): size at arg 2."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "HeapAlloc", [vn("vheap"), const(0x8), const(1024)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["size"] == 1024


def test_cpp_operator_new_reads_size_arg0():
    """_Znwm (operator new) is recognized despite no 'alloc' in name."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "_Znwm", [const(64)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["size"] == 64


def test_g_malloc_recognized_via_catalog():
    """g_malloc(size): glib allocator at arg 0."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "g_malloc", [const(256)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["size"] == 256


def test_dma_alloc_coherent_reads_size_arg1():
    """dma_alloc_coherent(dev, size, ...): size at arg 1."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "dma_alloc_coherent", [vn("vdev"), const(4096), vn("vdma"), const(0)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["size"] == 4096


def test_reallocarray_is_product_of_args():
    """reallocarray(ptr, count, size): product of arg 1 * arg 2."""
    func = mkfunc(
        ops=[op(0, "CALL", out="v10", addr="1000")],
        calls=calls([(0, "reallocarray", [vn("vptr"), const(16), const(32)])]),
    )
    allocs = find_allocations(func)
    assert len(allocs) == 1
    assert allocs[0]["size"] == 512


def test_skip_entries_from_catalog_are_skipped():
    """strdup and skb_copy have None specs and must be skipped."""
    for name in ("strdup", "skb_copy", "skb_clone"):
        assert name in SKIP_ALLOCATORS, f"{name} should be in SKIP_ALLOCATORS"
        func = mkfunc(
            ops=[op(0, "CALL", out="v10", addr="1000")],
            calls=calls([(0, name, [vn("v1")])]),
        )
        assert find_allocations(func) == [], f"{name} should produce no allocation"
