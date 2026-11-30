"""Tests for GFP-taking allocator handling (bug 8.7a).

kmem_cache_alloc, kmem_cache_alloc_node, and kmem_cache_zalloc take a slab
cache object as arg 0 and GFP flags as arg 1.  The GFP constant (e.g. 0xcc0 =
3264) must NOT be read as a byte-size allocation.  kmem_cache_alloc_trace has an
explicit size at arg 2 and belongs in ALLOC_SPECS.
"""

from binprobe.pcode.analysis.allocs import (
    ALLOC_SPECS,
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
