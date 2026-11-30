"""Tests that SKIP_ALLOCATORS (page-order allocators) are excluded from
allocation discovery, including the out-param fallback path.

Regression for bug 8.7b: the out-param fallback in ``find_allocations`` did not
check ``SKIP_ALLOCATORS``, so ``get_free_page(GFP)`` with no return output had
its GFP flags constant read as a byte size.
"""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.allocs import find_allocations


class TestSkipAllocatorsOutParam:
    def test_malloc_still_found(self):
        # Positive: a normal allocator with constant size is still discovered.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "malloc", [const(64)])]),
        )
        allocs = find_allocations(f)
        assert len(allocs) == 1
        assert allocs[0]["size"] == 64
        assert allocs[0]["callee"] == "malloc"

    def test_kmalloc_reads_correct_size_arg(self):
        # Positive: known allocator with spec reads size from the correct arg,
        # not the GFP flags.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "kmalloc", [const(128), const(0xCC0)])]),
        )
        allocs = find_allocations(f)
        assert len(allocs) == 1
        assert allocs[0]["size"] == 128

    def test_get_free_page_excluded_with_output(self):
        # Negative: get_free_page returns a page address, but we must never
        # read its GFP flags constant as a byte size.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "get_free_page", [const(0xCC0)])]),
        )
        assert find_allocations(f) == []

    def test_get_free_page_excluded_outparam_fallback(self):
        # Negative / regression: get_free_page with NO output (out-param style)
        # must still be excluded.  Before the fix, the out-param fallback read
        # the 0xCC0 GFP constant as a 3264-byte allocation.
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],  # no output
            calls=_calls([(0, "get_free_page", [const(0xCC0)])]),
        )
        assert find_allocations(f) == []

    def test_get_free_pages_excluded_outparam_fallback(self):
        # __get_free_pages(gfp, order): both args are small constants; the
        # out-param fallback must not pick one as a byte size.
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],  # no output
            calls=_calls([(0, "__get_free_pages", [const(0x20), const(3)])]),
        )
        assert find_allocations(f) == []

    def test_alloc_pages_excluded(self):
        # alloc_pages(gfp, order): page-order allocator, must not produce an
        # allocation even though the name contains "alloc".
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "alloc_pages", [const(0xCC0), const(2)])]),
        )
        assert find_allocations(f) == []

    def test_alloc_pages_excluded_outparam_fallback(self):
        # alloc_pages with no output: out-param fallback must also be blocked.
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],  # no output
            calls=_calls([(0, "alloc_pages", [vn("vgfp"), const(4096)])]),
        )
        assert find_allocations(f) == []
