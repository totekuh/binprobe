"""Unit tests for allocation sizing (``allocs``) and sink specs (``sinks``).

Pure-python: Funcs built in memory with the shared builders. See the Docker e2e
suite for integrated detection on real compiled code.
"""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.allocs import find_allocations


class TestAllocSize:
    def test_known_allocator_reads_size_arg_not_flags(self):
        # __kmalloc(size, flags): a variable size yields no constant capacity; the
        # GFP-flags constant in arg1 must never be read as the size.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__kmalloc", [vn("v1"), const(0x20)])]),
        )
        assert find_allocations(f) == []
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__kmalloc", [const(0x100), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x100]

    def test_skb_allocator_reads_arg0_only(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__alloc_skb", [vn("v1"), const(0x20), const(0)])]),
        )
        assert find_allocations(f) == []

    def test_calloc_family_is_count_times_size(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "kcalloc", [const(0x10), const(0x20), const(0xCC0)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x200]

    def test_unknown_wrapper_uses_single_plausible_constant(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "RTMP_SomeAllocateThing", [const(0), const(0x800)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x800]

    def test_page_allocator_is_skipped(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__get_free_pages", [const(0x20), const(3)])]),
        )
        assert find_allocations(f) == []

    def test_dealloc_excluded_from_allocator_heuristic(self):
        for name in ("dealloc_buf", "vfree_alloc_free", "unalloc_region"):
            f = mkfunc(
                ops=[op(0, "CALL", out="v", addr="1000")],
                calls=_calls([(0, name, [vn("vptr"), const(64)])]),
            )
            assert find_allocations(f) == [], f"{name} should not match as allocator"

    def test_devm_kmalloc_reads_size_arg1_not_device_or_flags(self):
        # devm_kmalloc(dev, size, flags): device is arg0, size arg1, GFP arg2.
        # Only arg1 (64) is the capacity; the flags const must not be read.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "devm_kmalloc", [vn("vdev"), const(64), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [64]

    def test_devm_kcalloc_is_count_times_size_at_shifted_args(self):
        # devm_kcalloc(dev, count, size): product of arg1*arg2.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "devm_kcalloc", [vn("vdev"), const(8), const(16), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [128]

    def test_krealloc_reads_size_arg1(self):
        # krealloc(ptr, size, flags): ptr arg0, size arg1.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "krealloc", [vn("vptr"), const(256), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [256]

    def test_vmalloc_node_reads_arg0(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "vmalloc_node", [const(0x1000), vn("vnode")])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x1000]

    def test_unknown_wrapper_lone_const_recorded_with_variable_arg(self):
        # acme_alloc(ptr /*var*/, 2048): the lone plausible constant is taken as
        # the size even though a variable argument (often a context pointer) is
        # present. Whether that constant is trustworthy is decided later, in
        # recover_capacity (see TestCapacity), not here.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "acme_alloc", [vn("vptr"), const(0x800)])]),
        )
        allocs = find_allocations(f)
        assert [a["size"] for a in allocs] == [0x800]
        assert allocs[0]["unknown"] is True
        assert allocs[0]["var_arg_vns"] == ["vptr"]

    def test_unknown_wrapper_two_plausible_constants_is_refused(self):
        # Two plausible constants, no argument order known: ambiguous -> refuse.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "acme_alloc", [const(0x800), const(0x1000)])]),
        )
        assert find_allocations(f) == []

    def test_outparam_wrapper_keeps_lone_const_size(self):
        # alloc_buf(&p, 64): void return, the pointer arg is variable and the
        # lone constant is the size — recovered despite the variable argument.
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],  # no output: out-param allocator
            calls=_calls([(0, "alloc_buf", [vn("voutp"), const(64)])]),
        )
        allocs = find_allocations(f)
        assert [a["size"] for a in allocs] == [64]
        assert allocs[0]["has_output"] is False


class TestAllocatorNameGating:
    """`alloca` and non-pointer-returning helpers are not heap allocators."""

    def test_alloca_not_heap_allocator(self):
        # alloca is a stack allocation; its size must not bound a heap buffer.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "alloca", [const(0x80)])]),
        )
        assert find_allocations(f) == []

    def test_unknown_wrapper_nonpointer_return_rejected(self):
        # my_alloc_handle() -> int with a lone const: an id, not a buffer.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=[
                {
                    "seq": 0,
                    "callee": "my_alloc_handle",
                    "args": [const(0x100)],
                    "return_type": "int",
                }
            ],
        )
        assert find_allocations(f) == []

    def test_unknown_wrapper_pointer_return_accepted(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=[
                {
                    "seq": 0,
                    "callee": "my_alloc_buf",
                    "args": [const(0x100)],
                    "return_type": "void *",
                }
            ],
        )
        assert [a["size"] for a in find_allocations(f)] == [0x100]

    def test_unknown_wrapper_no_type_info_permissive(self):
        # Pre-schema-v9 (no return_type): keep the permissive lone-const behaviour.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "my_alloc_buf", [const(0x100)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x100]
