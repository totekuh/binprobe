"""Unit tests for capacity recovery (``capacity.recover_capacity``).

Pure-python: Funcs built in memory with the shared builders. Each case pins one
link tier (direct / out-param / field-matched) or a fallback/refusal path; the
Docker e2e suite exercises the same tiers on real compiled code.
"""

from _pcode_builders import A0, FIELD, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.capacity import allocation_fields, recover_capacity
from binprobe.pcode.analysis.sinks import find_sinks


class TestCapacity:
    def _sink(self, f):
        return find_sinks(f)[0]

    def test_direct_link_is_high(self):
        # p = malloc(64); memcpy(p, ...) — dest derives from the alloc return.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")
        assert "direct" in detail

    def test_direct_link_offset_subtracts(self):
        # p = malloc(64); memcpy(p + 32, ...) — effective capacity is 32.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_ADD", out="vp32", ins=[vn("vp"), const(32)]),
                op(2, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (2, "memcpy", [vn("vp32"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert cap == 32, f"expected 64-32=32, got {cap}"
        assert src == "heap"

    def test_field_match_is_high(self):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_ADD", out="vsaddr", ins=[vn("a0"), const(0xE018)]),
                op(2, "STORE", ins=[const(0), vn("vsaddr"), vn("vp")]),
                op(3, "INT_ADD", out="vladdr", ins=[vn("a0"), const(0xE018)]),
                op(4, "LOAD", out="vdest", ins=[const(0), vn("vladdr")]),
                op(5, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(0x800)]),
                    (5, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")]),
                ]
            ),
            varnodes=[A0],
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (0x800, "heap", "high")
        assert "@field" in detail

    def test_outparam_link_is_high(self):
        # void alloc_buf(&p, 64); INDIRECT at the call addr carries the buffer.
        f = mkfunc(
            ops=[
                op(0, "CALL", addr="2000"),  # no output: out-param allocator
                op(1, "INDIRECT", out="vb", ins=[vn("vprev"), const(0x10)], addr="2000"),
                op(2, "CALL", addr="2010"),
            ],
            calls=_calls(
                [
                    (0, "alloc_buf", [vn("voutp"), const(64)]),
                    (2, "memcpy", [vn("vb"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")
        assert "out-param" in detail

    def test_struct_alloc_not_confused_with_field(self):
        # kzalloc(128) → STORE to field → LOAD back as dest: struct size must
        # not leak as buffer capacity through the LOAD address path.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vf", addr="1000"),
                op(1, "INT_ADD", out="fa", ins=[vn("vf"), const(0x40)]),
                op(2, "STORE", ins=[const(0), vn("fa"), vn("vext")]),
                op(3, "LOAD", out="vdst", ins=[const(0), vn("fa")]),
                op(4, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "kzalloc", [const(128), const(0x20)]),
                    (4, "memcpy", [vn("vdst"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        cap, _, conf, detail = recover_capacity(f, self._sink(f))
        if cap == 128:
            assert conf != "high", "struct alloc leaked as HIGH direct capacity"
            assert "direct" not in (detail or ""), "struct alloc on direct tier"

    def test_suspect_not_dropped_through_load(self):
        # acme_alloc(ctx, 2048) + memcpy(p, src, ctx->len): ctx must not leak
        # into length slice through LOAD and cause real alloc to be dropped.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_ADD", out="la", ins=[vn("vctx"), const(0x10)]),
                op(2, "LOAD", out="vlen", ins=[const(0), vn("la")]),
                op(3, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "acme_alloc", [vn("vctx"), const(2048)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vlen", 4)]),
                ]
            ),
        )
        cap, _, _, _ = recover_capacity(f, self._sink(f))
        assert cap == 2048, f"alloc dropped through LOAD leak, got {cap}"

    def test_stack_not_applied_to_heap_return_dest(self):
        # dest is a kmalloc return (CALL@); the stack extent must NOT be used.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="3000"),  # variable-size kmalloc -> no alloc
                op(1, "CALL", addr="3010"),
            ],
            calls=_calls(
                [
                    (0, "kmalloc", [vn("vsz"), const(0x20)]),
                    (1, "memset", [vn("vp"), const(0), vn("vn")]),
                ]
            ),
            locals=[{"size": 64}],
        )
        assert recover_capacity(f, self._sink(f)) == (None, None, None, None)

    def test_unknown_wrapper_const_rejected_when_length_is_alloc_var(self):
        # p = acme_alloc(n, 0x20); memcpy(p, src, n): the copied length n is the
        # wrapper's variable argument, so the constant 0x20 is a flag, not the
        # capacity (the real buffer is n bytes). No capacity may be recovered.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "acme_alloc", [vn("vn"), const(0x20)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        assert recover_capacity(f, self._sink(f)) == (None, None, None, None)

    def test_unknown_wrapper_const_kept_when_length_is_unrelated(self):
        # p = acme_alloc(ctx, 64); memcpy(p, src, n): the variable arg is an
        # unrelated context pointer, so the constant 64 IS the capacity.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "CALL", addr="1010"),
            ],
            calls=_calls(
                [
                    (0, "acme_alloc", [vn("vctx"), const(64)]),
                    (1, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cap, src, conf, _ = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")

    def test_field_links_disagree_takes_largest_at_low_confidence(self):
        # Two allocations stored into two different fields (sizes 64 and 128), and
        # the destination is loaded from both fields: the link is ambiguous, so
        # take the largest and drop to low confidence.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp1", addr="1000"),  # malloc(64)
                op(1, "INT_ADD", out="fa1", ins=[vn("a0"), const(0x10)]),
                op(2, "STORE", ins=[const(0), vn("fa1"), vn("vp1")]),
                op(3, "CALL", out="vp2", addr="1010"),  # malloc(128)
                op(4, "INT_ADD", out="fa2", ins=[vn("a0"), const(0x20)]),
                op(5, "STORE", ins=[const(0), vn("fa2"), vn("vp2")]),
                op(6, "LOAD", out="ld1", ins=[const(0), vn("fa1")]),
                op(7, "LOAD", out="ld2", ins=[const(0), vn("fa2")]),
                op(8, "INT_ADD", out="vdest", ins=[vn("ld1"), vn("ld2")]),
                op(9, "CALL", addr="1020"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "malloc", [const(128)]),
                    (9, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
            varnodes=[A0],
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (128, "heap", "low")
        assert "@field" in detail

    def test_stack_not_applied_to_param_dest_with_scratch_local(self):
        # void f(char *buf){ char tmp[64]; memcpy(buf, ...); } — buf is a caller
        # buffer (param), tmp is unrelated. The scratch local's size must NOT be
        # borrowed as buf's capacity.
        f = mkfunc(
            ops=[op(0, "CALL", addr="3010")],
            calls=_calls([(0, "memcpy", [vn("vbuf"), vn("vsrc"), vn("vn")])]),
            locals=[{"size": 64}],
            varnodes=[
                {
                    "vn": "vbuf",
                    "highvar": "param_1",
                    "storage": {"description": "a0:4", "kind": "register"},
                }
            ],
        )
        assert recover_capacity(f, self._sink(f)) == (None, None, None, None)

    def test_outparam_with_status_return_is_linked(self):
        # posix_memalign(&p, 16, 64) returns an int status (has output) yet
        # delivers its buffer through the pointer arg; the INDIRECT at the call
        # addr must still link it (T3-A: gate on INDIRECT, not void return).
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vstatus", addr="2000"),  # returns status
                op(1, "INDIRECT", out="vb", ins=[vn("vprev"), const(0x10)], addr="2000"),
                op(2, "CALL", addr="2010"),
            ],
            calls=_calls(
                [
                    (0, "posix_memalign", [vn("voutp"), const(16), const(64)]),
                    (2, "memcpy", [vn("vb"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")
        assert "out-param" in detail

    def test_direct_links_disagree_takes_largest_at_low_confidence(self):
        # Two allocations both reach the destination (via a phi) with different
        # sizes: take the largest (least likely to invent an overflow) and drop
        # to low confidence rather than arbitrarily picking one.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp1", addr="1000"),
                op(1, "CALL", out="vp2", addr="1010"),
                op(2, "MULTIEQUAL", out="vdest", ins=[vn("vp1"), vn("vp2")]),
                op(3, "CALL", addr="1020"),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (1, "malloc", [const(128)]),
                    (3, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cap, src, conf, _ = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (128, "heap", "low")

    def test_struct_field_gap(self):
        """PTRADD(param, 19, 8) dest + PTRADD(param, 21, 8) → gap 16, medium."""
        f = mkfunc(
            ops=[
                op(0, "PTRADD", out="vdest", ins=[vn("vbase"), const(19), const(8)]),
                op(1, "PTRADD", out="vother", ins=[vn("vbase"), const(21), const(8)]),
                op(2, "LOAD", out="vtmp", ins=[const(0), vn("vother")]),
                op(3, "CALL", addr="1000"),
            ],
            calls=_calls([(3, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn")])]),
            varnodes=[
                {
                    "vn": "vbase",
                    "highvar": "param_1",
                    "storage": {"kind": "register", "register": "RDI"},
                }
            ],
        )
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (16, "struct", "medium")
        assert "152..168" in detail

    def test_stack_applied_to_stack_dest(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="3010")],
            calls=_calls([(0, "memcpy", [vn("sp"), vn("vsrc"), vn("vn")])]),
            locals=[{"size": 128}],
            varnodes=[
                {
                    "vn": "sp",
                    "highvar": "buf",
                    "storage": {"description": "Stack[-0x80]", "kind": "stack"},
                }
            ],
        )
        cap, src, conf, _ = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (128, "stack", "low")


class TestAllocationFieldsDisagreement:
    """Two allocs stored to the same field: resolve to the largest, order-free."""

    def _build(self, first, second):
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp0", addr="1000"),
                op(1, "CALL", out="vp1", addr="2000"),
                op(2, "INT_ADD", out="vaddr0", ins=[vn("a0"), const(0xE018)]),
                op(3, "STORE", ins=[const(0), vn("vaddr0"), vn("vp0")]),
                op(4, "INT_ADD", out="vaddr1", ins=[vn("a0"), const(0xE018)]),
                op(5, "STORE", ins=[const(0), vn("vaddr1"), vn("vp1")]),
            ],
            calls=_calls([(0, "malloc", [const(first)]), (1, "malloc", [const(second)])]),
            varnodes=[A0],
        )
        return allocation_fields(f).get(FIELD)

    def test_prefers_largest_regardless_of_order(self):
        assert self._build(64, 128) == 128
        assert self._build(128, 64) == 128
