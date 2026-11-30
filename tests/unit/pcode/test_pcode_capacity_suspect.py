"""Tests for suspect unknown-wrapper alloc filtering in field-matched capacity.

Bug 8.7c: tier 2 (field-matched) called ``allocation_fields`` with the
unfiltered allocation list, bypassing ``_drop_suspect_unknown``.  A suspect
unknown-wrapper allocation (heuristic constant from an ``*alloc*``-named
function) got HIGH-confidence field-matched capacity even though the
allocation size was unreliable.  The fix passes the filtered list.
"""

from _pcode_builders import A0, const, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.capacity import recover_capacity
from binprobe.pcode.analysis.sinks import find_sinks


def _field_matched_func(alloc_callee, alloc_args, length_vn_name):
    """Build a function with an alloc stored to a field and dest loaded from it.

    The sink is ``memcpy(dest_loaded_from_field, src, length)`` where
    ``length`` is the varnode named ``length_vn_name``.
    """
    return mkfunc(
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
                (0, alloc_callee, alloc_args),
                (5, "memcpy", [vn("vdest"), vn("vsrc"), vn(length_vn_name, 4)]),
            ]
        ),
        varnodes=[A0],
    )


class TestSuspectAllocFieldMatch:
    """Field-matched capacity must respect the _drop_suspect_unknown filter."""

    def _sink(self, f):
        return find_sinks(f)[0]

    def test_known_alloc_field_matched_high(self):
        """malloc(64) stored to field, dest loaded from same field → high."""
        f = _field_matched_func("malloc", [const(64)], "vn")
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (64, "heap", "high")
        assert "@field" in detail

    def test_suspect_alloc_filtered_from_field_match(self):
        """Unknown wrapper whose var arg reaches the copied length is suspect.

        my_alloc_wrapper(vn, 0x100): ``vn`` is the copied length → 0x100 is a
        flag, not the size.  The suspect alloc must be dropped from field-match
        (and all tiers), so no capacity is recovered.
        """
        f = _field_matched_func("my_alloc_wrapper", [vn("vn"), const(0x100)], "vn")
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf, detail) == (None, None, None, None)

    def test_unknown_alloc_unrelated_var_field_matched_high(self):
        """Unknown wrapper whose var arg does NOT reach the length is kept.

        my_alloc_wrapper(vctx, 0x100): ``vctx`` is a context pointer, not the
        copied length ``vn``.  The lone constant 0x100 IS the size, so the
        alloc is not suspect and field-match returns high confidence.
        """
        f = _field_matched_func("my_alloc_wrapper", [vn("vctx"), const(0x100)], "vn")
        cap, src, conf, detail = recover_capacity(f, self._sink(f))
        assert (cap, src, conf) == (0x100, "heap", "high")
        assert "@field" in detail
