"""Unit tests for offset-0 type disambiguation in cross-func capacity.

When the dest pointer resolves to field offset 0, capacity recovery skips
alloc_map entries unless the dest varnode's type annotation matches an
entry's base_type.  These tests pin that logic.
"""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.alloc_map import FieldCap
from binprobe.pcode.analysis.capacity import recover_capacity
from binprobe.pcode.analysis.sinks import find_sinks

# Base param varnode with struct pointer type annotation.
_TYPED_A0 = {
    "vn": "a0",
    "highvar": "param_1",
    "storage": {"description": "a0:4", "kind": "register"},
    "type": "hci_dev *",
}

# Same but no type annotation.
_UNTYPED_A0 = {
    "vn": "a0",
    "highvar": "param_1",
    "storage": {"description": "a0:4", "kind": "register"},
}

# Same but generic type (u8 *).
_GENERIC_A0 = {
    "vn": "a0",
    "highvar": "param_1",
    "storage": {"description": "a0:4", "kind": "register"},
    "type": "u8 *",
}


def _field_cap(size, base_type):
    return FieldCap(size, f"alloc({size})", None, "init", "00001000", base_type)


def _offset0_func(base_vn):
    """Dest loaded from struct field +0 on a param base."""
    return mkfunc(
        ops=[
            op(0, "LOAD", out="vdest", ins=[const(0), vn("a0")]),
            op(1, "CALL", addr="1010"),
        ],
        calls=_calls([(1, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn", 4)])]),
        varnodes=[base_vn],
    )


def _nonzero_func(base_vn, offset=848):
    """Dest loaded from struct field +offset on a param base."""
    return mkfunc(
        ops=[
            op(0, "INT_ADD", out="vladdr", ins=[vn("a0"), const(offset)]),
            op(1, "LOAD", out="vdest", ins=[const(0), vn("vladdr")]),
            op(2, "CALL", addr="1010"),
        ],
        calls=_calls([(2, "memcpy", [vn("vdest"), vn("vsrc"), vn("vn", 4)])]),
        varnodes=[base_vn],
    )


def _sink(f):
    return find_sinks(f)[0]


class TestOffset0TypeDisambiguation:
    def test_matching_type_recovers_capacity(self):
        f = _offset0_func(_TYPED_A0)
        caps = {0: [_field_cap(4096, "hci_dev")]}
        cap, src, conf, detail = recover_capacity(f, _sink(f), global_field_caps=caps)
        assert cap == 4096
        assert src == "heap"
        assert conf == "low"
        assert "cross-func @field+0" in detail

    def test_mismatching_type_skipped(self):
        f = _offset0_func(_TYPED_A0)
        caps = {0: [_field_cap(4096, "sk_buff")]}
        result = recover_capacity(f, _sink(f), global_field_caps=caps)
        # No capacity from offset 0 — falls through to later tiers.
        # With no other tiers matching, returns (None, None, None, None).
        assert result == (None, None, None, None)

    def test_no_type_annotation_skipped(self):
        f = _offset0_func(_UNTYPED_A0)
        caps = {0: [_field_cap(4096, "hci_dev")]}
        result = recover_capacity(f, _sink(f), global_field_caps=caps)
        assert result == (None, None, None, None)

    def test_generic_type_skipped(self):
        f = _offset0_func(_GENERIC_A0)
        caps = {0: [_field_cap(4096, "hci_dev")]}
        result = recover_capacity(f, _sink(f), global_field_caps=caps)
        assert result == (None, None, None, None)

    def test_multiple_typed_entries_picks_smallest(self):
        f = _offset0_func(_TYPED_A0)
        caps = {0: [_field_cap(4096, "hci_dev"), _field_cap(256, "hci_dev")]}
        cap, _, _, _ = recover_capacity(f, _sink(f), global_field_caps=caps)
        assert cap == 256

    def test_nonzero_offset_unchanged(self):
        f = _nonzero_func(_TYPED_A0)
        caps = {848: [_field_cap(4096, None)]}
        cap, src, conf, detail = recover_capacity(f, _sink(f), global_field_caps=caps)
        assert cap == 4096
        assert "cross-func @field+848" in detail
