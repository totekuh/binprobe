"""Unit tests for Z3 chain liveness validation."""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.solving.chain_liveness import check_chain_liveness


def _stack_vn(name, offset=-128):
    return {
        "vn": name,
        "highvar": name,
        "size": 4,
        "type": "char *",
        "storage": {
            "kind": "register",
            "description": "sp:4",
            "register": "sp",
            "stack_offset": offset,
        },
    }


def _make_func(ops_list, calls_list, varnodes=None):
    return mkfunc(ops=ops_list, calls=_calls(calls_list), varnodes=varnodes or [])


class TestChainLiveness:
    def test_no_intervening_writes(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 1, "vbuf", 128) is True

    def test_full_memset_kills_chain(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vbuf"), const(0), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is False

    def test_partial_store_survives(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "STORE", ins=[const(0), vn("vbuf"), const(0x2F, 1)]),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_second_snprintf_does_not_kill(self):
        """snprintf writes at most N bytes — variable length, not a kill."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp1", addr="1000"),
                op(1, "CALL", out="vsnp2", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "snprintf", [vn("vbuf"), const(128), vn("vfmt2"), const(0x4000)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_different_buffer_ignored(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vother"), const(0), const(256)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[
                _stack_vn("vbuf", offset=-128),
                _stack_vn("vother", offset=-384),
            ],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_unresolvable_store_dest_survives(self):
        """STORE with unresolvable dest must not kill taint chain (bug 8.4a).

        The intervening STORE destination matches the buffer via highvar but
        resolve_pointer returns a different base, so the write offset is
        unknown.  Conservative = keep the finding (chain survives).
        """
        # vbuf_alias shares highvar "vbuf" but has different storage description,
        # so _matches_buffer says yes (highvar match) but _write_offset returns
        # None (base mismatch).
        alias_vn = {
            "vn": "vbuf_alias",
            "highvar": "vbuf",
            "size": 4,
            "type": "char *",
            "storage": {"kind": "register", "description": "r0:4", "register": "r0"},
        }
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "STORE", ins=[const(0), vn("vbuf_alias"), const(0, 128)]),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf"), alias_vn],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_unresolvable_call_dest_survives(self):
        """CALL memset with unresolvable dest must not kill taint chain.

        Same as test_unresolvable_store_dest_survives but via a CALL path
        (memset with an alias varnode as destination).
        """
        alias_vn = {
            "vn": "vbuf_alias",
            "highvar": "vbuf",
            "size": 4,
            "type": "char *",
            "storage": {"kind": "register", "description": "r0:4", "register": "r0"},
        }
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vbuf_alias"), const(0), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf"), alias_vn],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_resolvable_nonoverlapping_write_survives(self):
        """STORE to a different buffer (resolvable, non-overlapping) survives."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "STORE", ins=[const(0), vn("vother"), const(0xFF, 1)]),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(128), vn("vfmt"), vn("vtaint")]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[
                _stack_vn("vbuf", offset=-128),
                _stack_vn("vother", offset=-384),
            ],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_resolvable_overlapping_write_kills(self):
        """Resolvable memset at offset 0 that covers taint range kills chain."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(64), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vbuf"), const(0), const(64)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 64) is False

    def test_store_outside_taint_range(self):
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(
                    1,
                    "STORE",
                    ins=[const(0), vn("vfar"), const(0xFF, 1)],
                ),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(64), vn("vfmt"), vn("vtaint")]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        # vfar has a different base from vbuf, so store is ignored
        assert check_chain_liveness(f, 0, 2, "vbuf", 64) is True

    def test_negative_offset_call_does_not_kill(self):
        """Bug 8.4c: CALL write at negative buffer-relative offset is below
        the taint buffer and must not kill taint."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "INT_SUB", out="vwrite_neg", ins=[vn("vbuf"), const(8)]),
                op(2, "CALL", addr="3000"),
                op(3, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(64), vn("vfmt"), vn("vtaint")]),
                (2, "memset", [vn("vwrite_neg"), const(0), const(64)]),
                (3, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        # memset dest resolves to vbuf - 8: below buffer, must not kill
        assert check_chain_liveness(f, 0, 3, "vbuf", 64) is True

    def test_zero_offset_call_kills_chain(self):
        """Contrast with negative-offset test: memset at offset 0 covering
        the full taint range correctly kills the chain."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(64), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vbuf"), const(0), const(64)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 64) is False

    def test_snprintf_does_not_kill_chain(self):
        """snprintf writes at most N bytes; taint may survive."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsp", addr="1000"),
                op(1, "CALL", out="vsnp", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "sprintf", [vn("vbuf"), vn("vfmt"), vn("vtaint")]),
                (1, "snprintf", [vn("vbuf"), const(128), vn("vfmt2"), const(42)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_positive_offset_call_overlap_kills(self):
        """memcpy at offset 0 covering the full taint range kills the chain."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(32), vn("vfmt"), vn("vtaint")]),
                (1, "memcpy", [vn("vbuf"), vn("vsrc"), const(32)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 32) is False

    def test_strlcpy_does_not_kill_chain(self):
        """strlcpy writes at most N bytes; taint may survive."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsp", addr="1000"),
                op(1, "CALL", out="vstrl", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "sprintf", [vn("vbuf"), vn("vfmt"), vn("vtaint")]),
                (1, "strlcpy", [vn("vbuf"), vn("vsrc"), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is True

    def test_negative_offset_store_does_not_kill(self):
        """Bug 8.4c: STORE at negative buffer-relative offset must not kill
        taint. Before fix, _write_offset returned 0 for negative offsets."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsnp", addr="1000"),
                op(1, "INT_SUB", out="vwrite_neg", ins=[vn("vbuf"), const(8)]),
                op(2, "STORE", ins=[const(0), vn("vwrite_neg"), const(0xDEAD, 4)]),
                op(3, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "snprintf", [vn("vbuf"), const(4), vn("vfmt"), vn("vtaint")]),
                (3, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        # STORE writes 4 bytes to vbuf - 8: below the buffer, chain survives
        assert check_chain_liveness(f, 0, 3, "vbuf", 4) is True

    def test_memset_exact_kill(self):
        """memset is exact-length — covers full range, chain is dead."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "sprintf", [vn("vbuf"), vn("vfmt"), vn("vtaint")]),
                (1, "memset", [vn("vbuf"), const(0), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is False

    def test_memcpy_exact_kill(self):
        """memcpy is exact-length — covers full range, chain is dead."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "sprintf", [vn("vbuf"), vn("vfmt"), vn("vtaint")]),
                (1, "memcpy", [vn("vbuf"), vn("vsrc"), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is False

    def test_strncpy_exact_kill(self):
        """strncpy always writes exactly N bytes (NUL-padded), chain is dead."""
        f = _make_func(
            ops_list=[
                op(0, "CALL", out="vsp", addr="1000"),
                op(1, "CALL", addr="3000"),
                op(2, "CALL", addr="2000"),
            ],
            calls_list=[
                (0, "sprintf", [vn("vbuf"), vn("vfmt"), vn("vtaint")]),
                (1, "strncpy", [vn("vbuf"), vn("vsrc"), const(128)]),
                (2, "system", [vn("vbuf")]),
            ],
            varnodes=[_stack_vn("vbuf")],
        )
        assert check_chain_liveness(f, 0, 2, "vbuf", 128) is False
