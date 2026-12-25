"""Edge-case tests for int-overflow min_trigger_value and _prove_wrap."""

import pytest

from binprobe.pcode.solving.int_overflow_prove import (
    _min_trigger,
    _prove_wrap,
    build_candidate,
)


class TestMinTriggerArithmetic:
    def test_mult_256_32bit(self):
        assert _min_trigger("INT_MULT", 256, 32) == ((2**32 - 1) // 256) + 1  # 16777216

    def test_add_large_const_32bit(self):
        assert _min_trigger("INT_ADD", 0xFFFFF000, 32) == 2**32 - 0xFFFFF000  # 4096

    def test_mult_4096_16bit(self):
        assert _min_trigger("INT_MULT", 0x1000, 16) == ((65536 - 1) // 4096) + 1  # 16

    def test_mult_2_32bit(self):
        assert _min_trigger("INT_MULT", 2, 32) == 2**31

    def test_mult_large_const_64bit(self):
        result = _min_trigger("INT_MULT", 0x100000, 64)
        assert result == ((2**64 - 1) // 0x100000) + 1

    def test_add_1_64bit(self):
        result = _min_trigger("INT_ADD", 1, 64)
        assert result == 2**64 - 1  # 2^64 - 1

    def test_shift_equivalent_to_mult(self):
        shift_amount = 12
        equivalent_const = 1 << shift_amount
        expected = ((2**32 - 1) // equivalent_const) + 1
        assert _min_trigger("INT_MULT", equivalent_const, 32) == expected


class TestMinTriggerFailFast:
    def test_unknown_arith_kind_raises(self):
        with pytest.raises(AssertionError):
            _min_trigger("INT_LEFT", 4, 32)

    def test_garbage_arith_kind_raises(self):
        with pytest.raises(AssertionError):
            _min_trigger("BOGUS", 4, 32)


class TestProveWrapEdgeCases:
    def test_mult_const_1_returns_none(self):
        assert _prove_wrap("INT_MULT", 1, 32) is None

    def test_mult_const_0_returns_none(self):
        assert _prove_wrap("INT_MULT", 0, 32) is None

    def test_add_const_0_returns_none(self):
        assert _prove_wrap("INT_ADD", 0, 32) is None

    def test_unknown_arith_kind_raises(self):
        with pytest.raises(AssertionError):
            _prove_wrap("INT_LEFT", 4, 32)

    def test_both_variable_no_min_trigger(self):
        result = _prove_wrap("INT_MULT", None, 32)
        assert result is not None
        assert "min_trigger_value" not in result

    def test_single_variable_has_min_trigger(self):
        result = _prove_wrap("INT_MULT", 256, 32)
        assert result is not None
        assert "min_trigger_value" in result
        assert result["min_trigger_value"] == _min_trigger("INT_MULT", 256, 32)

    def test_add_wrap_has_min_trigger(self):
        result = _prove_wrap("INT_ADD", 0xFFFFF000, 32)
        assert result is not None
        assert result["min_trigger_value"] == _min_trigger("INT_ADD", 0xFFFFF000, 32)

    def test_64bit_mult_proves(self):
        result = _prove_wrap("INT_MULT", 0x100000, 64)
        assert result is not None
        assert result["min_trigger_value"] == ((2**64 - 1) // 0x100000) + 1


class TestBuildCandidateEdgeCases:
    def test_both_var_missing_witness2_raises(self):
        from _pcode_builders import mkfunc

        f = mkfunc()
        info = {
            "callee": "malloc",
            "arith_kind": "INT_MULT",
            "const_factor": None,
            "width": 32,
            "addr": "1000",
        }
        proof = {"witness_input": 500, "wrapped_size": 100}
        with pytest.raises(KeyError, match="witness_input2"):
            build_candidate(f, info, proof)

    def test_both_var_with_witness2_ok(self):
        from _pcode_builders import mkfunc

        f = mkfunc()
        info = {
            "callee": "malloc",
            "arith_kind": "INT_MULT",
            "const_factor": None,
            "width": 32,
            "addr": "1000",
        }
        proof = {"witness_input": 500, "witness_input2": 300, "wrapped_size": 100}
        cand = build_candidate(f, info, proof)
        assert "min_trigger_value" not in cand
        assert "500 * 300" in cand["guard_check"]

    def test_single_var_has_min_trigger_in_candidate(self):
        from _pcode_builders import mkfunc

        f = mkfunc()
        info = {
            "callee": "malloc",
            "arith_kind": "INT_MULT",
            "const_factor": 256,
            "width": 32,
            "addr": "1000",
        }
        proof = {
            "witness_input": 0x1000001,
            "wrapped_size": 256,
            "min_trigger_value": ((2**32 - 1) // 256) + 1,
        }
        cand = build_candidate(f, info, proof)
        assert cand["min_trigger_value"] == ((2**32 - 1) // 256) + 1
