"""Tests for _print_verified display of all checker types (bug 8.8h).

Verifies that cmd-injection, int-overflow, store-extent, guard-mismatch,
and unguarded candidates all render without KeyError and display the
correct checker-specific fields.
"""

from binprobe.cli.results_cmd import _print_verified


def _verified(confirmed):
    return {
        "confirmed": confirmed,
        "unconfirmed": [],
        "summary": {
            "total_candidates": len(confirmed),
            "confirmed_overflows": len(confirmed),
            "unconfirmed": 0,
        },
    }


def _cmd_injection_candidate():
    """Cmd-injection confirmed entry as the verifier would emit."""
    return {
        "function": "run_cmd",
        "file": "/tmp/run_cmd.pcode.json",
        "sink": "system",
        "guard_type": "cmd_injection",
        "cmd_origins": [
            {"type": "param", "source": "param_1", "via": "sprintf", "args": ["buf"]},
            {"type": "call_return", "source": "getenv", "via": None, "args": None},
        ],
        "z3": {
            "status": "sat",
            "model": "cmd_injection",
            "data_size": 0,
            "data_size_hex": "0x0",
            "overflow_bytes": 0,
            "width_bits": 64,
            "signed_guard": False,
            "gap": None,
        },
    }


def _int_overflow_candidate():
    """Int-overflow confirmed entry as the verifier would emit."""
    return {
        "function": "alloc_items",
        "file": "/tmp/alloc_items.pcode.json",
        "sink": "malloc",
        "guard_type": "int_overflow",
        "arith_kind": "INT_MULT",
        "const_factor": 24,
        "wrapped_size": 128,
        "guard_check": "INT_MULT wraps: 178956971 * 24 = 128 (mod 2^32)",
        "min_trigger_value": 178956971,
        "confidence": "high",
        "z3": {
            "status": "sat",
            "model": "int_overflow",
            "data_size": 178956971,
            "data_size_hex": "0xaaaaaab",
            "overflow_bytes": 0,
            "width_bits": 32,
            "signed_guard": False,
            "gap": None,
        },
    }


def _store_extent_candidate():
    """Store-extent confirmed entry as the verifier would emit."""
    return {
        "function": "parse_msg",
        "file": "/tmp/parse_msg.pcode.json",
        "sink": "store_extent",
        "guard_type": "store_extent",
        "alloc_hex": "0x10",
        "alloc_size": 16,
        "alloc_call": "param guard param_2 >= 16",
        "capacity_confidence": "high",
        "guard_check": "INT_LESSEQUAL guarantees param_2 >= 0x10, writes reach 0x20",
        "guard_hex": "0x10",
        "guard_const": 16,
        "z3": {
            "status": "sat",
            "model": "store_extent",
            "data_size": 32,
            "data_size_hex": "0x20",
            "overflow_bytes": 16,
            "width_bits": 32,
            "signed_guard": False,
            "gap": 16,
        },
    }


def _guard_mismatch_candidate():
    """Standard guard-mismatch confirmed entry."""
    return {
        "function": "vuln_func",
        "file": "/tmp/vuln_func.pcode.json",
        "sink": "memcpy",
        "alloc_hex": "0x40",
        "alloc_size": 64,
        "alloc_call": "malloc(64)",
        "capacity_confidence": "high",
        "guard_check": "INT_LESSEQUAL",
        "guard_type": "wrong_bound",
        "guard_hex": "0x80",
        "guard_const": 128,
        "z3": {
            "gap": 64,
            "data_size": 128,
            "overflow_bytes": 64,
            "signed_guard": False,
        },
    }


def _unguarded_candidate():
    """Unguarded copy confirmed entry."""
    return {
        "function": "copy_buf",
        "file": "/tmp/copy_buf.pcode.json",
        "sink": "memcpy",
        "alloc_hex": "0x40",
        "alloc_size": 64,
        "alloc_call": "malloc(64)",
        "capacity_confidence": "high",
        "guard_check": "none",
        "guard_type": "none",
        "guard_hex": None,
        "guard_const": None,
        "z3": {
            "status": "sat",
            "model": "unguarded_copy",
            "data_size": 65,
            "data_size_hex": "0x41",
            "overflow_bytes": 1,
            "width_bits": 32,
            "signed_guard": False,
            "gap": None,
        },
    }


class TestPrintVerifiedCheckerTypes:
    """_print_verified handles all checker types without crashing."""

    def test_cmd_injection_no_crash(self, capsys):
        _print_verified(_verified([_cmd_injection_candidate()]))
        out = capsys.readouterr().out
        assert "run_cmd" in out
        assert "CWE-78" in out
        assert "system()" in out
        assert "param_1" in out
        assert "getenv" in out
        assert "note (manual review)" in out
        assert "sat" in out

    def test_int_overflow_no_crash(self, capsys):
        _print_verified(_verified([_int_overflow_candidate()]))
        out = capsys.readouterr().out
        assert "alloc_items" in out
        assert "CWE-190" in out
        assert "INT_MULT" in out
        assert "24" in out
        assert "128 bytes allocated" in out
        assert "178956971" in out
        assert "sat" in out

    def test_store_extent_no_crash(self, capsys):
        _print_verified(_verified([_store_extent_candidate()]))
        out = capsys.readouterr().out
        assert "parse_msg" in out
        assert "store_extent" in out
        assert "0x10" in out
        assert "gap" in out.lower()
        assert "sat" in out

    def test_guard_mismatch_still_works(self, capsys):
        _print_verified(_verified([_guard_mismatch_candidate()]))
        out = capsys.readouterr().out
        assert "vuln_func" in out
        assert "memcpy" in out
        assert "0x40" in out
        assert "64 bytes" in out
        assert "guard max" in out
        assert "sat" in out

    def test_unguarded_still_works(self, capsys):
        _print_verified(_verified([_unguarded_candidate()]))
        out = capsys.readouterr().out
        assert "copy_buf" in out
        assert "0x40" in out
        assert "guard max" not in out
        assert "sat" in out

    def test_cmd_injection_minimal_no_keyerror(self, capsys):
        """cmd-injection with no optional keys must not KeyError."""
        cand = {
            "function": "f",
            "file": "/tmp/f.pcode.json",
            "sink": "system",
            "guard_type": "cmd_injection",
            "z3": {"status": "sat", "model": "cmd_injection"},
        }
        _print_verified(_verified([cand]))
        out = capsys.readouterr().out
        assert "system()" in out
        assert "sat" in out

    def test_int_overflow_minimal_no_keyerror(self, capsys):
        """int-overflow with no optional keys must not KeyError."""
        cand = {
            "function": "g",
            "file": "/tmp/g.pcode.json",
            "sink": "malloc",
            "guard_type": "int_overflow",
            "z3": {"status": "sat", "model": "int_overflow"},
        }
        _print_verified(_verified([cand]))
        out = capsys.readouterr().out
        assert "CWE-190" in out
        assert "sat" in out

    def test_mixed_types_all_render(self, capsys):
        """All checker types in one verified dict render without error."""
        confirmed = [
            _cmd_injection_candidate(),
            _int_overflow_candidate(),
            _store_extent_candidate(),
            _guard_mismatch_candidate(),
            _unguarded_candidate(),
        ]
        _print_verified(_verified(confirmed))
        out = capsys.readouterr().out
        assert "run_cmd" in out
        assert "alloc_items" in out
        assert "parse_msg" in out
        assert "vuln_func" in out
        assert "copy_buf" in out
        assert out.count("z3:         sat") == 5
