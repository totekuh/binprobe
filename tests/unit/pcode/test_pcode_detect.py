"""Unit tests for detection: guard constant, branch polarity, robustness, and
serial/parallel determinism (``detector.detect`` / ``detect_in_func``).

Pure-python: Funcs built in memory with the shared builders. Integrated
detection on real compiled code is covered by the Docker e2e suite.
"""

from unittest.mock import MagicMock

from _pcode_builders import blk, const, func_dict, mkfunc, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.sinks import find_sinks
from binprobe.pcode.analysis.struct_map import StructMap
from binprobe.pcode.checkers import CheckContext, Checker, run_sink_checkers, sink_checkers
from binprobe.pcode.detector import detect, detect_in_func


class TestGuardConst:
    def _detect(self, cmp_opc, cmp_const, cap, alloc):
        # p = alloc(cap); if (n <cmp> K) memcpy(p, src, n);
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, cmp_opc, out="vc", ins=[vn("vn"), const(cmp_const)], addr="1008"),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            # succ = [false_edge, true_edge]; the sink runs on the true edge.
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),  # true edge: memcpy
                blk(2, [0], [], []),  # false edge: merge
            ],
            calls=_calls(
                [
                    (0, alloc, [const(cap)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        return detect_in_func(f)

    def test_inclusive_guard_over_capacity_fires(self):
        cands = self._detect("INT_LESSEQUAL", 128, 64, "malloc")
        assert len(cands) == 1
        c = cands[0]
        assert c["alloc_size"] == 64
        assert c["guard_const"] == 128
        assert c["gap"] == 64
        assert c["cmp_op"] == "INT_LESSEQUAL"
        assert c["capacity_confidence"] == "high"

    def test_exclusive_boundary_does_not_fire(self):
        # n < 129 admits at most 128 == capacity: effective max is not an overflow.
        assert self._detect("INT_LESS", 129, 128, "malloc") == []

    def test_address_immediate_is_not_a_guard(self):
        # A COPY of a large code/data address must not be harvested as a bound.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "COPY", out="vimm", ins=[const(0xFD884)], addr="1004"),
                op(2, "INT_EQUAL", out="vc", ins=[vn("vn"), vn("vimm")], addr="1008"),
                op(3, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(4, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2, 3]),
                blk(1, [0], [], [4]),  # true edge
                blk(2, [0], [], []),  # false edge
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (4, "memcpy", [vn("vp"), vn("vsrc"), vn("vn")]),
                ]
            ),
        )
        # INT_EQUAL is not a bound compare, and 0xfd884 entered via COPY anyway.
        assert detect_in_func(f) == []


class TestGuardPolarity:
    def test_lower_bound_guard_fires_as_unguarded(self):
        # if (n >= 16) memcpy(p, src, n)  with capacity 8.  A minimum check is
        # not an upper bound — the solver proves "no_upper_bound" and the
        # unguarded checker fires (the copy length is unconstrained from above).
        # n >= 16  ==  16 <= n  == INT_LESSEQUAL(16, n): length is operand 1.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc", ins=[const(16), vn("vn")], addr="1008"),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),  # true edge: memcpy
                blk(2, [0], [], []),  # false edge: merge
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(8)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cands = detect_in_func(f)
        assert len(cands) == 1
        assert cands[0]["guard_type"] == "none"
        assert cands[0]["z3_status"] == "not_applicable"

    def test_guard_on_false_branch_fires_with_correct_max(self):
        # if (n > 64) return; memcpy(p, src, n)  with capacity 16.  The sink runs
        # on the FALSE edge, where n <= 64 — an upper bound.  n > 64 == 64 < n ==
        # INT_LESS(64, n): length is operand 1, sink on cmp-false.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESS", out="vc", ins=[const(64), vn("vn")], addr="1008"),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "COPY", out="vr", ins=[const(0)], addr="1010"),  # return path
                op(4, "CALL", addr="1020"),  # sink
            ],
            # succ = [false_edge, true_edge]: sink (n <= 64) on false, return on true.
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),  # true edge (n > 64): return
                blk(2, [0], [], [4]),  # false edge (n <= 64): sink
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(16)]),
                    (4, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cands = detect_in_func(f)
        assert len(cands) == 1
        c = cands[0]
        assert c["guard_const"] == 64
        assert c["gap"] == 48  # 64 admitted - 16 capacity
        assert c["cmp_op"] == "INT_LESS"
        assert c["inclusive"] is True  # NOT(64 < n) == n <= 64

    def test_addend_on_length_side_opaque_bound_fires_unguarded(self):
        # if (n + 0x100 <= cap_field) memcpy(p, src, n): the 0x100 is an addend on
        # the LENGTH side, and the bound side is an opaque LOAD with no constant.
        # The solver cannot extract a constant bound, so the guard is treated as
        # non-constraining and the unguarded checker fires. For a security tool,
        # an unevaluable guard is not proof of an upper bound.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_ADD", out="vsum", ins=[vn("vn"), const(0x100)], addr="1004"),
                op(2, "LOAD", out="vcap", ins=[const(0), vn("vcapptr")], addr="1008"),
                op(
                    3,
                    "INT_LESSEQUAL",
                    out="vc",
                    ins=[vn("vsum"), vn("vcap")],
                    addr="100a",
                ),
                op(4, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(5, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2, 3, 4]),
                blk(1, [0], [], [5]),  # true edge: memcpy
                blk(2, [0], [], []),  # false edge: merge
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (5, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cands = detect_in_func(f)
        assert len(cands) == 1
        assert cands[0]["guard_type"] == "none"


class TestRobustness:
    def test_null_callee_does_not_crash(self):
        # Unresolved indirect calls carry callee == null in the real driver.
        f = mkfunc(calls=[{"seq": 0, "op": "CALLIND", "callee": None, "args": []}])
        assert find_sinks(f) == []
        assert detect_in_func(f) == []


class TestParallelDetect:
    """detect(jobs=N) must return identical findings for any N."""

    def _firing(self, name, cap, guard):
        return func_dict(
            name,
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(
                    1,
                    "INT_LESSEQUAL",
                    out="vc",
                    ins=[vn("vn"), const(guard)],
                    addr="1008",
                ),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),  # true edge: memcpy
                blk(2, [0], [], []),  # false edge: merge
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(cap)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )

    def _write_corpus(self, tmp_path):
        import json

        for i, (cap, guard) in enumerate([(64, 128), (16, 64), (256, 1024)]):
            (tmp_path / f"{i:04x}_func_{i}.pcode.json").write_text(
                json.dumps(self._firing(f"func_{i}", cap, guard))
            )
        # An empty function (no sinks) so a worker returns nothing to merge.
        (tmp_path / "ffff_empty.pcode.json").write_text(json.dumps(func_dict("empty")))

    def test_serial_and_parallel_identical(self, tmp_path):
        self._write_corpus(tmp_path)
        serial, nf_s, ns_s, fail_s = detect(tmp_path, jobs=1)
        parallel, nf_p, ns_p, fail_p = detect(tmp_path, jobs=2)
        assert serial == parallel
        assert (nf_s, ns_s, fail_s) == (nf_p, ns_p, fail_p)
        assert fail_s == []
        assert len(serial) == 3  # three firing functions

    def test_malformed_file_reported_not_swallowed(self, tmp_path):
        import json

        (tmp_path / "0001_good.pcode.json").write_text(json.dumps(self._firing("good", 64, 128)))
        # A file the loader rejects (future schema) must be surfaced, not treated
        # as a clean "no findings".
        bad = json.dumps({"schema_version": 99, "ops": []})
        (tmp_path / "0002_bad.pcode.json").write_text(bad)
        cands, n_funcs, _n_sinks, failures = detect(tmp_path, jobs=1)
        assert len(cands) == 1  # the good function is still analysed
        assert n_funcs == 1
        assert len(failures) == 1
        assert "0002_bad.pcode.json" in failures[0]


class TestCheckerOrdering:
    """run_checkers must return the first checker's results and skip later ones."""

    def test_first_checker_wins(self):
        first = MagicMock(spec=Checker)
        first.check.return_value = [{"guard_type": "wrong_bound"}]
        second = MagicMock(spec=Checker)
        second.check.return_value = [{"guard_type": "none"}]
        ctx = MagicMock(spec=CheckContext)

        results = run_sink_checkers([first, second], ctx)
        assert results == [{"guard_type": "wrong_bound"}]
        second.check.assert_not_called()

    def test_fallback_to_second(self):
        first = MagicMock(spec=Checker)
        first.check.return_value = []
        second = MagicMock(spec=Checker)
        second.check.return_value = [{"guard_type": "none"}]
        ctx = MagicMock(spec=CheckContext)

        results = run_sink_checkers([first, second], ctx)
        assert results == [{"guard_type": "none"}]

    def test_no_checkers_fire(self):
        first = MagicMock(spec=Checker)
        first.check.return_value = []
        second = MagicMock(spec=Checker)
        second.check.return_value = []
        ctx = MagicMock(spec=CheckContext)

        assert run_sink_checkers([first, second], ctx) == []


class TestSolverBeatsUnguarded:
    """Wrong-bound guard must be classified as wrong_bound, not unguarded."""

    def test_wrong_bound_guard_not_reported_as_unguarded(self):
        # malloc(64) + if (n <= 128) memcpy(p, src, n)
        # Guard mentions n AND is wrong (128 > 64).
        # SolverGuardChecker should fire; UnguardedCopyChecker should not.
        f = mkfunc(
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), const(128)], addr="1008"),
                op(2, "CBRANCH", ins=[vn("vt"), vn("vc")], addr="100c"),
                op(3, "CALL", addr="1010"),
            ],
            blocks=[
                blk(0, [], [2, 1], [0, 1, 2]),
                blk(1, [0], [], [3]),
                blk(2, [0], [], []),
            ],
            calls=_calls(
                [
                    (0, "malloc", [const(64)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )
        cands = detect_in_func(f)
        assert len(cands) == 1
        assert cands[0]["guard_type"] == "wrong_bound"
        assert cands[0]["z3_status"] == "sat"

    def test_production_checkers_list_order(self):
        from binprobe.pcode.checkers.guard_capacity_mismatch import GuardCapacityMismatchChecker

        assert isinstance(sink_checkers()[0], GuardCapacityMismatchChecker)


class TestNoSinksUnguardedStores:
    """detect_in_func must run check_unguarded_stores when no CALL sinks exist."""

    _SMAP = StructMap(
        {
            "test_struct": {
                "size": 256,
                "fields": [
                    {"offset": 0, "name": "hdr", "size": 4, "type": "u32"},
                    {"offset": 4, "name": "buf", "size": 50, "type": "u8[50]"},
                    {"offset": 54, "name": "next", "size": 8, "type": "ptr"},
                    {"offset": 100, "name": "flags", "size": 4, "type": "u32"},
                    {"offset": 200, "name": "tail", "size": 8, "type": "u64"},
                ],
            }
        }
    )

    def test_unguarded_stores_fires_without_call_sinks(self):
        param_buf = {
            "vn": "vbuf",
            "highvar": "param_1",
            "storage": {"description": "RDI:8", "kind": "register", "register": "RDI"},
        }
        param_src = {
            "vn": "vsrc",
            "highvar": "param_2",
            "storage": {"description": "RSI:8", "kind": "register", "register": "RSI"},
        }
        f = mkfunc(
            ops=[
                op(0, "LOAD", out="vlen", ins=[const(433, 8), vn("vsrc")], addr="a0"),
                op(1, "INT_ADD", out="vd1", ins=[vn("vbuf"), const(4)]),
                op(2, "STORE", ins=[const(433, 8), vn("vd1"), vn("vlen", 8)], addr="a1"),
                op(3, "INT_ADD", out="vd2", ins=[vn("vbuf"), vn("vlen")]),
                op(4, "STORE", ins=[const(433, 8), vn("vd2"), const(0, 8)], addr="a2"),
                op(5, "INT_ADD", out="vd3", ins=[vn("vbuf"), const(100)]),
                op(6, "STORE", ins=[const(433, 8), vn("vd3"), const(0, 4)], addr="a3"),
                op(7, "INT_ADD", out="vd4", ins=[vn("vbuf"), const(200)]),
                op(8, "STORE", ins=[const(433, 8), vn("vd4"), const(0, 8)], addr="a4"),
            ],
            varnodes=[param_buf, param_src],
        )
        assert find_sinks(f) == []
        cands = detect_in_func(f, struct_map=self._SMAP)
        assert len(cands) >= 1
        assert any(c["sink"] == "inlined_memcpy" for c in cands)
