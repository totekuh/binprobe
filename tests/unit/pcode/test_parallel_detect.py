"""Parallel detect tests: serial/parallel determinism, malformed files, filters.

Split from test_pcode_detect.py (400-line rule).
"""

import json

import pytest
from _pcode_builders import blk, const, func_dict, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.detector import detect


class TestParallelDetect:
    """detect(jobs=N) must return identical findings for any N."""

    def _firing(self, name, cap, guard):
        return func_dict(
            name,
            ops=[
                op(0, "CALL", out="vp", addr="1000"),
                op(1, "INT_LESSEQUAL", out="vc", ins=[vn("vn"), const(guard)], addr="1008"),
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
                    (0, "malloc", [const(cap)]),
                    (3, "memcpy", [vn("vp"), vn("vsrc"), vn("vn", 4)]),
                ]
            ),
        )

    def _write_corpus(self, tmp_path):
        for i, (cap, guard) in enumerate([(64, 128), (16, 64), (256, 1024)]):
            (tmp_path / f"{i:04x}_func_{i}.pcode.json").write_text(
                json.dumps(self._firing(f"func_{i}", cap, guard))
            )
        (tmp_path / "ffff_empty.pcode.json").write_text(json.dumps(func_dict("empty")))

    def test_serial_and_parallel_identical(self, tmp_path):
        self._write_corpus(tmp_path)
        serial, nf_s, ns_s, fail_s = detect(tmp_path, jobs=1)
        parallel, nf_p, ns_p, fail_p = detect(tmp_path, jobs=2)
        assert serial == parallel
        assert (nf_s, ns_s, fail_s) == (nf_p, ns_p, fail_p)
        assert fail_s == []
        assert len(serial) == 3

    def test_malformed_file_reported_not_swallowed(self, tmp_path):
        (tmp_path / "0001_good.pcode.json").write_text(json.dumps(self._firing("good", 64, 128)))
        bad = json.dumps({"schema_version": 99, "ops": []})
        (tmp_path / "0002_bad.pcode.json").write_text(bad)
        cands, n_funcs, _n_sinks, failures = detect(tmp_path, jobs=1)
        assert len(cands) == 1
        assert n_funcs == 1
        assert len(failures) == 1
        assert "0002_bad.pcode.json" in failures[0]

    def test_parallel_with_enabled_checkers(self, tmp_path):
        self._write_corpus(tmp_path)
        all_cands, _, _, _ = detect(tmp_path, jobs=2)
        filtered, _, _, _ = detect(tmp_path, jobs=2, enabled_checkers={"guard-mismatch"})
        assert len(all_cands) == len(filtered) == 3
        for c in filtered:
            assert c["guard_type"] == "wrong_bound"

    def test_function_filter_exact_match(self, tmp_path):
        self._write_corpus(tmp_path)
        cands, n_funcs, _, _ = detect(tmp_path, jobs=1, function_filter="func_1")
        assert n_funcs == 1
        assert all(c["function"] == "func_1" for c in cands)

    def test_function_filter_not_found(self, tmp_path):
        self._write_corpus(tmp_path)
        with pytest.raises(SystemExit, match="not found"):
            detect(tmp_path, jobs=1, function_filter="nonexistent")
