"""Unit tests for detection pipeline failure paths.

Validates that malformed inputs, unexpected exceptions, and edge cases in
``detect()`` / ``_detect_file()`` are captured as failures — never silently
dropped and never crashing the scan.
"""

import json
import logging
from unittest.mock import patch

from _pcode_builders import blk, const, func_dict, op, vn
from _pcode_builders import calls as _calls

from binprobe.pcode.analysis.dataflow import SliceTooLarge
from binprobe.pcode.detector import _detect_file, detect


def _firing_dict(name="firing", cap=64, guard=128):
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


class TestDetectEmptyDir:
    def test_returns_zero_tuple(self, tmp_path):
        cands, n_funcs, n_sinks, failures = detect(tmp_path)
        assert cands == []
        assert n_funcs == 0
        assert n_sinks == 0
        assert failures == []

    def test_no_warning_logged(self, tmp_path, caplog):
        with caplog.at_level(logging.WARNING):
            detect(tmp_path)
        non_enrichment = [r for r in caplog.records if "call_chain" not in r.name]
        assert not non_enrichment


class TestDetectAllFilesFail:
    def test_all_bad_schema_returns_failures(self, tmp_path):
        for i in range(3):
            (tmp_path / f"bad_{i}.pcode.json").write_text(
                json.dumps({"schema_version": 99, "ops": []})
            )
        cands, n_funcs, n_sinks, failures = detect(tmp_path)
        assert cands == []
        assert n_funcs == 0
        assert len(failures) == 3
        for f in failures:
            assert "schema_version" in f

    def test_mixed_good_and_bad_preserves_good(self, tmp_path):
        for i in range(2):
            (tmp_path / f"0_bad_{i}.pcode.json").write_text(
                json.dumps({"schema_version": 99, "ops": []})
            )
        (tmp_path / "1_good.pcode.json").write_text(json.dumps(_firing_dict()))
        cands, n_funcs, _n_sinks, failures = detect(tmp_path)
        assert len(cands) == 1
        assert n_funcs == 1
        assert len(failures) == 2


class TestDetectFileSliceTooLarge:
    def test_gracefully_skips_sink(self, tmp_path):
        """SliceTooLarge in the detector's sliced() skips the sink, not the file."""
        pf = tmp_path / "func.pcode.json"
        pf.write_text(json.dumps(_firing_dict()))
        with patch(
            "binprobe.pcode.solving.helpers.backward_slice",
            side_effect=SliceTooLarge("test cap"),
        ):
            ok, sinks, cands, error = _detect_file(pf)
        # Function still succeeds — only the unsliceable sink is skipped.
        assert ok
        assert error is None
        assert sinks >= 1
        assert cands == []


class TestDetectFileUnexpectedException:
    def test_type_error_captured(self, tmp_path):
        pf = tmp_path / "func.pcode.json"
        pf.write_text("{}")
        with patch(
            "binprobe.pcode.detector.Func.load",
            side_effect=TypeError("bad shape"),
        ):
            ok, _sinks, _cands, error = _detect_file(pf)
        assert not ok
        assert "TypeError" in error

    def test_unexpected_logs_warning(self, tmp_path, caplog):
        pf = tmp_path / "func.pcode.json"
        pf.write_text("{}")
        with patch(
            "binprobe.pcode.detector.Func.load",
            side_effect=TypeError("bad shape"),
        ):
            with caplog.at_level(logging.DEBUG, logger="binprobe.pcode.detector"):
                _detect_file(pf)
        warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert len(warnings) >= 1
        assert "unexpected" in warnings[0].message.lower()

    def test_known_exception_logs_debug_not_warning(self, tmp_path, caplog):
        pf = tmp_path / "func.pcode.json"
        pf.write_text(json.dumps({"schema_version": 99, "ops": []}))
        with caplog.at_level(logging.DEBUG, logger="binprobe.pcode.detector"):
            _detect_file(pf)
        warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
        debugs = [r for r in caplog.records if r.levelno == logging.DEBUG]
        assert len(warnings) == 0
        assert len(debugs) >= 1
