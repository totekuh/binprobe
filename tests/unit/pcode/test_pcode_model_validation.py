"""Unit tests for Func load/from_dict validation and CFG entry fallbacks."""

import json

import pytest
from _pcode_builders import blk, mkfunc

from binprobe.pcode.ir.cfg import _entry_block, compute_dominators
from binprobe.pcode.ir.model import Func


class TestFuncLoadFailures:
    def test_corrupt_json_raises(self, tmp_path):
        p = tmp_path / "bad.pcode.json"
        p.write_text("{not valid json")
        with pytest.raises(json.JSONDecodeError):
            Func.load(p)

    def test_nonexistent_raises_oserror(self):
        with pytest.raises(FileNotFoundError):
            Func.load("/no/such/file.pcode.json")


class TestFuncFromDictEdgeCases:
    def test_empty_blocks_produces_empty_cfg(self):
        f = Func.from_dict(
            {"schema_version": 7, "ops": [], "blocks": [], "entry": "1000", "arch": "test"}
        )
        assert f.blocks == []
        assert f.blocks_by_id == {}

    def test_ops_as_dict_raises_value_error(self):
        # A dict for 'ops' (not a list) would make enumerate iterate keys and
        # blow up deep in the loader; reject it loudly up front instead.
        with pytest.raises(ValueError, match="must be a list"):
            Func.from_dict({"schema_version": 7, "ops": {"seq": 0}})

    def test_malformed_varnodes_raises_value_error(self):
        # A varnode entry without "vn" is malformed decompiler JSON; the loader
        # raises a clear ValueError, not a raw KeyError.
        with pytest.raises(ValueError, match="varnode"):
            Func.from_dict({"schema_version": 7, "ops": [], "varnodes": [{"size": 4}]})

    def test_malformed_blocks_raises_value_error(self):
        with pytest.raises(ValueError, match="block"):
            Func.from_dict({"schema_version": 7, "ops": [], "blocks": [{"pred": [], "succ": []}]})

    def test_malformed_rodata_raises_value_error(self):
        with pytest.raises(ValueError, match="rodata"):
            Func.from_dict({"schema_version": 7, "ops": [], "rodata": [{"addr": "1000"}]})

    def test_missing_entry_raises_value_error(self):
        with pytest.raises(ValueError, match="entry"):
            Func.from_dict({"schema_version": 7, "ops": [], "arch": "test"})

    def test_empty_entry_raises_value_error(self):
        with pytest.raises(ValueError, match="entry"):
            Func.from_dict({"schema_version": 7, "ops": [], "entry": "", "arch": "test"})

    def test_missing_arch_raises_value_error(self):
        with pytest.raises(ValueError, match="arch"):
            Func.from_dict({"schema_version": 7, "ops": [], "entry": "1000"})

    def test_empty_arch_raises_value_error(self):
        with pytest.raises(ValueError, match="arch"):
            Func.from_dict({"schema_version": 7, "ops": [], "entry": "1000", "arch": ""})


class TestEntryBlockFallbacks:
    def test_no_pred_fallback(self):
        blocks = [blk(5, [3], [], []), blk(3, [], [], [])]
        f = Func(
            name="t",
            entry="",
            arch="test",
            schema_version=7,
            ops=[],
            varnodes={},
            blocks=blocks,
            blocks_by_id={b["block"]: b for b in blocks},
            calls=[],
            locals=[],
            rodata={},
        )
        assert _entry_block(f) == 3

    def test_lowest_id_fallback(self):
        blocks = [blk(5, [3], [], []), blk(3, [5], [], [])]
        f = Func(
            name="t",
            entry="",
            arch="test",
            schema_version=7,
            ops=[],
            varnodes={},
            blocks=blocks,
            blocks_by_id={b["block"]: b for b in blocks},
            calls=[],
            locals=[],
            rodata={},
        )
        assert _entry_block(f) == 3

    def test_empty_blocks_returns_none(self):
        f = mkfunc(blocks=[])
        assert _entry_block(f) is None


class TestComputeDominatorsEmpty:
    def test_empty_cfg_returns_empty_dict(self):
        f = mkfunc(blocks=[])
        assert compute_dominators(f) == {}
