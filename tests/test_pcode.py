"""Unit tests for the high-pcode data-flow engine.

Fixtures are real ``ghidra-decomp --pcode`` output for four functions of
mt_wifi.ko. The reference case is ``RTMPDeFragmentDataFrame`` (entry 0x87514):
a ``memmove`` whose length is bounded by a guard constant 0x92a while the
destination buffer holds only 0x800 bytes.
"""

from pathlib import Path

import pytest

from sem_boundcheck.pcode.allocs import allocation_fields, recover_capacity
from sem_boundcheck.pcode.cfg import Dominators
from sem_boundcheck.pcode.dataflow import backward_slice
from sem_boundcheck.pcode.detector import detect, detect_in_func
from sem_boundcheck.pcode.model import Func
from sem_boundcheck.pcode.pointers import dest_fields, resolve_pointer
from sem_boundcheck.pcode.sinks import find_sinks

GOLDEN_FIELD = ("param_1/a0:4", 57368)  # param_1 + 0xe018, the frag buffer field


def _sink(func, seq):
    return next(s for s in find_sinks(func) if s.seq == seq)


FUNCTIONS_DIR = Path(__file__).parent / "fixtures" / "functions"
GOLDEN = (
    FUNCTIONS_DIR
    / "00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.pcode.json"
)

pytestmark = pytest.mark.skipif(
    not GOLDEN.exists(), reason="golden pcode fixture missing"
)


@pytest.fixture
def golden():
    return Func.load(GOLDEN)


class TestModel:
    def test_schema_and_indexing(self, golden):
        assert golden.schema_version == 7
        assert golden.name == "RTMPDeFragmentDataFrame"
        # ops[seq] == seq invariant the loader relies on.
        for i, op in enumerate(golden.ops):
            assert op["seq"] == i
        # def map: the memmove length v34 is defined somewhere.
        assert "v34" in golden.defmap

    def test_rodata_keyed_by_addr(self, golden):
        assert isinstance(golden.rodata, dict)


class TestDataflow:
    def test_length_slice_reaches_subterms(self, golden):
        # memmove at seq 286, length operand v34.
        vns, _ = backward_slice(golden, "v34")
        assert {"v31", "v32", "v33", "v34"} <= vns

    def test_guard_shares_varnodes_with_length(self, golden):
        len_vns, _ = backward_slice(golden, "v34")
        # Guard compare INT_LESSEQUAL at seq 239, operands v219/v218.
        guard_op = golden.op(239)
        operand_vns = [i.get("vn") for i in guard_op["inputs"] if "vn" in i]
        guard_vns, _ = backward_slice(golden, operand_vns)
        assert guard_vns & len_vns  # the linking fact


class TestDominators:
    def test_guard_block_dominates_sink_block(self, golden):
        dom = Dominators(golden)
        assert dom.dominates(16, 18)  # guard block 16 -> sink block 18
        assert dom.dominates(0, 18)  # entry dominates everything
        assert not dom.dominates(18, 16)


class TestPointers:
    def test_resolve_folds_offset_to_field(self, golden):
        # Store address of the allocated buffer: param_1 + 0xe018.
        assert resolve_pointer(golden, "v299") == GOLDEN_FIELD

    def test_allocation_fields_maps_field_to_size(self, golden):
        fields = allocation_fields(golden)
        assert fields.get(GOLDEN_FIELD) == 0x800

    def test_sink_dest_loads_from_alloc_field(self, golden):
        # The overflowing memmove (seq 286) destination is loaded from the field
        # the 0x800 allocation was stored into.
        fields = dest_fields(golden, _sink(golden, 286).dest_vn)
        assert GOLDEN_FIELD in fields


class TestCapacity:
    def test_field_matched_is_high_confidence(self, golden):
        cap, source, conf, detail = recover_capacity(golden, _sink(golden, 286))
        assert cap == 0x800
        assert source == "heap"
        assert conf == "high"
        assert "@field" in detail


class TestDetector:
    def test_golden_recovers_constants(self, golden):
        cands = detect_in_func(golden)
        assert len(cands) == 1
        c = cands[0]
        assert c["alloc_size"] == 0x800
        assert c["guard_const"] == 0x92A
        assert c["gap"] == 298
        assert c["sink"] == "memmove"
        assert c["cmp_op"] == "INT_LESSEQUAL"
        assert c["capacity_source"] == "heap"
        assert c["capacity_confidence"] == "high"

    def test_corpus_no_false_positives(self):
        # Across the 4-function fixture corpus, only the golden bug is a
        # candidate; the others (no sink / no const-sized alloc) yield nothing.
        cands, n_funcs, n_sinks = detect(FUNCTIONS_DIR)
        assert n_funcs == 4
        assert n_sinks >= 1
        funcs = {c["function"] for c in cands}
        assert funcs == {"RTMPDeFragmentDataFrame"}

    def test_mcast_has_no_sinks(self):
        mcast = (
            FUNCTIONS_DIR
            / "0001c4cc_d7b40680bc8ddc5182b15335_RTMPCheckMcast.pcode.json"
        )
        func = Func.load(mcast)
        assert find_sinks(func) == []
        assert detect_in_func(func) == []


class TestRobustness:
    def test_null_callee_does_not_crash(self):
        # Unresolved indirect calls carry callee == null in the real driver.
        func = Func.from_dict(
            {
                "schema_version": 7,
                "function": "f",
                "entry": "00001000",
                "ops": [],
                "varnodes": [],
                "blocks": [],
                "calls": [{"seq": 0, "op": "CALLIND", "callee": None, "args": []}],
                "locals": [],
                "rodata": [],
            }
        )
        assert find_sinks(func) == []
        assert detect_in_func(func) == []
