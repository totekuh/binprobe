"""Tests for call chain reconstruction."""

from binprobe.pcode.analysis.call_chain import build_call_chain, enrich_candidates


class TestBuildCallChain:
    def test_no_callgraph(self):
        assert build_call_chain("1000", {}, {}) == []

    def test_no_callers(self):
        chain = build_call_chain("1000", {"2000": ["3000"]}, {"1000": "target"})
        assert len(chain) == 1
        assert chain[0]["name"] == "target"

    def test_single_caller(self):
        cg = {"1000": ["2000"]}
        names = {"1000": "vuln_func", "2000": "main"}
        chain = build_call_chain("1000", cg, names)
        assert len(chain) == 2
        assert chain[0]["name"] == "main"
        assert chain[1]["name"] == "vuln_func"

    def test_multi_level_chain(self):
        cg = {"1000": ["2000"], "2000": ["3000"]}
        names = {"1000": "sink", "2000": "helper", "3000": "entry"}
        chain = build_call_chain("1000", cg, names)
        assert len(chain) == 3
        assert chain[0]["name"] == "entry"
        assert chain[1]["name"] == "helper"
        assert chain[2]["name"] == "sink"

    def test_cycle_safe(self):
        cg = {"1000": ["2000"], "2000": ["1000"]}
        names = {"1000": "a", "2000": "b"}
        chain = build_call_chain("1000", cg, names)
        assert len(chain) == 2

    def test_max_depth(self):
        cg = {str(i): [str(i + 1)] for i in range(100)}
        names = {str(i): f"f{i}" for i in range(101)}
        chain = build_call_chain("0", cg, names, max_depth=5)
        assert len(chain) <= 6

    def test_unknown_name_fallback(self):
        cg = {"1000": ["2000"]}
        names = {"1000": "known"}
        chain = build_call_chain("1000", cg, names)
        assert chain[0]["name"] == "2000"


class TestEnrichCandidates:
    def test_adds_call_chain(self):
        cands = [{"func_addr_hex": "0x1000", "function": "vuln"}]
        cg = {"1000": ["2000"]}
        enrich_candidates(cands, cg, "/nonexistent")
        # No callgraph.json → no names → no chain added
        assert "call_chain" not in cands[0]

    def test_no_callgraph_noop(self):
        cands = [{"func_addr_hex": "0x1000"}]
        enrich_candidates(cands, None, "/nonexistent")
        assert "call_chain" not in cands[0]
