"""Tests for call chain reconstruction."""

from binprobe.pcode.analysis.call_chain import (
    _norm_addr,
    _normalize_callgraph,
    build_call_chain,
    enrich_candidates,
)


class TestNormAddr:
    def test_plain_hex(self):
        assert _norm_addr("1000") == "1000"

    def test_zero_padded(self):
        assert _norm_addr("00102400") == "102400"

    def test_0x_prefix(self):
        assert _norm_addr("0x102400") == "102400"

    def test_0x_with_leading_zeros(self):
        assert _norm_addr("0x00102400") == "102400"

    def test_zero(self):
        assert _norm_addr("0") == "0"
        assert _norm_addr("0x0") == "0"
        assert _norm_addr("0000") == "0"

    def test_uppercase_prefix(self):
        assert _norm_addr("0X102400") == "102400"


class TestNormalizeCallgraph:
    def test_strips_leading_zeros(self):
        cg = {"00102400": ["00103000", "00104000"]}
        normed = _normalize_callgraph(cg)
        assert "102400" in normed
        assert normed["102400"] == ["103000", "104000"]

    def test_already_normalized(self):
        cg = {"1000": ["2000"]}
        normed = _normalize_callgraph(cg)
        assert normed == {"1000": ["2000"]}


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

    def test_zero_padded_callgraph_unpadded_candidate(self):
        """The core bug: callgraph has zero-padded addresses, candidate does not."""
        cg = _normalize_callgraph({"00102400": ["00103000"]})
        names = {"102400": "vuln_func", "103000": "main"}
        chain = build_call_chain("102400", cg, names)
        assert len(chain) == 2
        assert chain[0]["name"] == "main"
        assert chain[1]["name"] == "vuln_func"

    def test_0x_prefix_func_addr(self):
        """func_addr_hex with 0x prefix is normalized internally."""
        cg = {"102400": ["103000"]}
        names = {"102400": "vuln_func", "103000": "main"}
        chain = build_call_chain("0x102400", cg, names)
        assert len(chain) == 2
        assert chain[0]["name"] == "main"

    def test_jni_export_in_chain(self):
        """Call chain from Java_* export through internal function to sink."""
        cg = _normalize_callgraph({"00102400": ["00103000"], "00103000": ["00104000"]})
        names = {
            "102400": "do_copy",
            "103000": "process_input",
            "104000": "Java_com_example_NativeLib_init",
        }
        chain = build_call_chain("102400", cg, names)
        assert len(chain) == 3
        assert chain[0]["name"] == "Java_com_example_NativeLib_init"
        assert chain[1]["name"] == "process_input"
        assert chain[2]["name"] == "do_copy"


class TestEnrichCandidates:
    def test_adds_call_chain(self):
        cands = [{"func_addr_hex": "0x1000", "function": "vuln"}]
        cg = {"1000": ["2000"]}
        enrich_candidates(cands, cg, "/nonexistent")
        # No callgraph.json -> no names -> no chain added
        assert "call_chain" not in cands[0]

    def test_no_callgraph_noop(self):
        cands = [{"func_addr_hex": "0x1000"}]
        enrich_candidates(cands, None, "/nonexistent")
        assert "call_chain" not in cands[0]

    def test_enrich_with_padded_callgraph(self):
        """enrich_candidates normalizes zero-padded callgraph for lookup."""
        cands = [{"func_addr_hex": "0x102400", "function": "vuln_func"}]
        # Callgraph uses zero-padded addresses (from ghidra-decomp)
        cg = {"00102400": ["00103000"]}
        # Names already normalized (from load_function_names)
        names = {"102400": "vuln_func", "103000": "main"}
        enrich_candidates(cands, cg, "/nonexistent", names=names)
        assert "call_chain" in cands[0]
        chain = cands[0]["call_chain"]
        assert len(chain) == 2
        assert chain[0]["name"] == "main"
        assert chain[1]["name"] == "vuln_func"
