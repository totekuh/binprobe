"""Unit tests for entry-point reachability filtering."""

import json
from pathlib import Path

from binprobe.pcode.analysis.reachability import reachable_functions


def _write_callgraph(tmpdir, entries):
    """Write a minimal callgraph.json from a list of entry dicts.

    Each entry: {"address": "...", "name": "...", "calls": [{"address": "...", "name": "..."}]}
    """
    cg = {}
    for e in entries:
        addr = e["address"]
        called_by = e.get("called_by", [])
        cg[addr] = {
            "address": addr,
            "name": e.get("name", ""),
            "calls": e.get("calls", []),
            "called_by": called_by,
        }
    path = Path(tmpdir) / "callgraph.json"
    path.write_text(json.dumps(cg))
    return str(tmpdir)


def _chain_callgraph():
    """A → B → C (linear chain)."""
    return [
        {"address": "1000", "name": "A", "calls": [{"address": "2000", "name": "B"}]},
        {"address": "2000", "name": "B", "calls": [{"address": "3000", "name": "C"}]},
        {"address": "3000", "name": "C", "calls": []},
    ]


def _diamond_callgraph():
    """A → B, A → C, B → D, C → D."""
    return [
        {
            "address": "1000",
            "name": "A",
            "calls": [
                {"address": "2000", "name": "B"},
                {"address": "3000", "name": "C"},
            ],
        },
        {"address": "2000", "name": "B", "calls": [{"address": "4000", "name": "D"}]},
        {"address": "3000", "name": "C", "calls": [{"address": "4000", "name": "D"}]},
        {"address": "4000", "name": "D", "calls": []},
    ]


def _disjoint_callgraph():
    """A → B (tree 1), C → D (tree 2). Disjoint."""
    return [
        {"address": "1000", "name": "A", "calls": [{"address": "2000", "name": "B"}]},
        {"address": "2000", "name": "B", "calls": []},
        {"address": "3000", "name": "C", "calls": [{"address": "4000", "name": "D"}]},
        {"address": "4000", "name": "D", "calls": []},
    ]


class TestReachableFunctions:
    def test_linear_chain(self, tmp_path):
        d = _write_callgraph(tmp_path, _chain_callgraph())
        r = reachable_functions(d, ["A"])
        assert r is not None
        assert "1000" in r  # A itself
        assert "2000" in r  # B
        assert "3000" in r  # C

    def test_diamond(self, tmp_path):
        d = _write_callgraph(tmp_path, _diamond_callgraph())
        r = reachable_functions(d, ["A"])
        assert r is not None
        assert {"1000", "2000", "3000", "4000"} == r

    def test_disjoint_entry_a(self, tmp_path):
        d = _write_callgraph(tmp_path, _disjoint_callgraph())
        r = reachable_functions(d, ["A"])
        assert r is not None
        assert "1000" in r
        assert "2000" in r
        assert "3000" not in r
        assert "4000" not in r

    def test_disjoint_entry_c(self, tmp_path):
        d = _write_callgraph(tmp_path, _disjoint_callgraph())
        r = reachable_functions(d, ["C"])
        assert r is not None
        assert "3000" in r
        assert "4000" in r
        assert "1000" not in r

    def test_multiple_entry_points(self, tmp_path):
        d = _write_callgraph(tmp_path, _disjoint_callgraph())
        r = reachable_functions(d, ["A", "C"])
        assert r is not None
        assert {"1000", "2000", "3000", "4000"} == r

    def test_unknown_entry_raises(self, tmp_path):
        import pytest

        d = _write_callgraph(tmp_path, _chain_callgraph())
        with pytest.raises(SystemExit, match="not_a_function"):
            reachable_functions(d, ["not_a_function"])

    def test_no_callgraph_returns_none(self, tmp_path):
        # No callgraph.json written → returns None (filter disabled).
        r = reachable_functions(str(tmp_path), ["A"])
        assert r is None

    def test_self_only_no_calls(self, tmp_path):
        """Entry point with no outgoing calls → only itself is reachable."""
        d = _write_callgraph(
            tmp_path,
            [
                {"address": "1000", "name": "leaf", "calls": []},
            ],
        )
        r = reachable_functions(d, ["leaf"])
        assert r == frozenset({"1000"})

    def test_cycle_does_not_hang(self, tmp_path):
        """A → B → A (cycle). BFS terminates; both reachable."""
        d = _write_callgraph(
            tmp_path,
            [
                {"address": "1000", "name": "A", "calls": [{"address": "2000", "name": "B"}]},
                {"address": "2000", "name": "B", "calls": [{"address": "1000", "name": "A"}]},
            ],
        )
        r = reachable_functions(d, ["A"])
        assert r == frozenset({"1000", "2000"})


class TestCandidateFiltering:
    """Integration: verify that detect()'s entry_points filtering works."""

    def test_unreachable_candidate_filtered(self, tmp_path):
        """Candidates with func_addr_hex not in reachable set are dropped."""
        from binprobe.pcode.analysis.call_chain import _norm_addr

        d = _write_callgraph(tmp_path, _disjoint_callgraph())
        r = reachable_functions(d, ["A"])
        assert r is not None

        # Simulate candidate filtering (same logic as detector.py).
        candidates = [
            {"function": "B", "func_addr_hex": "0x2000"},  # reachable from A
            {"function": "D", "func_addr_hex": "0x4000"},  # NOT reachable from A
        ]
        filtered = [c for c in candidates if _norm_addr(c["func_addr_hex"]) in r]
        assert len(filtered) == 1
        assert filtered[0]["function"] == "B"
