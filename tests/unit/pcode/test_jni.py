"""Tests for JNI boundary awareness."""

from binprobe.pcode.analysis.jni import (
    annotate_jni_candidates,
    is_jni_binary,
    is_jni_function,
    propagate_jni_boundary,
)


class TestIsJniBinary:
    def test_jni_exports_detected(self):
        names = ["Java_com_example_NativeLib_init", "helper", "setup"]
        assert is_jni_binary(names) is True

    def test_no_jni_exports(self):
        names = ["main", "helper", "process_data"]
        assert is_jni_binary(names) is False

    def test_empty_list(self):
        assert is_jni_binary([]) is False

    def test_java_prefix_only(self):
        assert is_jni_function("Java_foo_bar") is True
        assert is_jni_function("not_Java_foo") is False
        assert is_jni_function("") is False


class TestAnnotateJniCandidates:
    def test_jni_binary_flag_set(self):
        cands = [{"function": "helper", "guard_type": "wrong_bound"}]
        annotate_jni_candidates(cands, jni_binary=True)
        assert cands[0]["jni_binary"] is True
        assert "jni_boundary" not in cands[0]

    def test_jni_export_gets_boundary_flag(self):
        cands = [{"function": "Java_com_example_init", "guard_type": "wrong_bound"}]
        annotate_jni_candidates(cands, jni_binary=True)
        assert cands[0]["jni_binary"] is True
        assert cands[0]["jni_boundary"] is True

    def test_non_jni_binary_no_flags(self):
        cands = [{"function": "helper"}]
        annotate_jni_candidates(cands, jni_binary=False)
        assert "jni_binary" not in cands[0]
        assert "jni_boundary" not in cands[0]

    def test_jni_boundary_forces_needs_context_tier(self):
        from binprobe.pcode.analysis.finding_tier import classify_tier

        cand = {
            "function": "Java_com_example_init",
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "jni_boundary": True,
        }
        assert classify_tier(cand) == "needs-context"

    def test_multiple_candidates_mixed(self):
        cands = [
            {"function": "Java_foo_bar", "guard_type": "wrong_bound"},
            {"function": "internal_helper", "guard_type": "wrong_bound"},
        ]
        annotate_jni_candidates(cands, jni_binary=True)
        assert cands[0]["jni_boundary"] is True
        assert "jni_boundary" not in cands[1]
        assert cands[1]["jni_binary"] is True


class TestPropagateJniBoundary:
    def test_internal_reachable_from_jni_export(self):
        """Internal function called from Java_* gets jni_boundary=True."""
        cands = [
            {
                "function": "do_copy",
                "guard_type": "wrong_bound",
                "capacity_confidence": "high",
                "call_chain": [
                    {"address": "104000", "name": "Java_com_example_init"},
                    {"address": "103000", "name": "process_input"},
                    {"address": "102400", "name": "do_copy"},
                ],
            }
        ]
        propagate_jni_boundary(cands)
        assert cands[0]["jni_boundary"] is True

    def test_internal_not_reachable_from_jni(self):
        """Internal function NOT reachable from Java_* stays untagged."""
        cands = [
            {
                "function": "do_copy",
                "guard_type": "wrong_bound",
                "call_chain": [
                    {"address": "104000", "name": "main"},
                    {"address": "102400", "name": "do_copy"},
                ],
            }
        ]
        propagate_jni_boundary(cands)
        assert "jni_boundary" not in cands[0]

    def test_direct_jni_export_preserved(self):
        """Candidate already in a Java_* function keeps jni_boundary=True."""
        cands = [
            {
                "function": "Java_com_example_init",
                "jni_boundary": True,
                "call_chain": [
                    {"address": "104000", "name": "Java_com_example_init"},
                ],
            }
        ]
        propagate_jni_boundary(cands)
        assert cands[0]["jni_boundary"] is True

    def test_no_call_chain_no_propagation(self):
        """Candidate without call_chain stays untagged."""
        cands = [{"function": "do_copy", "guard_type": "wrong_bound"}]
        propagate_jni_boundary(cands)
        assert "jni_boundary" not in cands[0]

    def test_propagation_forces_needs_context_tier(self):
        """Propagated jni_boundary results in needs-context tier."""
        from binprobe.pcode.analysis.finding_tier import classify_tier

        cand = {
            "function": "do_copy",
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            "jni_boundary": True,
        }
        assert classify_tier(cand) == "needs-context"

    def test_multiple_candidates_selective(self):
        """Only candidates reachable from Java_* get tagged."""
        cands = [
            {
                "function": "jni_helper",
                "call_chain": [
                    {"address": "3000", "name": "Java_com_Foo_bar"},
                    {"address": "2000", "name": "jni_helper"},
                ],
            },
            {
                "function": "plain_helper",
                "call_chain": [
                    {"address": "5000", "name": "main"},
                    {"address": "4000", "name": "plain_helper"},
                ],
            },
        ]
        propagate_jni_boundary(cands)
        assert cands[0]["jni_boundary"] is True
        assert "jni_boundary" not in cands[1]


class TestPropagateJniBoundaryFullGraph:
    """BFS over the full callgraph, not just the single stored call_chain."""

    # callgraph.json shape: callee address -> list of caller addresses.
    _CG = {
        "0x2000": ["0x3000", "0x4000"],  # do_copy <- helper_a, helper_b
        "0x3000": ["0x5000"],  # helper_a  <- main
        "0x4000": ["0x6000"],  # helper_b  <- Java_export
    }
    _NAMES = {
        "0x2000": "do_copy",
        "0x3000": "helper_a",
        "0x4000": "helper_b",
        "0x5000": "main",
        "0x6000": "Java_com_Foo_native",
    }

    def test_reachable_via_alternate_path_tagged(self):
        """Stored chain goes main->helper_a->do_copy (no Java), but the full
        callgraph reaches do_copy from a Java_* export via helper_b."""
        cand = {
            "function": "do_copy",
            "func_addr_hex": "0x2000",
            "guard_type": "wrong_bound",
            "capacity_confidence": "high",
            # single arbitrary path that does NOT pass through the export
            "call_chain": [
                {"address": "5000", "name": "main"},
                {"address": "3000", "name": "helper_a"},
                {"address": "2000", "name": "do_copy"},
            ],
        }
        propagate_jni_boundary([cand], callgraph=self._CG, names=self._NAMES)
        assert cand["jni_boundary"] is True

    def test_no_java_ancestor_not_tagged(self):
        """A function with no Java_* ancestor anywhere in the callgraph."""
        cg = {"0x5000": ["0x7000"], "0x7000": []}  # main <- plain_init
        names = {"0x5000": "main", "0x7000": "plain_init", "0x2000": "do_copy"}
        cand = {"function": "main", "func_addr_hex": "0x5000"}
        propagate_jni_boundary([cand], callgraph=cg, names=names)
        assert "jni_boundary" not in cand

    def test_direct_export_short_circuits(self):
        """Already-tagged direct export is left untouched (no recompute)."""
        cand = {"function": "Java_x", "func_addr_hex": "0x6000", "jni_boundary": True}
        propagate_jni_boundary([cand], callgraph=self._CG, names=self._NAMES)
        assert cand["jni_boundary"] is True

    def test_cycle_in_callgraph_terminates(self):
        """A caller cycle must not hang the BFS."""
        cg = {"0x1000": ["0x2000"], "0x2000": ["0x1000"]}  # mutual recursion
        names = {"0x1000": "a", "0x2000": "b"}
        cand = {"function": "a", "func_addr_hex": "0x1000"}
        propagate_jni_boundary([cand], callgraph=cg, names=names)
        assert "jni_boundary" not in cand
