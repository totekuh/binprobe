"""Tests for JNI boundary awareness."""

from binprobe.pcode.analysis.jni import (
    JNI_ENV_CALLS,
    annotate_jni_candidates,
    has_jni_env_calls,
    is_jni_binary,
    is_jni_function,
    propagate_jni_boundary,
)

from .._pcode_builders import calls as _calls
from .._pcode_builders import mkfunc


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


class TestHasJniEnvCalls:
    def test_with_jni_call(self):
        f = mkfunc(
            ops=[],
            calls=_calls([(0, "GetArrayLength", [{"vn": "v1"}])]),
        )
        assert has_jni_env_calls(f) is True

    def test_without_jni_call(self):
        f = mkfunc(
            ops=[],
            calls=_calls([(0, "memcpy", [{"vn": "v1"}, {"vn": "v2"}, {"vn": "v3"}])]),
        )
        assert has_jni_env_calls(f) is False

    def test_all_jni_env_calls_recognized(self):
        for name in JNI_ENV_CALLS:
            f = mkfunc(ops=[], calls=_calls([(0, name, [])]))
            assert has_jni_env_calls(f), f"{name} not recognized"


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
