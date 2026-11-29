"""Tests for JNI boundary awareness."""

from binprobe.pcode.analysis.jni import (
    JNI_ENV_CALLS,
    annotate_jni_candidates,
    has_jni_env_calls,
    is_jni_binary,
    is_jni_function,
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
