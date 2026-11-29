"""JNI boundary awareness for managed-runtime native libraries.

When a binary exports ``Java_*`` JNI symbols, findings in native functions
called from Java may have input validation on the managed side that binprobe
cannot see.  This module detects JNI context and annotates candidates so
the finding tier and human triager can account for it.
"""

JNI_ENV_CALLS: frozenset[str] = frozenset(
    {
        "GetArrayLength",
        "GetByteArrayElements",
        "GetCharArrayElements",
        "GetShortArrayElements",
        "GetIntArrayElements",
        "GetLongArrayElements",
        "GetFloatArrayElements",
        "GetDoubleArrayElements",
        "GetBooleanArrayElements",
        "GetPrimitiveArrayCritical",
        "ReleasePrimitiveArrayCritical",
        "ReleaseByteArrayElements",
        "ReleaseCharArrayElements",
        "ReleaseShortArrayElements",
        "ReleaseIntArrayElements",
        "ReleaseLongArrayElements",
        "ReleaseFloatArrayElements",
        "ReleaseDoubleArrayElements",
        "ReleaseBooleanArrayElements",
        "GetByteArrayRegion",
        "SetByteArrayRegion",
        "GetStringUTFLength",
        "GetStringUTFChars",
        "NewByteArray",
        "NewCharArray",
        "NewIntArray",
        "NewLongArray",
        "NewStringUTF",
        "NewDirectByteBuffer",
    }
)


def is_jni_binary(func_names: list[str]) -> bool:
    """True if the binary exports JNI functions (has ``Java_*`` symbols)."""
    return any(n.startswith("Java_") for n in func_names)


def is_jni_function(func_name: str) -> bool:
    """True if the function is a JNI export."""
    return func_name.startswith("Java_")


def has_jni_env_calls(func) -> bool:
    """True if the function calls JNI environment methods."""
    for call in func.calls:
        callee = call.get("callee", "")
        if callee in JNI_ENV_CALLS:
            return True
    return False


def annotate_jni_candidates(candidates: list[dict], jni_binary: bool) -> None:
    """Mark candidates with JNI boundary context.

    When the binary is a JNI library, every finding gets ``jni_binary=True``.
    Findings in ``Java_*`` exported functions also get ``jni_boundary=True``
    (which pushes finding_tier to needs-context).
    """
    if not jni_binary:
        return
    for cand in candidates:
        cand["jni_binary"] = True
        if is_jni_function(cand["function"]):
            cand["jni_boundary"] = True


def propagate_jni_boundary(candidates: list[dict]) -> None:
    """Propagate ``jni_boundary`` to internal functions reachable from JNI exports.

    After call-chain enrichment, internal functions called (within 1+ hops)
    from ``Java_*`` exports should be tagged ``jni_boundary=True`` so that
    :func:`~binprobe.pcode.analysis.finding_tier.classify_tier` assigns them
    ``needs-context`` tier.  Must run after :func:`enrich_candidates` populates
    ``call_chain`` and after :func:`annotate_jni_candidates`.
    """
    for cand in candidates:
        if cand.get("jni_boundary"):
            continue  # already tagged (direct Java_* export)
        chain = cand.get("call_chain", [])
        for entry in chain:
            if is_jni_function(entry.get("name", "")):
                cand["jni_boundary"] = True
                break
