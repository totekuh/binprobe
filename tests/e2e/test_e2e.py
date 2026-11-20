"""End-to-end detector tests over a freshly cross-compiled MIPS:LE:32 binary.

The suite compiles ``cases/cases.c`` (authored positive/negative patterns) with a
mipsel cross-compiler, runs the real ``ghidra-decomp --pcode`` pipeline, then
``detect`` + Z3 ``verify`` and asserts per function. Nothing is vendored: the
binary and its pcode are built on the fly and discarded.

Expectation is the function-name contract:
  * ``pos_*`` must be a Z3-confirmed overflow;
  * ``neg_*`` must not be confirmed.
A trailing ``_cap<N>`` pins the capacity the detector must recover. ``EXPECT``
adds per-case assertions where the point is a specific path (e.g. the out-param
case must link at high confidence). The guard constant is intentionally not
pinned: the compiler lowers ``<= K`` to ``< K+1``, so the raw bound varies.

Skipped unless ``BINPROBE_E2E=1`` and both the cross-compiler and ``ghidra-decomp``
are on PATH, so the default unit suite never needs Docker or Ghidra. ``make e2e``
runs it inside the Docker image where both are present.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from binprobe.pcode import detect
from binprobe.verifier import verify_all

HERE = Path(__file__).parent
BUILD_SH = HERE / "build.sh"
CASES_C = HERE / "cases" / "cases.c"
CC = os.environ.get("CC", "mipsel-linux-gnu-gcc")

_ENABLED = (
    os.environ.get("BINPROBE_E2E") == "1"
    and shutil.which(CC) is not None
    and shutil.which("ghidra-decomp") is not None
)
pytestmark = pytest.mark.skipif(
    not _ENABLED,
    reason="e2e disabled; set BINPROBE_E2E=1 with mipsel gcc + ghidra-decomp (make e2e)",
)

_CASE_FUNCS = re.findall(r"^long (\w+)\(", CASES_C.read_text(), re.MULTILINE)
POSITIVES = [f for f in _CASE_FUNCS if f.startswith("pos_")]
NEGATIVES = [f for f in _CASE_FUNCS if f.startswith("neg_")]

# Extra per-case assertions on the winning candidate, keyed by function name.
# ``source``/``confidence`` match the candidate dict; ``link`` is a substring the
# capacity detail must contain (which recovery path proved the buffer).
EXPECT = {
    "pos_outparam_void_cap64": {
        "source": "heap",
        "confidence": "high",
        "link": "out-param",
    },
    "pos_malloc_memcpy_cap64": {"confidence": "high"},
    "pos_field_matched_cap64": {
        "source": "heap",
        "confidence": "high",
        "link": "@field",
    },
    "pos_devm_kmalloc_cap64": {
        "source": "heap",
        "confidence": "high",
        "link": "devm_kmalloc",
    },
    "pos_unknown_wrapper_const_cap64": {"source": "heap", "confidence": "high"},
    "pos_copy_to_user_cap16": {"source": "heap", "confidence": "high"},
    "pos_unguarded_copy_cap64": {"source": "heap", "confidence": "high"},
    "pos_unguarded_memcpy_cap32": {"source": "heap", "confidence": "high"},
    "pos_unguarded_flag_only_guard_cap64": {"source": "heap", "confidence": "high"},
    "pos_unguarded_copy_from_user_cap16": {"source": "heap", "confidence": "high"},
    "pos_unguarded_after_null_check_cap64": {"source": "heap", "confidence": "high"},
    "pos_wrong_guard_not_unguarded_cap64": {"source": "heap", "confidence": "high"},
    "pos_stpncpy_cap16": {"source": "heap", "confidence": "high"},
    "pos_vsnprintf_cap16": {"source": "heap", "confidence": "high"},
    "pos_recv_cap16": {"source": "heap", "confidence": "high"},
    "pos_recvfrom_cap16": {"source": "heap", "confidence": "high"},
    "pos_read_cap32": {"source": "heap", "confidence": "high"},
    "pos_pread_cap32": {"source": "heap", "confidence": "high"},
    "pos_fgets_cap16": {"source": "heap", "confidence": "high"},
    "pos_write_cap16": {"source": "heap", "confidence": "high"},
    "pos_send_cap16": {"source": "heap", "confidence": "high"},
    "pos_sendto_cap16": {"source": "heap", "confidence": "high"},
}


@pytest.fixture(scope="session")
def pipeline(tmp_path_factory):
    """Compile + decompile + detect + verify once; return results by function."""
    build_dir = tmp_path_factory.mktemp("e2e_build")
    env = {**os.environ, "BUILD_DIR": str(build_dir)}
    proc = subprocess.run(
        ["bash", str(BUILD_SH)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"build.sh failed (exit {proc.returncode})\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    decomp = Path(proc.stdout.strip().splitlines()[-1])
    candidates, _n_funcs, _n_sinks, _failures = detect(decomp)
    verdicts = verify_all(candidates)

    by_func = {}
    for c in candidates:
        by_func.setdefault(c["function"], []).append(c)
    return {
        "confirmed": {c["function"] for c in verdicts["confirmed"]},
        "candidates": by_func,
    }


def test_cases_discovered():
    assert POSITIVES, "no pos_* cases found in cases.c"
    assert NEGATIVES, "no neg_* cases found in cases.c"


@pytest.mark.parametrize("fn", POSITIVES)
def test_positive_confirmed(pipeline, fn):
    assert fn in pipeline["confirmed"], (
        f"{fn} expected a confirmed overflow; "
        f"candidates={pipeline['candidates'].get(fn)}"
    )
    cand = pipeline["candidates"][fn][0]
    m = re.search(r"_cap(\d+)$", fn)
    if m:
        cap = int(m.group(1))
        assert cand["alloc_size"] == cap, f"{fn} capacity {cand['alloc_size']} != {cap}"
    exp = EXPECT.get(fn, {})
    if "source" in exp:
        assert cand["capacity_source"] == exp["source"]
    if "confidence" in exp:
        assert cand["capacity_confidence"] == exp["confidence"]
    if "link" in exp:
        assert exp["link"] in cand["alloc_call"], (
            f"{fn} detail {cand['alloc_call']!r} lacks {exp['link']!r}"
        )


@pytest.mark.parametrize("fn", NEGATIVES)
def test_negative_not_confirmed(pipeline, fn):
    assert fn not in pipeline["confirmed"], (
        f"{fn} must not be confirmed; candidates={pipeline['candidates'].get(fn)}"
    )
