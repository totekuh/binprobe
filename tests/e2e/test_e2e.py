"""End-to-end detector tests over freshly cross-compiled binaries.

The suite compiles ``cases/cases.c`` with each compiler config listed in
``BINPROBE_E2E_ARCHS`` (comma-separated cross-compiler binaries, each built at
-O1) and ``BINPROBE_E2E_COMPILERS`` (``label:cc:opt`` triples for additional
compiler/opt-level variants), runs the real ``ghidra-decomp --pcode`` pipeline,
then ``detect`` + Z3 ``verify`` and asserts per function. Nothing is vendored:
the binaries and their pcode are built on the fly and discarded.

Expectation is the function-name contract:
  * ``pos_*`` must be a Z3-confirmed overflow;
  * ``neg_*`` must not be confirmed.
A trailing ``_cap<N>`` pins the capacity the detector must recover. ``EXPECT``
adds per-case assertions where the point is a specific path (e.g. the out-param
case must link at high confidence). The guard constant is intentionally not
pinned: the compiler lowers ``<= K`` to ``< K+1``, so the raw bound varies.

Skipped unless ``BINPROBE_E2E=1`` and at least one listed compiler and
``ghidra-decomp`` are on PATH, so the default unit suite never needs Docker or
Ghidra. ``make e2e`` runs it inside the Docker image where both are present.
"""

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from binprobe.cache import ensure_decomp
from binprobe.pcode import detect
from binprobe.verifier import verify_all

HERE = Path(__file__).parent
BUILD_SH = HERE / "build.sh"
CASES_DIR = HERE / "cases"


@dataclass(frozen=True)
class CompilerConfig:
    label: str  # unique ID for test names and skip maps
    cc: str  # full CC command (may include --target=...)
    opt: str  # optimization flag: -O0, -O1, -Os, -O2

    @property
    def cc_binary(self) -> str:
        return self.cc.split()[0]


def _arch_label(cc: str) -> str:
    """Short label from a cross-compiler name: 'mipsel-linux-gnu-gcc' -> 'mipsel'."""
    return cc.split("-")[0]


def _parse_configs() -> list[CompilerConfig]:
    """Build the list of compiler configs from environment variables."""
    configs: list[CompilerConfig] = []

    # Default arch configs from BINPROBE_E2E_ARCHS — each at -O1.
    archs_env = os.environ.get(
        "BINPROBE_E2E_ARCHS",
        "mipsel-linux-gnu-gcc,arm-linux-gnueabihf-gcc,x86_64-linux-gnu-gcc,"
        "mips-linux-gnu-gcc,aarch64-linux-gnu-gcc,i686-linux-gnu-gcc,"
        "powerpc-linux-gnu-gcc,mips64el-linux-gnuabi64-gcc,riscv64-linux-gnu-gcc",
    )
    for cc in archs_env.split(","):
        cc = cc.strip()
        if cc:
            configs.append(CompilerConfig(label=_arch_label(cc), cc=cc, opt="-O1"))

    # Extra compiler configs from BINPROBE_E2E_COMPILERS — label:cc:opt triples.
    extra_env = os.environ.get("BINPROBE_E2E_COMPILERS", "")
    for entry in extra_env.split(","):
        entry = entry.strip()
        if not entry:
            continue
        parts = entry.split(":", 2)
        if len(parts) != 3:
            raise ValueError(f"BINPROBE_E2E_COMPILERS entry must be label:cc:opt, got {entry!r}")
        configs.append(CompilerConfig(label=parts[0], cc=parts[1], opt=parts[2]))

    return configs


_ALL_CONFIGS = _parse_configs()
_HAS_GHIDRA_DECOMP = shutil.which("ghidra-decomp") is not None
_ENABLED = os.environ.get("BINPROBE_E2E") == "1" and _HAS_GHIDRA_DECOMP
_AVAILABLE_CONFIGS = [c for c in _ALL_CONFIGS if shutil.which(c.cc_binary)] if _ENABLED else []

_skip_no_e2e = pytest.mark.skipif(
    not _AVAILABLE_CONFIGS,
    reason="e2e disabled; set BINPROBE_E2E=1 with cross-compilers + ghidra-decomp (make e2e)",
)

_CASE_FUNCS: list[str] = []
for _cf in sorted(CASES_DIR.rglob("*.c")):
    if _cf.name == "stubs.c":
        continue
    _CASE_FUNCS.extend(
        re.findall(r"^E2E_CASE\b[\s\S]*?\b((?:pos|neg)_\w+)\s*\(", _cf.read_text(), re.MULTILINE)
    )
POSITIVES = [f for f in _CASE_FUNCS if f.startswith("pos_")]
NEGATIVES = [f for f in _CASE_FUNCS if f.startswith("neg_")]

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
    "pos_unguarded_struct_field_cap16": {"source": "struct", "confidence": "medium"},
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
    "pos_memset_only_cap32": {"source": "heap", "confidence": "high"},
    "pos_strlcpy_cap16": {"source": "heap", "confidence": "high"},
    "pos_strlcat_cap16": {"source": "heap", "confidence": "high"},
    "pos_pread64_cap32": {"source": "heap", "confidence": "high"},
    "pos_stack_overflow_cap128": {"source": "stack"},
    "pos_memcmp_cap16": {"source": "heap", "confidence": "high"},
    "pos_strncmp_cap16": {"source": "heap", "confidence": "high"},
    "pos_bcmp_cap16": {"source": "heap", "confidence": "high"},
    "pos_system_param": {},
    "pos_system_recv": {},
    "pos_popen_deep_chain": {},
    "pos_cmd_chain_partial": {},
    "pos_int_overflow_mult": {},
    "pos_int_overflow_add": {},
    "pos_int_overflow_kcalloc": {},
}

# Per-config skip list for known failures. Keyed by function name → list of
# config labels where detection fails due to pcode shape differences.
_CONFIG_SKIP_MAP: dict[str, list[str]] = {
    # PowerPC: stack local capacity recovery fails (stack_offset not resolved)
    "pos_stack_overflow_cap128": ["powerpc"],
    # PowerPC: chain liveness check doesn't kill the chain (pcode shape diff)
    "neg_cmd_chain_killed": ["powerpc"],
}
CONFIG_SKIP = {(label, fn) for fn, labels in _CONFIG_SKIP_MAP.items() for label in labels}

# Whole-config skip: configs where the pcode shape is too different for the
# current engine. These are catalogued, not hidden — the goal is to shrink
# the list as the engine improves.
_CONFIG_SKIP_ALL: set[str] = {
    # Ghidra doesn't resolve function names in RISC-V shared libraries
    # (all functions named FUN_ram_XXXXXXXX). Remove when Ghidra fixes.
    "riscv64",
    # gcc -O0 breaks heap capacity recovery: no register promotion means
    # alloc return values go through stack spills that sever the SSA
    # def-use chain. All heap allocs fall back to a 4-byte stack local.
    # Also produces false positives on negatives (guards not recognized).
    "mipsel-O0",
}


def _run_pipeline(config: CompilerConfig, tmp_path_factory):
    """Compile + decompile + detect + verify for one compiler config."""
    build_dir = tmp_path_factory.mktemp(f"e2e_{config.label}")
    env = {
        **os.environ,
        "BUILD_DIR": str(build_dir),
        "CC": config.cc,
        "OPT": config.opt,
    }
    proc = subprocess.run(
        ["bash", str(BUILD_SH)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"build.sh failed for {config.label} (exit {proc.returncode})\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    so_path = Path(proc.stdout.strip().splitlines()[-1])
    decomp, _hash, _cached, _n = ensure_decomp(so_path)
    candidates, _n_funcs, _n_sinks, _failures = detect(decomp)
    verdicts = verify_all(candidates)

    by_func: dict[str, list[dict]] = {}
    for c in candidates:
        by_func.setdefault(c["function"], []).append(c)
    return {
        "confirmed": {c["function"] for c in verdicts["confirmed"]},
        "candidates": by_func,
        "config": config,
    }


# Cache pipelines per session so each config compiles only once.
_pipeline_cache: dict[str, dict] = {}


@pytest.fixture(scope="session")
def pipeline_factory(tmp_path_factory):
    def get(config: CompilerConfig):
        if config.label not in _pipeline_cache:
            _pipeline_cache[config.label] = _run_pipeline(config, tmp_path_factory)
        return _pipeline_cache[config.label]

    return get


def test_cases_discovered():
    assert POSITIVES, "no pos_* cases found in cases.c"
    assert NEGATIVES, "no neg_* cases found in cases.c"


@_skip_no_e2e
@pytest.mark.parametrize("config", _AVAILABLE_CONFIGS, ids=[c.label for c in _AVAILABLE_CONFIGS])
@pytest.mark.parametrize("fn", POSITIVES)
def test_positive_confirmed(pipeline_factory, config, fn):
    if config.label in _CONFIG_SKIP_ALL:
        pytest.skip(f"all tests skipped on {config.label}")
    if (config.label, fn) in CONFIG_SKIP:
        pytest.skip(f"{fn} skipped on {config.label}")
    pipeline = pipeline_factory(config)
    label = config.label
    cands = pipeline["candidates"].get(fn)
    assert fn in pipeline["confirmed"], (
        f"[{label}] {fn} expected a confirmed overflow; candidates={cands}"
    )
    cand = pipeline["candidates"][fn][0]
    m = re.search(r"_cap(\d+)$", fn)
    if m:
        cap = int(m.group(1))
        assert cand["alloc_size"] == cap, f"[{label}] {fn} capacity {cand['alloc_size']} != {cap}"
    exp = EXPECT.get(fn, {})
    if "source" in exp:
        assert cand["capacity_source"] == exp["source"]
    if "confidence" in exp:
        assert cand["capacity_confidence"] == exp["confidence"], (
            f"[{label}] {fn} confidence {cand['capacity_confidence']!r} != {exp['confidence']!r}"
        )
    if "link" in exp:
        assert exp["link"] in cand["alloc_call"], (
            f"[{label}] {fn} detail {cand['alloc_call']!r} lacks {exp['link']!r}"
        )


@_skip_no_e2e
@pytest.mark.parametrize("config", _AVAILABLE_CONFIGS, ids=[c.label for c in _AVAILABLE_CONFIGS])
@pytest.mark.parametrize("fn", NEGATIVES)
def test_negative_not_confirmed(pipeline_factory, config, fn):
    if config.label in _CONFIG_SKIP_ALL:
        pytest.skip(f"all tests skipped on {config.label}")
    if (config.label, fn) in CONFIG_SKIP:
        pytest.skip(f"{fn} skipped on {config.label}")
    pipeline = pipeline_factory(config)
    label = config.label
    assert fn not in pipeline["confirmed"], (
        f"[{label}] {fn} must not be confirmed; candidates={pipeline['candidates'].get(fn)}"
    )


def test_no_unmarked_cases():
    """Every pos_*/neg_* function definition must have an E2E_CASE marker."""
    unmarked = []
    for cf in sorted(CASES_DIR.rglob("*.c")):
        if cf.name == "stubs.c":
            continue
        text = cf.read_text()
        lines = text.splitlines()
        marked = set(
            re.findall(r"^E2E_CASE\b[\s\S]*?\b((?:pos|neg)_\w+)\s*\(", text, re.MULTILINE)
        )
        for i, line in enumerate(lines):
            m = re.match(r".*\b((?:pos|neg)_\w+)\s*\(", line)
            if not m:
                continue
            fn = m.group(1)
            if fn in marked:
                continue
            prev = lines[i - 1] if i > 0 else ""
            if "E2E_CASE" in prev:
                continue
            unmarked.append(f"{cf.name}:{i + 1}: {fn}")
    assert not unmarked, "pos_/neg_ functions missing E2E_CASE marker:\n" + "\n".join(unmarked)
