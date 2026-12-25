"""End-to-end detector tests over freshly cross-compiled binaries.

The suite compiles ``cases/cases.c`` with each compiler config listed in
``BINPROBE_E2E_ARCHS`` (comma-separated cross-compiler binaries, each built at
-O1) and ``BINPROBE_E2E_COMPILERS`` (``label:cc:opt`` triples for additional
compiler/opt-level variants), runs the real ``ghidra-decomp --pcode`` pipeline,
then ``detect`` + Z3 ``verify`` and asserts per function. Nothing is vendored:
the binaries are cached in ``.cache/binprobe/e2e_build/`` and reused when
source is unchanged (keyed by SHA-256 of all case ``.c``/``.h`` files).

Expectation is the function-name contract:
  * ``pos_*`` must be a Z3-confirmed overflow at **high** confidence;
  * ``neg_*`` must not be confirmed.
A trailing ``_cap<N>`` pins the capacity the detector must recover. Each
category directory has an ``expect.toml`` that defines the detection rule
(``bug_class``) and optional ``source``/``link`` assertions per function.
All ``pos_*`` cases unconditionally assert unified ``confidence=high`` —
known bugs we wrote must always reach high confidence. The guard constant
is intentionally not pinned: the compiler lowers ``<= K`` to ``< K+1``.

Skipped unless ``BINPROBE_E2E=1`` and at least one listed compiler and
``ghidra-decomp`` are on PATH, so the default unit suite never needs Docker or
Ghidra. ``make e2e`` runs it inside the Docker image where both are present.
"""

import hashlib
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

from .conftest import BUG_CLASS_TO_MODEL, tomllib

HERE = Path(__file__).parent
BUILD_SH = HERE / "build.sh"
CASES_DIR = HERE / "cases"
_E2E_BUILD_ROOT = HERE.parent.parent / ".cache" / "binprobe" / "e2e_build"


def _source_hash():
    h = hashlib.sha256()
    for f in sorted(CASES_DIR.rglob("*.[ch]")):
        h.update(f.read_bytes())
    return h.hexdigest()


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


def _load_expectations() -> dict[str, dict]:
    """Load all expect.toml files from category dirs."""
    expects: dict[str, dict] = {}
    for toml_path in sorted(CASES_DIR.glob("*/expect.toml")):
        with open(toml_path, "rb") as f:
            data = tomllib.load(f)
        for entry in data.get("expect", []):
            fn = entry["function"]
            if fn in expects:
                raise ValueError(f"Duplicate expect entry for {fn!r} in {toml_path}")
            expects[fn] = entry
    return expects


EXPECTATIONS = _load_expectations()

# Per-config skip list for known failures. Keyed by function name → list of
# config labels where detection fails due to pcode shape differences.
_CONFIG_SKIP_MAP: dict[str, list[str]] = {
    # PowerPC: stack local capacity recovery fails (stack_offset not resolved)
    "pos_stack_overflow_cap128": ["powerpc"],
    # PowerPC: chain liveness check doesn't kill the chain (pcode shape diff)
    "neg_cmd_chain_killed": ["powerpc"],
    # Loop fixtures: detection gap (no candidates) or capacity=low (confidence
    # medium) on these configs. Pre-existing gaps newly exposed by loop checker
    # improvements — the loop was previously undetectable on all configs.
    "pos_loop_copy_cap64": [
        "x86_64",
        "aarch64",
        "i686",
        "arm",
        "powerpc",
        "mipsel-Os",
    ],
    "pos_loop_copy_wide_cap16": [
        "x86_64",
        "aarch64",
        "i686",
        "powerpc",
        "mipsel-Os",
        "mipsel-O3",
    ],
    "pos_loop_partial_guard_cap64": [
        "x86_64",
        "aarch64",
        "i686",
        "arm",
        "powerpc",
        "mipsel-Os",
    ],
    # Loop bounded negative: z3_check_loop_bound bound_vn guard check doesn't
    # see the guard on mips64el (pcode shape difference).
    "neg_loop_bounded_cap64": ["mips64el"],
    # Wide-char exact fit: mips64el pcode shape causes FP on exact-fit guard
    "neg_wmemcpy_exact": ["mips64el"],
    # ARM switch-case: capacity recovery fails in switch dispatch pattern
    "pos_switch_sink_cap32": ["arm"],
    # PowerPC: constant snprintf produces non-constant varnode in pcode shape
    "neg_cmd_template_constant": ["powerpc"],
}
CONFIG_SKIP = {(label, fn) for fn, labels in _CONFIG_SKIP_MAP.items() for label in labels}

# Function-level skip: fixtures that fail on ALL configs due to pcode shape.
# These are catalogued detection gaps, not test bugs.
_FUNC_SKIP: set[str] = set()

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
    build_dir = _E2E_BUILD_ROOT / config.label
    build_dir.mkdir(parents=True, exist_ok=True)
    src_hash = _source_hash()
    hash_file = build_dir / ".source_hash"
    so_path = build_dir / "cases.so"
    if not (hash_file.exists() and so_path.exists() and hash_file.read_text().strip() == src_hash):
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
        hash_file.write_text(src_hash)
    decomp, _hash, _cached, _n = ensure_decomp(so_path)
    candidates, _n_funcs, _n_sinks, _failures = detect(decomp)
    verdicts = verify_all(candidates)

    by_func: dict[str, list[dict]] = {}
    for c in candidates:
        by_func.setdefault(c["function"], []).append(c)
    confirmed_entries: dict[str, list[dict]] = {}
    for c in verdicts["confirmed"]:
        confirmed_entries.setdefault(c["function"], []).append(c)
    return {
        "confirmed": {c["function"] for c in verdicts["confirmed"]},
        "confirmed_entries": confirmed_entries,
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
    if fn in _FUNC_SKIP:
        pytest.skip(f"{fn} skipped — known detection gap (see _FUNC_SKIP)")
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

    entries = pipeline["confirmed_entries"].get(fn, [])
    actual_confs = {e.get("confidence", "low") for e in entries}
    assert "high" in actual_confs, (
        f"[{label}] {fn} expected confidence=high but got {actual_confs}"
    )

    exp = EXPECTATIONS.get(fn)
    if exp is not None and "bug_class" in exp:
        expected_model = BUG_CLASS_TO_MODEL[exp["bug_class"]]
        actual_models = {e["z3"]["model"] for e in entries}
        assert expected_model in actual_models, (
            f"[{label}] {fn} expected bug_class={exp['bug_class']} "
            f"(model={expected_model}) but got {actual_models}"
        )
        if "source" in exp:
            assert cand["capacity_source"] == exp["source"], (
                f"[{label}] {fn} source {cand['capacity_source']!r} != {exp['source']!r}"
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


def test_all_cases_have_expectations():
    """Every pos_*/neg_* function must have an entry in its category's expect.toml."""
    all_fns = POSITIVES + NEGATIVES
    missing = [fn for fn in all_fns if fn not in EXPECTATIONS]
    assert not missing, "test functions missing from expect.toml:\n" + "\n".join(missing)


def test_all_category_dirs_have_toml():
    """Every category dir with test cases must have an expect.toml."""
    missing = []
    for d in sorted(CASES_DIR.iterdir()):
        if not d.is_dir():
            continue
        has_cases = any(
            re.search(r"\b(?:pos|neg)_\w+\s*\(", cf.read_text()) for cf in d.glob("*.c")
        )
        if has_cases and not (d / "expect.toml").exists():
            missing.append(d.name)
    assert not missing, "Category dirs with test cases but no expect.toml:\n" + "\n".join(missing)
