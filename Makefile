.PHONY: help install uninstall test lint clean clean-e2e-cache e2e cve

help:
	@echo "install    Install via pipx"
	@echo "uninstall  Remove pipx install"
	@echo "test       Lint + unit tests"
	@echo "lint       Ruff + mypy"
	@echo "e2e        End-to-end + CVE ground-truth tests (Docker + Ghidra)"
	@echo "cve        CVE ground-truth tests only (needs ghidra-decomp)"
	@echo "clean            Remove caches and build artifacts"
	@echo "clean-e2e-cache  Remove decompilation + results cache (~/.cache/binprobe)"

install:
	pipx uninstall binprobe || echo "Not installed, skipping uninstall"
	pipx install --force .

uninstall:
	pipx uninstall binprobe

test: lint
	uv run pytest tests/unit/ -v

lint:
	uv run ruff check src/ tests/
	uv run ruff format --check src/ tests/
	uv run mypy src/binprobe/

# End-to-end suite: cross-compile the authored C cases to MIPS:LE:32, decompile
# with ghidra-decomp, then run detect + Z3 verify against them. Needs Docker and
# a host Ghidra (GHIDRA_INSTALL_DIR, default /usr/share/ghidra). The default
# `test` target does not run this.
e2e:
	mkdir -p .cache/binprobe
	find .cache/binprobe -name '*.lock' -delete 2>/dev/null || true
	UID=$$(id -u) GID=$$(id -g) docker compose -f tests/docker-compose.e2e.yml build
	UID=$$(id -u) GID=$$(id -g) docker compose -f tests/docker-compose.e2e.yml run --rm e2e


cve:
	BINPROBE_CVE=1 uv run pytest tests/e2e/test_cve.py -v

# Remove the global decompilation and results cache used by e2e tests
# (and manual runs). Forces a full re-decompile on the next e2e run.
clean-e2e-cache:
	rm -rf ~/.cache/binprobe/
	rm -rf .cache/binprobe/e2e_build/

# Remove generated runtime data: results dirs, the decompile cache, and
# Python/pytest/ruff caches. The target binary lives outside the repo and is
# never copied in, so there is nothing of it to clean here.
clean:
	rm -rf results/ ./*-results/
	rm -rf .cache/
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache/ .ruff_cache/ .mypy_cache/ build/ dist/ src/*.egg-info/
	rm -f .coverage
