.PHONY: help install uninstall test unit lint clean e2e

help:
	@echo "install    Install via pipx"
	@echo "uninstall  Remove pipx install"
	@echo "test       Lint + unit tests"
	@echo "unit       Unit tests only"
	@echo "lint       Ruff + mypy"
	@echo "e2e        End-to-end tests (Docker + Ghidra)"
	@echo "clean      Remove caches and build artifacts"

install:
	pipx uninstall binprobe || echo "Not installed, skipping uninstall"
	pipx install --force .

uninstall:
	pipx uninstall binprobe

test: lint unit

unit:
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
	UID=$$(id -u) GID=$$(id -g) docker compose -f tests/docker-compose.e2e.yml build
	UID=$$(id -u) GID=$$(id -g) docker compose -f tests/docker-compose.e2e.yml run --rm e2e

# Remove generated runtime data: results dirs, the decompile cache, and
# Python/pytest/ruff caches. The target binary lives outside the repo and is
# never copied in, so there is nothing of it to clean here.
clean:
	rm -rf results/ ./*-results/
	rm -rf ~/.cache/binprobe/ ~/.cache/binprobe/results/
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache/ .ruff_cache/ build/ dist/ src/*.egg-info/
