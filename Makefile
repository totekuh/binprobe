.PHONY: install uninstall test lint clean e2e

install:
	pipx uninstall sem-boundcheck || echo "Not installed, skipping uninstall"
	pipx install --force .

uninstall:
	pipx uninstall sem-boundcheck

test:
	pipx run ruff check src/ tests/
	pipx run ruff format --check src/ tests/
	~/.local/share/pipx/venvs/sem-boundcheck/bin/python -m pytest tests/ -v

lint:
	pipx run ruff check src/ tests/
	pipx run ruff format --check src/ tests/

# End-to-end suite: cross-compile the authored C cases to MIPS:LE:32, decompile
# with ghidra-decomp, then run detect + Z3 verify against them. Needs Docker and
# a host Ghidra (GHIDRA_INSTALL_DIR, default /usr/share/ghidra). The default
# `test` target does not run this.
e2e:
	docker compose -f docker-compose.e2e.yml build
	docker compose -f docker-compose.e2e.yml run --rm e2e

# Remove generated runtime data: results dirs, the decompile cache, and
# Python/pytest/ruff caches. The target binary lives outside the repo and is
# never copied in, so there is nothing of it to clean here.
clean:
	rm -rf results/ ./*-results/
	rm -rf ~/.cache/sem-boundcheck/
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache/ .ruff_cache/ build/ dist/ src/*.egg-info/
