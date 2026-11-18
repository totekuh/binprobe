.PHONY: install uninstall test lint clean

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

# Remove generated runtime data: results dirs, the decompile cache, and
# Python/pytest/ruff caches. The target binary lives outside the repo and is
# never copied in, so there is nothing of it to clean here.
clean:
	rm -rf results/ ./*-results/
	rm -rf ~/.cache/sem-boundcheck/
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache/ .ruff_cache/ build/ dist/ src/*.egg-info/
