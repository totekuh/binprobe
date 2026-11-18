.PHONY: install uninstall test lint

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
