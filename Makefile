.PHONY: install dev test lint typecheck clean browser

install:
	uv sync

dev:
	uv sync --group dev

browser:
	uv run python -m playwright install chromium

test: dev browser
	uv run pytest tests/ -q

lint:
	uv run ruff check .

typecheck:
	uv run mypy --ignore-missing-imports xss_specialist/ live/ verification/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete 2>/dev/null || true
	rm -rf .pytest_cache build dist *.egg-info
