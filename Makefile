.PHONY: check check-fast lint type test test-changed test-chunks fmt
PY ?= uv run
check: lint type test
lint:
	$(PY) ruff check . && $(PY) ruff format --check .
type:
	$(PY) mypy
test:
	$(PY) pytest
# Quick loop: lint + types + only the tests that map to the files you changed (see scripts/test_changed.py)
check-fast: lint type test-changed
test-changed:
	$(PY) python scripts/test_changed.py
# Whole suite in resumable chunks (survives a restarted container); output in .test-chunks/
test-chunks:
	scripts/test_chunks.sh
fmt:
	$(PY) ruff check --fix . && $(PY) ruff format .
