PYTHON ?= python
VENV ?= .venv
PY := $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,$(PYTHON))
PIP := $(VENV)/bin/pip

.PHONY: setup dev dev-stack test clean

setup:
	$(PYTHON) -m venv $(VENV)
	$(PIP) install -U pip
	$(PIP) install -e . pytest httpx2

dev:
	PYTHONPATH=. $(PY) -m bluearch_core.cli start --host 127.0.0.1 --port 8094

dev-stack:
	$(PY) scripts/dev_stack.py || test $$? -eq 130

test:
	$(PY) -m pytest
	$(PY) -m compileall bluearch_core

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache build dist *.egg-info
