PYTHON ?= python
VENV ?= .venv
PY := $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,$(PYTHON))
PIP := $(VENV)/bin/pip

.PHONY: setup dev test clean

setup:
	$(PYTHON) -m venv $(VENV)
	$(PIP) install -U pip
	$(PIP) install -e . pytest httpx2

dev:
	$(VENV)/bin/bluearch-core start --host 127.0.0.1 --port 8094

test:
	$(PY) -m pytest
	$(PY) -m compileall bluearch_core

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache build dist *.egg-info
