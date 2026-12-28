.PHONY: help setup venv run run-active run-quick run-no-pdf clean test dist

VENV := scripts/venv
PY := $(VENV)/bin/python
SHELL := /bin/bash
OUTDIR ?= reports

help:
	@echo "Attack Surface Toolkit"
	@echo "  make setup           Create venv and install dependencies"
	@echo "  make run             Run passive pipeline (set DOMAIN=example.com)"
	@echo "  make run-active      Include active checks (requires written authorization)"
	@echo "  make run-quick       Run passive subset"
	@echo "  make run-no-pdf      Run passive pipeline without PDF generation"
	@echo "  make test            Run unit tests and syntax checks"
	@echo "  make clean           Remove venv, cache, and artifacts"
	@echo "  make dist            Create compressed distribution archive (<25MB)"
	@echo ""
	@echo "CLI: ast --help"

setup:
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install --upgrade pip
	$(VENV)/bin/pip install -r scripts/requirements.txt

run:
	@test -n "$(DOMAIN)" || (echo "Usage: make run DOMAIN=example.com [OUTDIR=reports]"; exit 1)
	$(PY) scripts/run_pipeline.py "$(DOMAIN)" --out "$(OUTDIR)" $(EXTRA_ARGS)

run-active:
	@test -n "$(DOMAIN)" || (echo "Usage: make run-active DOMAIN=example.com [OUTDIR=reports]"; exit 1)
	$(PY) scripts/run_pipeline.py "$(DOMAIN)" --out "$(OUTDIR)" --include-active $(EXTRA_ARGS)

run-quick:
	@test -n "$(DOMAIN)" || (echo "Usage: make run-quick DOMAIN=example.com [OUTDIR=reports]"; exit 1)
	$(PY) scripts/run_pipeline.py "$(DOMAIN)" --out "$(OUTDIR)" --skip wayback_urls.py $(EXTRA_ARGS)

run-no-pdf:
	@test -n "$(DOMAIN)" || (echo "Usage: make run-no-pdf DOMAIN=example.com [OUTDIR=reports]"; exit 1)
	$(PY) scripts/run_pipeline.py "$(DOMAIN)" --out "$(OUTDIR)" --no-pdf $(EXTRA_ARGS)

test:
	python3 -m unittest discover -s tests -v
	python3 -m compileall -q scripts

clean:
	rm -rf $(VENV)
	find . -type d -name __pycache__ -exec rm -rf {} +
	rm -f .coverage
	rm -rf htmlcov/
	rm -rf reports/

dist:
	@echo "[*] Creating distribution archive..."
	tar -czf /tmp/attack-surface-toolkit-dist.tar.gz --exclude='scripts/venv' --exclude='reports' --exclude='__pycache__' --exclude='.git' .
	@echo "[+] Distribution archive created: /tmp/attack-surface-toolkit-dist.tar.gz"
	@ls -lh /tmp/attack-surface-toolkit-dist.tar.gz
