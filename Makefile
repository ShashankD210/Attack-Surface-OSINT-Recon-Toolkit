.PHONY: help setup run run-active run-quick run-no-pdf clean test dist history export-defectdojo docker-build docker-run
VENV := scripts/venv
PY := $(VENV)/bin/python
SHELL := /bin/bash
OUTDIR ?= reports
help:
	@echo "make setup | run DOMAIN=example.com | run-active DOMAIN=example.com | history | test | docker-build"
setup:
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install --upgrade pip
	$(VENV)/bin/pip install -r scripts/requirements.txt
run:
	@test -n "$(DOMAIN)" || (echo "Usage: make run DOMAIN=example.com"; exit 1)
	$(PY) scripts/run_pipeline.py "$(DOMAIN)" --out "$(OUTDIR)" $(EXTRA_ARGS)
run-active:
	@test -n "$(DOMAIN)" || (echo "Usage: make run-active DOMAIN=example.com"; exit 1)
	$(PY) scripts/run_pipeline.py "$(DOMAIN)" --out "$(OUTDIR)" --include-active $(EXTRA_ARGS)
run-quick:
	$(PY) scripts/run_pipeline.py "$(DOMAIN)" --out "$(OUTDIR)" --skip wayback_urls.py $(EXTRA_ARGS)
run-no-pdf:
	$(PY) scripts/run_pipeline.py "$(DOMAIN)" --out "$(OUTDIR)" --no-pdf $(EXTRA_ARGS)
history:
	$(PY) scripts/platform_core.py history --limit 50
export-defectdojo:
	$(PY) scripts/platform_core.py export-defectdojo "$(OUTDIR)/reports/inventory.json" --out "$(OUTDIR)/reports/defectdojo-findings.json"
docker-build:
	docker compose build
docker-run:
	docker compose run --rm scanner "$(DOMAIN)" --out /app/reports
test:
	python3 -m unittest discover -s tests -v
	python3 -m compileall -q scripts tests
clean:
	rm -rf $(VENV) reports/ htmlcov/
	find . -type d -name __pycache__ -exec rm -rf {} +
dist:
	tar -czf /tmp/attack-surface-toolkit-dist.tar.gz --exclude='scripts/venv' --exclude='reports' --exclude='__pycache__' --exclude='.git' --exclude='.env' .
