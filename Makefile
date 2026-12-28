.PHONY: help setup run run-active run-quick run-no-pdf clean test dist history export-defectdojo docker-build docker-run web web-user scheduler scheduler-tenant work-items retention tickets postgres-migrate postgres-retention offsite-backup external-preflight sqlite-export sqlite-import
VENV := scripts/venv
PY := $(VENV)/bin/python
SHELL := /bin/bash
OUTDIR ?= reports
help:
	@echo "make setup | run DOMAIN=example.com | run-active DOMAIN=example.com | history | work-items | web | scheduler | test"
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
work-items:
	$(PY) -c "from scripts.platform_services import list_work_items; [print(x) for x in list_work_items()]"

tickets:
	@test -n "$(PROVIDER)" || (echo "Usage: make tickets PROVIDER=jira|servicenow [APPLY=1]"; exit 1)
	$(PY) scripts/ticket_integrations.py "$(PROVIDER)" $(if $(filter 1,$(APPLY)),--apply,)
retention:
	$(PY) scripts/retention.py

postgres-retention:
	@test -n "$(ORG_ID)" -a -n "$(USER_ID)" -a -n "$(SESSION_EPOCH)" || (echo "Usage: make postgres-retention ORG_ID=... USER_ID=... SESSION_EPOCH=... [APPLY=1]"; exit 1)
	$(PY) -m scripts.postgres_retention --organization-id "$(ORG_ID)" --user-id "$(USER_ID)" --session-epoch "$(SESSION_EPOCH)" $(if $(filter 1,$(APPLY)),--apply,) $(ARGS)

offsite-backup:
	@test -n "$(BACKUP)" || (echo "Usage: make offsite-backup BACKUP=/path/to/archive.dump.age"; exit 1)
	$(PY) -m scripts.postgres_offsite_backup upload --backup "$(BACKUP)"

external-preflight:
	$(PY) -m scripts.external_service_preflight --provider "$(or $(PROVIDER),all)" --confirm-sandbox $(if $(filter 1,$(SEND_TEST_EMAIL)),--send-test-email --recipient "$(RECIPIENT)",)

postgres-migrate:
	@test -n "$(AST_DATABASE_URL)" || (echo "Set AST_DATABASE_URL to a PostgreSQL migration DSN"; exit 1)
	AST_DATABASE_URL="$(AST_DATABASE_URL)" $(PY) -m scripts.postgres_store migrate

sqlite-export:
	$(PY) scripts/sqlite_migration.py --platform-db "$(or $(PLATFORM_DB),reports/platform.sqlite3)" --scan-db "$(or $(SCAN_DB),reports/scan-history.sqlite3)" --snapshot "$(or $(SNAPSHOT),reports/sqlite-migration-snapshot.json)"

sqlite-import:
	@test -n "$(AST_DATABASE_URL)" || (echo "Set AST_DATABASE_URL to a fresh migrated PostgreSQL database"; exit 1)
	AST_DATABASE_URL="$(AST_DATABASE_URL)" $(PY) scripts/sqlite_migration.py --snapshot "$(or $(SNAPSHOT),reports/sqlite-migration-snapshot.json)" --apply
web-user:
	@test -n "$(USERNAME)" || (echo "Usage: make web-user USERNAME=admin ROLE=admin"; exit 1)
	$(PY) scripts/web_platform.py create-user --username "$(USERNAME)" --role "$(or $(ROLE),viewer)"
web:
	$(PY) scripts/web_platform.py serve
scheduler:
	$(PY) scripts/scheduler.py --enable
export-defectdojo:
	$(PY) scripts/platform_core.py export-defectdojo "$(OUTDIR)/reports/inventory.json" --out "$(OUTDIR)/reports/defectdojo-findings.json"
docker-build:
	docker compose build
docker-run:
	docker compose run --rm scanner scripts/run_pipeline.py "$(DOMAIN)" --out /app/reports
test:
	python3 -m unittest discover -s tests -v
	python3 -m compileall -q scripts tests
clean:
	rm -rf $(VENV) reports/ htmlcov/
	find . -type d -name __pycache__ -exec rm -rf {} +
dist:
	tar -czf /tmp/attack-surface-toolkit-dist.tar.gz --exclude='scripts/venv' --exclude='reports' --exclude='__pycache__' --exclude='.git' --exclude='.env' .
