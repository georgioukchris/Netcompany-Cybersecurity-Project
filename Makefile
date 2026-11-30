# Developer shortcuts. Run from the repository root.
PY ?= python3

.PHONY: help setup env up down logs backup restore package test test-backend test-extension lint audit version

help:            ## List the targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/'

setup:           ## Install backend dev dependencies into the current Python environment
	$(PY) -m pip install -r backend/requirements-dev.txt

env:             ## Create .env from the example (never overwrites an existing one)
	@test -f .env && echo ".env already exists" || (cp .env.example .env && echo "Created .env: set strong secrets before 'make up'")

up:              ## Build and start the stack (db + backend)
	docker compose up -d --build

down:            ## Stop the stack (data volume is kept)
	docker compose down

logs:            ## Follow backend logs
	docker compose logs -f backend

backup:          ## Database backup into backups/ (pg_dump custom format; the stack must be running)
	@mkdir -p backups
	@f=backups/nexguard-$$(date +%Y%m%d-%H%M%S).dump; \
	docker compose exec -T db sh -c 'pg_dump -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" -Fc' > $$f \
	  && test -s $$f && chmod 600 $$f && echo "Backup: $$f" || (rm -f $$f; echo "Backup FAILED"; exit 1)

restore:         ## Restore a backup (replaces current data): make restore FILE=backups/x.dump CONFIRM=yes
	@test -n "$(FILE)" -a -f "$(FILE)" || (echo "usage: make restore FILE=backups/<name>.dump CONFIRM=yes" && exit 1)
	@test "$(CONFIRM)" = "yes" || (echo "This REPLACES the current database. Re-run with CONFIRM=yes." && exit 1)
	docker compose exec -T db sh -c 'pg_restore -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" --clean --if-exists --no-owner --single-transaction' < "$(FILE)"
	docker compose restart backend

package:         ## Extension packages for store upload / signing: dist/nexguard-<browser>-<version>.zip
	$(PY) scripts/package_extension.py

test: test-backend test-extension  ## All tests

test-backend:    ## Backend tests (pytest)
	cd backend && $(PY) -m pytest -q tests

test-extension:  ## Browser-extension tests (node --test)
	node --test browser-extension/tests/background.test.js

lint:            ## Static checks (same as CI: bandit; ruff if installed)
	cd backend && $(PY) -m bandit -q -r . -x ./tests -ll
	@command -v ruff >/dev/null && ruff check --select F,E9 backend || echo "ruff not installed: skipped"

audit:           ## Dependency vulnerabilities (same as CI)
	$(PY) -m pip_audit -r backend/requirements.txt --strict

version:         ## Set the release version everywhere: make version VERSION=2.3.0
	@test -n "$(VERSION)" || (echo "usage: make version VERSION=x.y.z" && exit 1)
	$(PY) scripts/set_version.py $(VERSION)
