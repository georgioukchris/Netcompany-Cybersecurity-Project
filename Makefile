# Developer shortcuts. Run from the repository root.
PY ?= python3

.PHONY: help setup env up down logs admin-password backup backup-secrets restore package test test-backend test-extension lint audit version extension

help:            ## List the targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/'

setup:           ## Install backend dev dependencies into the current Python environment
	$(PY) -m pip install -r backend/requirements-dev.txt

env:             ## Optional: write all secrets into .env (never changes an existing value); not needed for `up`
	@$(PY) scripts/init_env.py

up:              ## Build and start the stack (secrets bootstrap + db + migrate + backend); no .env needed
	docker compose up -d --build

admin-password:  ## Development: the generated password of admin@nexguard.local
	@docker compose exec backend cat /run/nexguard-secrets/admin_password && echo

down:            ## Stop the stack (data volume is kept)
	docker compose down

logs:            ## Follow backend logs
	docker compose logs -f backend

backup:          ## Encrypted database backup into backups/ (needs BACKUP_PASSPHRASE in the environment)
	@test -n "$$BACKUP_PASSPHRASE" || (echo 'Set BACKUP_PASSPHRASE first (e.g. read -rs BACKUP_PASSPHRASE && export BACKUP_PASSPHRASE)' && exit 1)
	@mkdir -p backups
	@f=backups/nexguard-$$(date +%Y%m%d-%H%M%S).dump.enc; umask 077; \
	docker compose exec -T db sh -c 'pg_dump -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" -Fc --no-unlogged-table-data' \
	  | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass env:BACKUP_PASSPHRASE -out $$f \
	  && test -s $$f && openssl dgst -sha256 -r $$f | cut -d' ' -f1 > $$f.sha256 \
	  && echo "Backup: $$f (+ .sha256)" || (rm -f $$f $$f.sha256; echo "Backup FAILED"; exit 1)

backup-secrets:  ## Encrypted copy of the generated secrets volume into backups/ (needs BACKUP_PASSPHRASE)
	@test -n "$$BACKUP_PASSPHRASE" || (echo 'Set BACKUP_PASSPHRASE first' && exit 1)
	@mkdir -p backups
	@f=backups/nexguard-secrets-$$(date +%Y%m%d-%H%M%S).tar.enc; umask 077; \
	docker compose run --rm --no-deps --cap-add DAC_READ_SEARCH --entrypoint sh bootstrap -c 'tar -C /run/nexguard-secrets -cf - .' \
	  | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass env:BACKUP_PASSPHRASE -out $$f \
	  && test -s $$f && echo "Secrets backup: $$f" || (rm -f $$f; echo "Secrets backup FAILED"; exit 1)

restore:         ## Restore an encrypted backup (REPLACES current data): make restore FILE=backups/x.dump.enc CONFIRM=yes
	@test -n "$(FILE)" -a -f "$(FILE)" || (echo "usage: make restore FILE=backups/<name>.dump.enc CONFIRM=yes" && exit 1)
	@test "$(CONFIRM)" = "yes" || (echo "This REPLACES the current database. Re-run with CONFIRM=yes." && exit 1)
	@test -n "$$BACKUP_PASSPHRASE" || (echo "Set BACKUP_PASSPHRASE (the one used for the backup)" && exit 1)
	@if [ -f "$(FILE).sha256" ]; then \
	  test "$$(openssl dgst -sha256 -r "$(FILE)" | cut -d' ' -f1)" = "$$(cut -d' ' -f1 "$(FILE).sha256")" \
	    && echo "Checksum OK" || (echo "Checksum MISMATCH: the backup file was changed or damaged" && exit 1); fi
	openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:BACKUP_PASSPHRASE -in "$(FILE)" \
	  | docker compose exec -T db sh -c 'pg_restore -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" --clean --if-exists --no-owner --single-transaction'
	docker compose run --rm migrate
	docker compose restart backend

package:         ## Extension packages for signing / stores (dist/). Company server built in: make package SERVER=https://…
	$(PY) scripts/package_extension.py $(if $(SERVER),--server $(SERVER))

extension:       ## Unpacked extension builds for development: browser-extension/build/{chrome,firefox}
	$(PY) scripts/package_extension.py --unpacked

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
