#!/bin/sh
# Applies database/migrations/NNNN_name.sql in order, each once, in its own transaction, and records it
# with the SHA-256 of the file. An applied migration whose file has changed stops the run (never edit an
# applied migration: add a new one). Used by the docker-compose `migrate` service and by CI.
# backend/core/database.py `migrate()` does the same for DB_MIGRATE=true (same table, same checksums).
#   PGHOST=... PGUSER=<owner> PGDATABASE=... sh database/migrate.sh [migrations-dir]
set -eu
export PGOPTIONS="${PGOPTIONS:-} -c client_min_messages=warning"     # no "already exists, skipping" noise
DIR="${1:-$(dirname "$0")/migrations}"
psql -v ON_ERROR_STOP=1 -q -c "CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INT          PRIMARY KEY,
    name       VARCHAR(80)  NOT NULL,
    checksum   CHAR(64)     NOT NULL,
    applied_at TIMESTAMPTZ  NOT NULL DEFAULT NOW())"
for file in "$DIR"/[0-9][0-9][0-9][0-9]_*.sql; do
    base=$(basename "$file" .sql)
    case "$base" in *[!a-z0-9_]*) echo "migrate: bad file name $base (use NNNN_lower_snake.sql)" >&2; exit 1;; esac
    version=$(echo "$base" | cut -c1-4 | sed 's/^0*//')
    name=${base#????_}
    sum=$(sha256sum "$file" | cut -d' ' -f1)
    applied=$(psql -Atq -v ON_ERROR_STOP=1 -c "SELECT checksum FROM schema_migrations WHERE version = $version")
    if [ -n "$applied" ]; then
        if [ "$applied" != "$sum" ]; then
            echo "migrate: $base was changed after it was applied (checksum differs); add a new migration instead" >&2
            exit 1
        fi
        continue
    fi
    psql -v ON_ERROR_STOP=1 -q -1 -f "$file" \
         -c "INSERT INTO schema_migrations (version, name, checksum) VALUES ($version, '$name', '$sum')"
    echo "migrate: applied $base"
done
echo "migrate: schema at version $(psql -Atq -c 'SELECT MAX(version) FROM schema_migrations')"
