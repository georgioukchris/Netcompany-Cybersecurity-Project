-- Least privilege for the API (run by the `migrate` service as the database owner, after migrate.sh).
--   psql -v app_user=nexguard_app -v app_password=... -f app_role.sql
-- The API connects as this role: it can read and write rows, nothing else. It cannot create,
-- alter or drop tables, create roles or databases, run COPY ... PROGRAM / read server files,
-- or bypass row security. The owner (POSTGRES_USER) is used only for migrations and backups.
\set ON_ERROR_STOP on

SELECT format('CREATE ROLE %I LOGIN', :'app_user')
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'app_user') \gexec
SELECT format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS '
              'CONNECTION LIMIT 50 PASSWORD %L', :'app_user', :'app_password') \gexec

-- Nobody but the owner and the app role connects; nobody else creates objects in public.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I', current_database(), :'app_user') \gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'app_user') \gexec

-- Rows only (current and future tables / sequences created by the owner).
SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', :'app_user') \gexec
SELECT format('GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO %I', :'app_user') \gexec
SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I',
              :'app_user') \gexec
SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO %I',
              :'app_user') \gexec

-- The migration history is read-only for the API (it checks the version; only the owner migrates).
SELECT format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON schema_migrations FROM %I', :'app_user') \gexec

-- The audit ledger is append-only for the API: it can add entries, never change or remove them.
SELECT format('REVOKE UPDATE, DELETE, TRUNCATE ON audit_ledger, audit_checkpoints FROM %I', :'app_user') \gexec

-- Compliance evidence history is tamper-evident: versions are added, never changed (the retention purge
-- may still delete whole evidence items whose retention period has passed). Status / record histories too.
SELECT format('REVOKE UPDATE, TRUNCATE ON compliance_evidence_versions, compliance_status_history, '
              'compliance_record_events FROM %I', :'app_user') \gexec
