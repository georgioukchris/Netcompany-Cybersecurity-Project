# Operations

Settings, production, upgrades and day-to-day operation of a NexGuard installation. The quick start is in the
[README](../README.md).

## Settings and production

### Optional settings (`.env`)

Create `.env` only for what you want to change (`cp .env.example .env`, or `make env`, which also writes all
secrets into it). Values in `.env` take precedence over the generated files and are copied into them, so an
installation that already has a `.env` keeps its passwords and keys unchanged.

- `ADMIN_EMAIL` / `ADMIN_PASSWORD`: your own first administrator instead of `admin@nexguard.local` (12+ characters
  with upper case, lower case and a digit; common passwords are rejected). With `ADMIN_EMAIL` set, no admin
  password is generated.
- `GEMINI_API_KEY`: optional, only for the Secure AI Chat. Create **your own** at https://aistudio.google.com/apikey
  and keep it only in `.env`.
- `ADMIN_API_TOKEN` + `ADMIN_API_TOKEN_EXPIRES`: optional **read-only** token for scripts (`X-Admin-Token`, GET
  endpoints only, every use logged); it has no MFA, so it must expire within 90 days.
- `CONTACT_EMAIL` / `SECURITY_CONTACT`: the website's contact button and `/.well-known/security.txt`.

Everything else has a safe default and is explained in [`.env.example`](.env.example): HTTPS (`NEXGUARD_DOMAIN`,
`COOKIE_SECURE`, `PUBLIC_BASE_URL`, `ALLOWED_HOSTS`), SMTP for invitations and password reset, `ADMIN_MFA`,
`ADMIN_IDLE_MINUTES`, alerts (`ALERT_WEBHOOK_URL`, `ALERT_EMAILS`), SIEM (`SECURITY_LOG_SYSLOG`),
`UNAPPROVED_AI_MODE`, `DATA_RETENTION_DAYS`, `STATE_BACKEND` (shared state for several workers),
`LEDGER_CHECKPOINT_EVERY`, `METRICS_TOKEN` (Prometheus `/metrics`), `FORWARDED_ALLOW_IPS`, AI timeouts and models, pool sizes,
container limits.

The backend **refuses to start** with an empty, short (< 32 characters) or placeholder secret (including the
password inside `DATABASE_URL` and `DATA_ENCRYPTION_KEY`), with the database owner password visible to the API,
with removed legacy settings (`SHADOW_INGEST_TOKEN`, `DEMO_ALLOW_WEAK_PASSWORD`), with `DEBUG=true` on an HTTPS
deployment, with more than one worker process without `STATE_BACKEND=postgres`, with a malformed `SIGNING_KEY`, or with an unsafe `DATA_RETENTION_DAYS`, an invalid `ADMIN_MFA`,
a non-https `ALERT_WEBHOOK_URL` or an invalid `SECURITY_LOG_SYSLOG`. Never commit `.env` or share secrets in
screenshots or logs.

### Development vs production

`NEXGUARD_ENV=development` (the default) is what the command above gives you: strong generated secrets, port on
`127.0.0.1`, HTTP. It is never a *weak* configuration (no default passwords exist anywhere), but it is a local one.

For a real deployment set `NEXGUARD_ENV=production` in `.env`. Then:

- the `bootstrap` service **generates nothing**: `POSTGRES_PASSWORD`, `APP_DB_PASSWORD`, `DATA_ENCRYPTION_KEY` and
  `SIGNING_KEY` must be given explicitly (in `.env`, e.g. from `make env`, or as files placed in the secrets volume
  by your secret manager); a missing one stops the stack with a message naming it;
- no first-admin password is generated (set `ADMIN_EMAIL` / `ADMIN_PASSWORD`);
- the API refuses to start without `SIGNING_KEY`, without an `https://` `PUBLIC_BASE_URL`, with `DEBUG=true` or
  with `FILE_SCAN_ALLOW_UNLIMITED=true`.

Use the HTTPS profile (below) and keep the `.env` / secrets volume out of backups of the database.

**Upgrading an existing installation:** `docker compose up -d --build`. Your `.env` stays the source of truth (its
values are written into the secrets volume on every start), the `migrate` service applies new migrations, nothing is
deleted. If you start an old database volume **without** its `.env`, `migrate` stops with "cannot sign in to
PostgreSQL ... put the original POSTGRES_PASSWORD in .env" instead of generating a password that would not match.

## Operations

**Data retention.** Incidents (with their activity log), Shadow AI events, honeytoken hits, Safe Redirect records,
account activity and the security-policy audit older than `DATA_RETENTION_DAYS` (default 365) are deleted at
start-up and then daily. `0` keeps everything; values below 30 are refused. Users, extension installs,
honeytokens and the AI inventory are configuration and are not purged.

**Backups** (encrypted; `openssl` and `sha256sum` on the host):

```bash
read -rs BACKUP_PASSPHRASE && export BACKUP_PASSPHRASE       # not stored anywhere by NexGuard
make backup                                                    # backups/nexguard-<date>.dump.enc + .sha256
make restore FILE=backups/nexguard-<date>.dump.enc CONFIRM=yes # checks, decrypts, replaces the data
```

The dump is encrypted with AES-256 (PBKDF2, 600,000 rounds) before it touches the disk, has a checksum, and
`backups/` is git-ignored with owner-only files. It does not contain `DATA_ENCRYPTION_KEY`: keep that key and the
passphrase apart from the backups. A stolen backup then reveals neither the data nor the MFA secrets; a restore
without the key works, but users must set up MFA again.

**The secrets volume.** With the Docker-first start, the keys live in the `nexguard_secrets` volume (not in `.env`).
Keep a copy of it apart from the database backups, e.g. `make backup-secrets` (an encrypted tar with the same
passphrase). Losing it means: the old database volume cannot be opened by `migrate` (owner password), MFA must be
set up again (encryption key) and extensions must be enrolled again (signing key).

**Personal data (GDPR).** *Users → Δεδομένα* exports everything kept about a person as JSON (Art. 15 / 20); every
user can download their own from the account card. Deleting a user replaces their e-mail with an anonymous label
(`deleted-user:…`) in every table (Art. 17), so statistics stay but name nobody; the container logs rotate away
within days. Incidents store no prompts, files or values in the first place.

**Database accounts.** The API connects as `APP_DB_USER`, which can read and write rows and nothing else (no
schema changes, no roles, no server files or programs, no `TRUNCATE`); `migrate` and backups use the owner. The
CI checks both sides against a real PostgreSQL.

**Containers.** The backend runs with a memory / CPU / process limit (`BACKEND_MEM_LIMIT`, `BACKEND_CPUS`) and both
containers rotate their logs (5 × 10 MB). `docker compose ps` shows the backend *unhealthy* when PostgreSQL is
unreachable (`/health/ready`).

**HTTPS.** The bundled Caddy front gets and renews a certificate automatically: set `NEXGUARD_DOMAIN` (a DNS name
pointing at the host, ports 80/443 open) and the settings listed for it in `.env.example`, then
`docker compose --profile https up -d` (`deploy/Caddyfile`). With your own reverse proxy instead: set
`COOKIE_SECURE=true`, `PUBLIC_BASE_URL=https://…`, `ALLOWED_HOSTS` and `CORS_ORIGINS`, and
`FORWARDED_ALLOW_IPS` to the proxy's address. Without the last one every client appears as the
proxy: the login throttle (per account and IP) would then count all users as one IP. Never set `FORWARDED_ALLOW_IPS=*` on an exposed port. With HTTPS the server also sends HSTS
(`Strict-Transport-Security`, one year).

**Security events to a SIEM.** `SECURITY_LOG_SYSLOG=udp://host:514` (or `tcp://`) sends a copy of every security
event (sign-ins, blocks, MFA, exports, failed alerts…) as the same sanitised JSON line.

**Scaling.** Pending MFA sign-ins, Safe Redirect links, rate limits and the alert outbox live in the shared state
store. `docker-compose.yml` uses `STATE_BACKEND=postgres`, so several workers (`WEB_CONCURRENCY`) or several backend
containers behind a load balancer work without sticky sessions. With `STATE_BACKEND=memory` only one process is
allowed (`WEB_CONCURRENCY` > 1 is refused at start-up).

**Troubleshooting.**
- `docker compose logs migrate` shows `cannot sign in to PostgreSQL`: the database volume was created with a
  different `POSTGRES_PASSWORD` than the one now in `.env` / the secrets volume; put the old one in `.env`.
- `docker compose logs bootstrap` lists, by name only, which secret was generated, kept or taken from `.env`; with
  `NEXGUARD_ENV=production` it names every missing one.
- The backend log says the schema is missing: run `docker compose up migrate` (it runs before the backend anyway).
- Database problems answer `503` with a clear message; the backend log says what to fix.
- `make backup` / `make restore` need `openssl` on the host (Linux, macOS and Git Bash all have it).
- Open the dashboards through the backend (`http://localhost:8000/...`), not from files, and do not mix
  `localhost` with `127.0.0.1`. A request whose Host is not in `ALLOWED_HOSTS` is rejected.
