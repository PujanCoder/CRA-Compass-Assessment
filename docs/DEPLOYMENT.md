# Deployment guide

## Options

| Path | When to use | Verified |
|---|---|---|
| Local, no Docker | Development on Windows 11 or Linux | Yes — full suite plus browser tests |
| Docker Compose (API + web + PostgreSQL + Redis) | Single-host deployments | Yes — full stack started, API exercised and the browser suite run against the containerised web app |
| Manual production (uvicorn + gunicorn workers + reverse proxy) | Existing infrastructure | Configuration documented, not executed in this environment |

## Local, no Docker

```bash
scripts/setup.sh      # or: pwsh -File scripts/setup.ps1
scripts/dev.sh        # or: pwsh -File scripts/dev.ps1
```

API on <http://127.0.0.1:8000>, web app on <http://localhost:3000>. The database is
`backend/cra_compass.db` (SQLite) unless `DATABASE_URL` points at PostgreSQL.

## Docker Compose

```bash
cp .env.example .env
# set SECRET_KEY (required), and COOKIE_SECURE=true behind HTTPS
docker compose up --build
```

| Service | Port | Notes |
|---|---|---|
| `web` | 3000 | Next.js production build, proxies `/api/*` to `api:8000` |
| `api` | 8000 | Applies `alembic upgrade head` on start, then serves uvicorn. Defaults to `ENVIRONMENT=development` so the plain-HTTP localhost stack works; set `ENVIRONMENT=production` (plus `COOKIE_SECURE=true` behind TLS) for a real deployment. |
| `db` | internal | PostgreSQL 16, data in the `db_data` volume |
| `redis` | internal | Optional broker for background work; the app runs in-process without it |

Health checks: `api` uses `GET /health`, `db` uses `pg_isready`, `redis` uses `PING`.

## Production checklist

1. **Secrets** — `SECRET_KEY` must be a long random value; the app refuses to start in
   production otherwise. Generate with `python -c "import secrets;print(secrets.token_urlsafe(48))"`.
2. **Database** — PostgreSQL with `postgresql+psycopg://...`; SQLite is rejected in
   production. Run `alembic upgrade head` as part of the release (the container entrypoint
   does this).
3. **TLS** — terminate HTTPS at a reverse proxy (Caddy, nginx, Traefik) and set
   `COOKIE_SECURE=true`. Session cookies are `HttpOnly` and `SameSite=Lax`.
4. **CORS** — set `CORS_ORIGINS` to the exact front-end origin(s).
5. **Storage** — mount a persistent volume for `STORAGE_DIR`; evidence objects and
   uploaded SBOMs live there and are referenced by SHA-256 in the database.
6. **Rate limiting** — in-process by default. With multiple API replicas, put a shared
   limiter at the proxy or accept per-replica limits.
7. **Backups** — schedule `python scripts/backup.py --output /backups` (SQLite copy or
   `pg_dump` plus a tarball of the storage directory). Test restores with
   `scripts/restore.py`.
8. **Logging** — structured JSON to stdout; ship it with the platform's log collector.
   Request ids (`X-Request-Id`) are echoed and logged.

## Reverse proxy example (nginx)

```nginx
server {
    listen 443 ssl http2;
    server_name compass.example.com;

    location /api/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

The API honours `X-Forwarded-*` (uvicorn `--proxy-headers`) for client IPs used by the
rate limiter and audit log.

## Migrations and upgrades

```bash
cd backend
alembic upgrade head      # forward
alembic downgrade -1      # one step back (baseline supports full downgrade)
```

Take a backup before upgrading. The baseline migration is the only revision today;
future revisions are additive.

## Operations

| Task | Command |
|---|---|
| Health probe | `curl -fsS http://127.0.0.1:8000/health` |
| Liveness of the web app | `curl -fsS http://127.0.0.1:3000/` |
| Tool availability | `curl -b cookies.txt http://127.0.0.1:8000/api/v1/system/tools` |
| Force offline mode | `OFFLINE_MODE=true` (intelligence is served from cache, staleness is reported) |
| Rotate the session secret | change `SECRET_KEY` and restart; all sessions are invalidated |

## Resource sizing

| Component | Minimum | Comfortable |
|---|---|---|
| API | 1 vCPU, 512 MB | 2 vCPU, 2 GB |
| PostgreSQL | 1 vCPU, 1 GB | 2 vCPU, 4 GB |
| Web | 512 MB | 1 GB |

SBOM generation spawns Syft/cdxgen as child processes. `TOOL_TIMEOUT_SECONDS` (default
300) bounds each run and `MAX_SBOM_COMPONENTS` bounds ingestion; both are configurable.

## Known deployment limitations

* Background jobs run in-process; there is no Celery worker image in this build. Redis is
  provisioned in Compose for future use but is not required.
* Email delivery is optional and off by default; in-app notifications cover the same
  events.
* The web image is built in CI but was not exercised end-to-end in this environment;
  the same build was verified locally through `npm run build` and Playwright.
