# Development guide

## Toolchain

| Tool | Version used | Notes |
|---|---|---|
| Python | 3.12+ (verified on 3.12 and 3.13) | Backend runtime |
| Node.js | 22 LTS+ (verified on 24) | Next.js frontend |
| SQLite | bundled with Python | Default development database |
| PostgreSQL | 16 | Production database; optional locally |
| Docker | 29 (optional) | Only needed for the containerised stack |

## Repository layout

```
backend/            FastAPI application
  app/api/v1/       Versioned routers (auth, products, sboms, vulnerabilities, ...)
  app/core/         Settings, errors, logging, security helpers
  app/models/       SQLAlchemy models (28 tables)
  app/schemas/      Pydantic request/response models
  app/services/     Domain services (SBOM parsing/ingestion, intelligence adapters, ...)
  alembic/          Migrations (baseline: initial schema)
  tests/            pytest suite
frontend/           Next.js App Router application
  app/              Pages (public and authenticated)
  components/       UI primitives and feature components
  lib/              API client, formatting helpers
  tests/e2e/        Playwright specs
docs/               Architecture, schema, installation, security, testing, deployment
scripts/            Setup, dev launcher, backup and restore
```

## First run

```bash
# POSIX
scripts/setup.sh && scripts/dev.sh
```

```powershell
# Windows 11
pwsh -File scripts/setup.ps1
pwsh -File scripts/dev.ps1
```

Manual equivalent:

```bash
cd backend
python -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt   # .venv\Scripts\pip on Windows
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --reload --port 8000
```

```bash
cd frontend
npm install
npm run dev
```

* API: <http://127.0.0.1:8000/api/docs>
* Web app: <http://localhost:3000>
* Health: <http://127.0.0.1:8000/health>

## Configuration

Settings are read from environment variables or a `.env` file (repository root or
`backend/`) — see `.env.example`. Notable switches:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | `sqlite:///./cra_compass.db` (default) or `postgresql+psycopg://...` |
| `OFFLINE_MODE` | Serve intelligence from cache only, never touch the network |
| `OLLAMA_ENABLED` | Optional local LLM helper; core features never require it |
| `EMAIL_ENABLED` | Optional SMTP notifications; in-app notifications always work |
| `COOKIE_SECURE` | Must be `true` when running behind HTTPS in production |

`ENVIRONMENT=production` enables startup validation: the app refuses to boot with a
short `SECRET_KEY`, a SQLite database or `COOKIE_SECURE=false`.

## Database workflow

```bash
cd backend
alembic current                 # applied revision
alembic upgrade head            # apply migrations
alembic revision --autogenerate -m "describe change"
```

The baseline migration and the model metadata are kept in sync by
`tests/test_migrations.py`, which applies every migration to a scratch database and
compares the resulting schema with `Base.metadata`.

## Working on vulnerability intelligence

Adapters live in `app/services/vuln_sources.py` and share `app/services/http_client.py`,
which provides timeouts, retries, rate limiting, cache persistence and source status.
When you add a source, extend `SourceStatus` reporting so the UI can show whether a
source was available, cached or stale.

Tests never call the network: `tests/test_vulnerabilities.py` installs an
`httpx.MockTransport` at the transport layer so the real adapter, normalisation,
correlation and assessment code still executes.

## Working on the frontend

* The browser talks to the Next.js server, which proxies `/api/*` to `BACKEND_URL`
  (default `http://127.0.0.1:8000`). This keeps cookies first-party in development.
* Server components fetch with the cookie forwarded; client components use TanStack Query.
* `npm run lint`, `npm run typecheck`, `npm run test` (Vitest) and `npm run test:e2e`
  (Playwright, needs the API running) are the four gates.

## Common tasks

| Task | Command |
|---|---|
| Apply a migration | `cd backend && .venv/bin/alembic upgrade head` |
| Reset the development database | `rm backend/cra_compass.db && cd backend && .venv/bin/alembic upgrade head` |
| Back up database + evidence | `python scripts/backup.py --output backups` |
| Restore a backup | `python scripts/restore.py backups/<file>.db --storage-archive backups/<file>-storage.tar.gz` |
| Check installed SBOM tools | `curl http://127.0.0.1:8000/api/v1/system/tools` |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `RuntimeError: Insecure production configuration` | `ENVIRONMENT=production` with a weak secret, SQLite URL or `COOKIE_SECURE=false`; fix the `.env` values. |
| `401 unauthenticated` on a mutating request | Missing `X-CSRF-Token` header; copy the `cra_csrf` cookie value. |
| `429 rate_limited` | The limiter counts per IP; wait for `Retry-After` or raise `RATE_LIMIT_REQUESTS`. |
| SBOM generation says the tool is missing | Install Syft or cdxgen; `/api/v1/system/tools` reports what the server can see. |
| Vulnerability sync reports a source as unavailable | The public API is unreachable or rate-limited; results fall back to cache and the run is marked stale. |
| Playwright fails to start | Port 3000 already in use, or the API is not running on 8000. |
