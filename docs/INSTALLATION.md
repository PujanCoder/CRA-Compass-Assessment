# Installation

Three supported paths: local without Docker (default), Docker Compose, and
production (see [DEPLOYMENT.md](DEPLOYMENT.md)).

## Prerequisites

| Component | Version | Notes |
|---|---|---|
| Python | 3.12 or newer | 3.13 tested |
| Node.js | 20 or newer | 22 tested |
| npm | 10 or newer | ships with Node |
| PostgreSQL | 14+ | production only; SQLite is the dev default |
| Docker Desktop | optional | only for the container path |
| syft / cdxgen | optional | only for SBOM generation |

Optional external tools:

```powershell
# Windows (PowerShell) — optional SBOM generators
winget install anchore.syft
npm install -g @cyclonedx/cdxgen
```

```bash
# Linux / macOS
brew install syft
npm install -g @cyclonedx/cdxgen
```

CRA Compass detects these binaries at request time and returns a clear
"tool not installed" response instead of failing an upload.

## Path A — Windows 11, no Docker

```powershell
git clone <repository> cra-compass
cd cra-compass

# Backend
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item ..\.env.example .env      # optional; defaults work
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

```powershell
# Frontend, second PowerShell window
cd cra-compass\frontend
npm install
$env:BACKEND_URL = "http://127.0.0.1:8000"
npm run dev
```

Open <http://localhost:3000>.

If PowerShell blocks the activation script:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Path B — Linux / macOS, no Docker

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

```bash
cd frontend
npm install
BACKEND_URL=http://127.0.0.1:8000 npm run dev
```

## Path C — Docker Compose

```bash
cp .env.example .env
# set SECRET_KEY at minimum
docker compose up --build
```

Services: `db` (PostgreSQL 16), `redis` (optional broker), `api` (8000),
`web` (3000). Migrations run automatically on API start.

## Configuration

All settings are environment variables read by `app/core/config.py`; see
`.env.example` for the full list. Settings are read from `backend/.env` or the
repository-root `.env`.

Minimum production changes:

| Variable | Why |
|---|---|
| `SECRET_KEY` | Signs CSRF tokens and session material; generate 48+ random bytes |
| `ENVIRONMENT=production` | Disables auto `create_all`, enables strict checks |
| `DATABASE_URL` | Point at PostgreSQL |
| `COOKIE_SECURE=true` | Required behind HTTPS |
| `CORS_ORIGINS` | Restrict to your real frontend origin |

## First run

1. Open <http://localhost:3000/register>.
2. Register: this creates the user and their organisation with the
   `org_admin` role.
3. The dashboard offers **Seed demo data**, which creates a clearly labelled
   demo tenant (one product, one CycloneDX SBOM, sample vulnerabilities,
   assessments, an incident and report draft). Demo rows are marked `demo` in
   their metadata so they can be identified.

## Verifying the installation

```bash
curl http://127.0.0.1:8000/health
# {"status":"ok","database":"ok","offline_mode":false,"ai_enabled":false,...}

cd backend && pytest -q          # 72 tests
cd frontend && npm run test      # 30 unit tests
```

## Offline installation

Set `OFFLINE_MODE=true`. The application then:

- serves vulnerability data only from `vulnerability_cache` and existing rows;
- marks stale data with its retrieval timestamp instead of inventing values;
- disables SBOM generation that would require a network (container images);
- keeps every other workflow, including assessments, VEX, evidence, compliance
  and Article 14, fully functional.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `403 CSRF token missing` | Calling the API with cookies but without `X-CSRF-Token` | Use the frontend, or send the `cra_csrf` cookie value in the header |
| `401` immediately after login | Cookie blocked (cross-site without `SameSite`) | Access the UI through the Next.js origin, not the API origin |
| `429` on login | Auth rate limit | Wait for the window, or raise `AUTH_RATE_LIMIT_REQUESTS` |
| SBOM upload rejected | Extension/size/format | Check `MAX_UPLOAD_MB`, use `.json`/`.xml`/`.spdx` |
| "syft not installed" | Binary missing | Install syft, or set `SYFT_BINARY` to its absolute path |
| Vulnerability sync returns `source_unavailable` | No network or source outage | Set `OFFLINE_MODE=true` and work from cache |
