# Testing guide

Three layers run on every change: backend integration tests, frontend unit tests and
browser end-to-end tests. Security scanners run alongside them.

## Commands

```bash
# Backend (from backend/)
.venv/bin/python -m pytest                      # 74 tests
.venv/bin/python -m pytest --cov=app --cov-report=term-missing
.venv/bin/python -m ruff check app tests
.venv/bin/python -m mypy
.venv/bin/python -m bandit -r app -q
.venv/bin/python -m pip-audit -r requirements.txt

# Against PostgreSQL instead of SQLite
TEST_DATABASE_URL=postgresql+psycopg://cra:pw@localhost:5432/cra_test .venv/bin/python -m pytest

# Frontend (from frontend/)
npm run lint
npm run typecheck
npm run test          # 30 Vitest tests
npm run test:e2e      # 4 Playwright specs (starts the web app, needs the API on :8000)
```

## Backend suite

| File | Tests | What it proves |
|---|---|---|
| `tests/test_auth_tenancy.py` | 8 | Registration, login, logout, session revocation, lockout after repeated failures, unknown-email handling, organisation isolation across products/SBOMs/vulnerabilities/evidence, role enforcement. |
| `tests/test_sbom.py` | 9 | CycloneDX JSON/XML, SPDX JSON, SPDX tag-value parsing, PURL normalisation, dependency edges, duplicate detection, malformed and oversized documents, XXE payloads, extension allow-list. |
| `tests/test_versioning.py` | 8 | Ecosystem-aware version comparison (PyPI, npm, Maven, Go, NuGet, RubyGems) including pre-release and range-boundary cases. |
| `tests/test_vulnerabilities.py` | 6 | Adapter behaviour through a real `httpx.MockTransport` stub, correlation, KEV/EPSS enrichment, assessment creation, source-failure reporting, offline cache use, AI-free operation. |
| `tests/test_workflows.py` | 9 | End-to-end product → SBOM → assessment → VEX → compliance → incident → report → evidence verification flows, including a check that every internal VEX status exports as a schema-valid CycloneDX analysis state. |
| `tests/test_security.py` | 13 | CSRF enforcement, CORS, security headers, upload validation, path traversal attempts, tenant boundary on every collection, auth rate limiting (401 then 429 with `Retry-After`), password hashing properties. |
| `tests/test_migrations.py` | 1 | Every Alembic migration applies to an empty database and produces the same schema as the SQLAlchemy metadata. |

Tests use a throw-away SQLite file created per session (`tests/conftest.py`) and a
temporary storage root. Nothing in the suite performs a network call.

## Frontend suite

| File | Coverage |
|---|---|
| `tests/unit/api.test.ts` | Fetch wrapper: error envelope parsing, CSRF header injection, 401 handling. |
| `tests/unit/components.test.tsx` | UI primitives, loading/empty/error states, confirmation dialog behaviour. |
| `tests/unit/utils.test.ts` | Date, relative-time, label and percentage formatting. |
| `tests/e2e/workflows.spec.ts` | Public landing page, login rejection, register → dashboard → product creation, sign-out and route protection. |

## Security scanning

| Tool | Command | Expected result |
|---|---|---|
| Ruff | `ruff check app tests` | clean |
| mypy | `mypy` | clean (49 modules) |
| Bandit | `bandit -r app -q` | no findings; the two `subprocess` calls carry `# nosec B603` because they use an argv list, `shell=False` and an allow-listed binary |
| pip-audit | `pip-audit -r requirements.txt` | no known vulnerabilities |

`OWASP ZAP` and `Semgrep` are not part of the automated pipeline. They can be run
manually against a local instance; see `docs/SECURITY.md`.

The same Playwright suite also passes against the containerised stack:
`docker compose up --build` then `E2E_BASE_URL=http://localhost:3000 npx playwright test`
(skips the managed dev server and tests the production Next.js image).

## Continuous integration

`.github/workflows/ci.yml` runs five jobs: backend tests on SQLite, backend tests on a
PostgreSQL 16 service (same suite, different dialect), security scans, frontend
lint/typecheck/unit/e2e with the API started in the job, and Docker image builds.

## Adding tests

* Prefer exercising real code paths. The only stub in the suite is the HTTP transport,
  because the public vulnerability APIs must not be called from CI.
* Every new endpoint needs a happy path, an authorisation failure and a tenant
  boundary case in `tests/test_security.py` or a dedicated file.
* Every parser change needs a malformed-input case.
