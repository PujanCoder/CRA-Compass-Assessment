# AGENTS.md

Repository knowledge for CRA Compass. Read this before changing code.

## Layout

- `backend/` — FastAPI app (`app/`), Alembic migrations (`alembic/versions`), pytest suite (`tests/`).
- `frontend/` — Next.js App Router app (`src/app`), components (`src/components`), Vitest unit tests (`tests/unit`), Playwright (`tests/e2e`).
- `docs/` — architecture, API, schema, testing, security, limitations.
- `scripts/` — dev helpers (smoke checks, backup).

## Commands

```bash
# backend (from backend/)
.venv/bin/python -m pytest -q                       # full suite, ~30 s
.venv/bin/python -m pytest -q tests/test_intelligence.py
.venv/bin/python -m alembic upgrade head
.venv/bin/python -m ruff check app tests && .venv/bin/python -m mypy app
.venv/bin/python -m uvicorn app.main:app --port 8000

# frontend (from frontend/)
npm run lint && npx tsc --noEmit
npm run test -- --run
npx next build && BACKEND_URL=http://127.0.0.1:12001 npx next start -p 12000
E2E_BASE_URL=http://127.0.0.1:12000 npx playwright test   # needs both servers up
#   the suite registers users, so start uvicorn with AUTH_RATE_LIMIT_REQUESTS=400
#   (default 20/min/IP) or repeated runs fail with 429 on /auth/register
```

## Environment facts (this workspace)

- Backend runs on **port 12001** in this container (proxied as `work-1` host), not 8000.
- Frontend production build runs on **port 12000**; `next start` fails with `EADDRINUSE` if an
  older `next-server` process is still alive — kill the specific PID first (`ps aux | grep next-server`).
- Frontend proxies `/api/*` to `BACKEND_URL`, read per request, so set `BACKEND_URL=http://127.0.0.1:12001`
  when starting `next start`.
- `next build` and `next dev` share `.next/`, so running a production build while the dev
  server is up leaves the dev server serving blank pages. Restart `next dev` afterwards.
- Demo tenant: `demo.analyst@example.com`, organisation "Northwind Devices".
- OpenAPI is served at `/api/openapi.json` (not `/openapi.json`).

## Conventions and gotchas

- Every model row carries `organisation_id`; every query filters on it. New endpoints must add a
  cross-tenant test in `tests/test_security.py` or `tests/test_intelligence.py`.
- `SBOM.scanned_at` marks a document that has been through correlation. Any feature that compares
  SBOMs or reports "resolved findings" must check it; an unscanned document is *not comparable*.
- Risk `counts.critical` / `counts.high` are **risk bands**, not CVSS severities.
- Re-uploading an SBOM repeats the same packages, so anything counted per finding must dedupe by
  `vulnerability_id` (dashboard) or by package identity (assessments). `upsert_auto_assessment`
  keys on purl/name+version, not `component_id`, and drops stale auto duplicates.
- Request models inherit `BlankStringsToNone` (`app/schemas/api.py`) so an untouched HTML input
  (`""`) is stored as `NULL` instead of failing email validation or writing empty strings.
- Migrations: one revision per change, `alembic revision -m "..."`; `tests/test_migrations.py`
  compares the migrated schema with the metadata, so update both together.
- Do not call public vulnerability APIs from tests; use `httpx.MockTransport` stubs.
- `AI`/LLM is never required: the assistant is deterministic and rule-based.
- CRA regulatory citations must be checked against the Official Journal text on EUR-Lex before
  they are written into code, docs or UI copy. The SBOM obligation is Annex I, Part II(1) — not
  Article 13(23). Article 32 routes: (1) internal control/type/full QA for the default case,
  (2) class I without (full) harmonised standards, (3) class II, (4) Annex IV, (5) FOSS with
  public Article 31 documentation. `docs/CRA_APPLICABILITY_METHOD.md` lists every rule.
- `product_cra_profiles` is append-only per product: insert `version + 1`, clear `is_current` on
  the previous row in the same transaction. A `pending` profile is not a decision; the release
  gate reports it as a warning, never as a pass.
- `release_assessments.checks` stores the evaluated checks, so a later policy change must not
  rewrite an existing decision (`test_stored_checks_are_not_rewritten_by_a_later_policy_change`).
- `TableSkeleton` renders `<tr>` rows: put it inside `<TableBody>`, never directly in
  `CardContent`, or React reports a hydration error (`<tr>` cannot be a child of `<div>`).

## Verification checklist before claiming done

1. `pytest -q` all green.
2. `npm run lint`, `npx tsc --noEmit`, `npm run test -- --run`, `next build` all green.
3. Restart the API and the web server, log in, and exercise the changed screen in a browser.
4. Update `docs/` and this file when behaviour or endpoints change.
