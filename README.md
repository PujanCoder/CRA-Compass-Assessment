# CRA Compass

**Product Security Intelligence and Regulatory Evidence Platform**

CRA Compass helps manufacturers of products with digital elements understand the
vulnerabilities inside their software, decide whether a scanner finding is
actually exploitable in their product, and keep traceable evidence they can use
when preparing documentation for Regulation (EU) 2024/2847 — the Cyber
Resilience Act (CRA).

It is a working application: FastAPI backend, PostgreSQL/SQLite persistence,
Next.js dashboard, public vulnerability intelligence adapters, SBOM ingestion and
generation, evidence integrity verification, CRA requirement mapping, and an
Article 14 incident reporting workflow with PDF export.

No paid API, subscription or LLM key is required. The product is fully
functional with no internet access, using cached intelligence.

---

## What it does

| Capability | Detail |
|---|---|
| SBOM ingestion | CycloneDX JSON/XML, SPDX JSON, SPDX tag-value. Defused XML, size limits, extension allow-list, depth limits, component/dependency normalisation, PURL normalisation. |
| SBOM generation | Syft (directories, container images) and cdxgen, invoked as isolated subprocesses with timeouts, only when the binary is present. |
| Vulnerability intelligence | OSV, NVD, CISA KEV and FIRST EPSS adapters with retries, rate limiting, timeouts, response validation, on-disk cache and source timestamps. |
| Correlation | Ecosystem-aware version range matching (not string comparison), deduplication, source provenance, KEV and EPSS enrichment. |
| Exploitability | Rule-based, evidence-backed assessments: Confirmed affected, Potentially affected, Not affected, Under investigation, Insufficient evidence, each with High/Medium/Low/Unknown confidence and explicit factors. |
| VEX | CycloneDX and CSAF-style statements, review workflow, schema-validated export. |
| Evidence | Append-only evidence records with SHA-256 digests, verification endpoint that detects post-hoc modification. |
| CRA compliance | 26 requirements mapped to Article 10, Article 13, Article 14 and Annex I/II, each with a EUR-Lex source URL and verification date. |
| Article 14 | Separate 24 h early-warning, 72 h notification and final-report clocks, timeline, draft generation, review/approval, PDF + JSON export, submission records. |
| Reporting | Organisation, product, vulnerability, incident, compliance and evidence dashboards computed from live queries. |
| Contextual risk | Explainable 0–100 prioritisation score per product (CVSS, EPSS, KEV, exposure, reachability, criticality, fix and mitigation state), with stored snapshots and a trend series. |
| Remediation | Tasks created from actionable findings, with recommended versions, status workflow, and version-based verification against the newest SBOM. |
| Attack surface | Entry points classified from component names and SBOM dependency paths, labelled as hypotheses rather than demonstrated attacks. |
| Reachability | Source-ZIP analysis for import and call-path evidence, recorded as evidence and used to raise assessment confidence; runtime reachability is never claimed. |
| SBOM comparison | Component, licence, dependency and finding diff between two documents, with an explicit "not comparable" result when either document has not been scanned. |
| Monitoring | Per-source availability and staleness, opt-in background sync cycle with a database job guard, durable security event feed (SSE with replay), and a deterministic record-grounded assistant. |
| CRA applicability | Declared-fact screening against Article 2, Annex III/IV classification and the Article 32 conformity route, with a citation, an outcome and an open question for every rule. Each screening is versioned and needs a named reviewer. |
| Release gate | Policy evaluation over SBOM presence, scan state, open critical/high/KEV findings, overdue remediation and CRA coverage. Blocked releases cannot be approved; every decision keeps the checks it was based on. |
| Notifications | In-app alerts for KEV matches, critical findings, deadlines, failed processing and review reminders. |

## Quick start (no Docker)

```bash
# Backend
cd backend
python -m venv .venv
.venv/Scripts/activate          # Windows PowerShell
# source .venv/bin/activate     # Linux / macOS
pip install -r requirements-dev.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# Frontend (second terminal)
cd frontend
npm install
BACKEND_URL=http://127.0.0.1:8000 npm run dev
```

Open <http://localhost:3000>, register an organisation, and use **Seed demo
data** on the dashboard to populate a labelled demo tenant.

API docs: <http://localhost:8000/api/docs> · OpenAPI: `/api/openapi.json` ·
Health: <http://localhost:8000/health>

## Quick start (Docker Compose)

```bash
cp .env.example .env
docker compose up --build
```

`http://localhost:3000` (UI), `http://localhost:8000` (API), PostgreSQL and
Redis in containers. See `docs/DEPLOYMENT.md`.

## Screenshots

Captured from the running application (`docs/screenshots`).

| | |
|---|---|
| ![Landing page](docs/screenshots/01-landing.png) | ![Security overview dashboard](docs/screenshots/02-dashboard.png) |
| Landing page — positioning and the no-API-key promise | Security overview — live figures from the tenant's own data |
| ![CRA compliance workspace](docs/screenshots/05-compliance.png) | ![Vulnerabilities](docs/screenshots/04-vulnerabilities.png) |
| CRA compliance — 26 requirements with EUR-Lex references | Vulnerability intelligence — KEV/EPSS enrichment and filters |
| ![Exploitability assessments](docs/screenshots/09-assessments.png) | ![Article 14 incidents](docs/screenshots/06-incidents.png) |
| Exploitability assessments — confidence, reachability and review state | Article 14 incidents — 24 h / 72 h / final reporting clocks |
| ![CRA applicability screening](docs/screenshots/12-cra-applicability.png) | ![Release gate](docs/screenshots/13-release-gate.png) |
| CRA applicability — the reading, its citations and the reviewer decision | Release gate — every decision with the checks it was based on |
| ![Reporting centre](docs/screenshots/11-reports.png) | ![Evidence vault](docs/screenshots/07-evidence.png) |
| Reporting centre — drafts, approvals and PDF/JSON export | Evidence vault — SHA-256 integrity verification per record |

## Verification status

| Gate | Command | Result |
|---|---|---|
| Backend tests (SQLite) | `cd backend && .venv/bin/python -m pytest` | 142 passed |
| Backend tests (PostgreSQL 16) † | `TEST_DATABASE_URL=postgresql+psycopg://... pytest` | passed |
| Lint | `ruff check app tests` | clean |
| Types | `mypy app` | clean, 65 modules |
| Security scan | `bandit -r app -q` | no findings |
| Dependency audit | `pip-audit -r requirements.txt` | no known vulnerabilities |
| Frontend unit tests | `npm run test` | 37 passed |
| Frontend lint / types / build | `npm run lint && npm run typecheck && npm run build` | clean |
| Browser tests † | `npm run test:e2e` | 4 passed |
| Docker Compose stack † | `docker compose up --build` | web + API + PostgreSQL healthy; registration, CSRF, demo seed and every read endpoint 200 |
| Browser tests against containers † | `E2E_BASE_URL=http://localhost:3000 npx playwright test` | 4 passed against the production Next.js image |
| Live analyst workflow † | Compose stack, fresh PostgreSQL, through the Next.js proxy | 53 findings from 4 components, VEX + CSAF valid, PDF/JSON exports, cross-tenant probes all 404 |
| Migrations | `alembic upgrade head` then schema diff against models | in sync |

Verified in this environment: SQLite persistence and restart persistence, offline
operation from cache, AI-free operation, tenant isolation, evidence integrity detection,
VEX export, Article 14 deadlines and PDF export, the CRA applicability screening with its
citations and reviewer decision, and the release gate decision and approval path, each
exercised through the API and in the browser.

† Verified in an earlier environment that had PostgreSQL 16 and Docker. This workspace has
neither service, so those rows were not re-run here.

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Modules, data flow, threat model |
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Windows 11, Linux, Docker, offline |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Layout, conventions, migrations, debugging |
| [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) | Every endpoint, auth, errors |
| [docs/DATABASE_SCHEMA.md](docs/DATABASE_SCHEMA.md) | 35 tables, constraints, indexes |
| [docs/CRA_APPLICABILITY_METHOD.md](docs/CRA_APPLICABILITY_METHOD.md) | Applicability rules, annex classification, conformity routes and the release gate, with citations and limitations |
| [docs/SECURITY.md](docs/SECURITY.md) | Controls, tenant isolation, disclosure |
| [docs/TESTING.md](docs/TESTING.md) | Test matrix and how to run it |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Production topology, backups, upgrades |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | What is deliberately not claimed |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contribution workflow |

## Regulatory position

CRA Compass is evidence preparation software. It does **not** certify
compliance, does **not** provide legal advice, does **not** determine
reportability, and does **not** submit anything to ENISA or a CSIRT. Regulatory
references quote the Official Journal text of Regulation (EU) 2024/2847 and
record the date they were verified; re-verify against EUR-Lex before relying on
them.

## External data sources

| Source | Use | Auth |
|---|---|---|
| [OSV](https://osv.dev) | Package advisories per ecosystem | None |
| [NVD](https://nvd.nist.gov/developers) | CVE metadata, CVSS | Optional API key |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploitation | None |
| [FIRST EPSS](https://www.first.org/epss) | Exploit prediction score | None |
| [EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) | Regulation text | None |

## Licence

Apache-2.0 — see [LICENSE](LICENSE).
