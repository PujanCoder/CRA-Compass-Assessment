# CRA Compass — implementation plan

Living plan for the enterprise upgrade. It records what the repository already
implements, what this work adds, and what remains. It is updated in the same
commit as the code it describes.

Status vocabulary: **verified** (implemented and covered by a passing test),
**implemented** (works, not fully covered), **partial**, **missing**, **blocked**.

## Phase 0 — Repository audit

Audited at commit `aebcdd4` on branch `cra-compass-platform`.

| Area | State before this work | Evidence |
|---|---|---|
| Backend | FastAPI modular monolith, 94 documented API paths, 103 pytest tests | `backend/app/api/v1/*`, `backend/tests/*` |
| Frontend | Next.js 15 App Router, 24 pages, 34 Vitest tests, 6 Playwright tests | `frontend/src/app/**`, `frontend/tests/**` |
| Database | SQLAlchemy 2 + Alembic, 3 migrations, 30 tables | `backend/alembic/versions/*` |
| Tenancy | `OrgContext` resolved from membership; every query filters by `organisation_id` | `backend/app/api/deps.py` |
| RBAC | 5 roles × 22 permissions, enforced in dependencies | `backend/app/api/deps.py` |
| SBOM | CycloneDX JSON/XML, SPDX JSON/tag-value, Syft/cdxgen adapters, diff, graph, supply chain | `backend/app/services/sbom_*.py` |
| Vulnerability intelligence | OSV, NVD, CISA KEV, FIRST EPSS adapters with cache, retries, provenance, staleness | `backend/app/services/vuln_sources.py` |
| Exploitability | Evidence-based assessments, reachability levels, VEX with schema validation | `backend/app/services/{assessment,reachability,vex}.py` |
| CRA requirements | Seeded requirement library with article references and source URLs | `backend/app/services/cra_requirements.py` |
| CRA readiness | Weighted internal readiness indicator with per-dimension breakdown | `backend/app/services/…/compliance.py` |
| Incidents | Article 14 workflow, separate 24 h / 72 h / 14-day / one-calendar-month clocks | `backend/app/services/incidents.py` |
| Evidence | SHA-256 integrity, verification endpoint, append-only audit | `backend/app/services/evidence.py` |
| Remediation | Tasks with version-based verification | `backend/app/services/remediation.py` |
| Reporting | PDF/JSON export, submission records | `backend/app/api/v1/incidents.py` |
| Assistant | Deterministic, retrieval-only, no LLM required | `backend/app/services/assistant.py` |
| Deployment | Dockerfiles, Compose, health checks, CI | `Dockerfile*`, `docker-compose.yml`, `.github/workflows` |

### Gaps identified

| Gap | Prompt module | Status |
|---|---|---|
| Product applicability assessment (recorded facts + rules + review) | 6.4 | **missing** → implemented in this work |
| Product classification (Annex III class I/II, Annex IV) and conformity route | 6.5 | **missing** → implemented in this work |
| Security release gate with explainable checks and approval | 13 | **missing** → implemented in this work |
| Standards intelligence registry (CRA standardisation request M/606) | 7 | missing |
| Additional RBAC roles (owner, product security engineer, developer, external auditor) | 1 | partial — 5 of the 9 suggested roles exist |
| GHSA as a first-class adapter | 4.1 | partial — GHSA identifiers arrive through OSV; no direct adapter |
| Product Security Passport page | 12 | partial — product tabs cover the data, no single passport view |
| Global search | 18.5 | missing |
| Report types beyond CRA/incident | 15 | partial |

## Phase 1 — Foundation (existing, extended)

* Organisation profile, memberships, invitations, audit trail: **verified**
  (`backend/tests/test_auth_tenancy.py`).
* Roles and permissions: **verified**, 5 roles.
* Product portfolio and versions: **verified** (`backend/tests/test_workflows.py`).

## Phase 2 — SBOM intelligence (existing)

* Upload, parse, validate, component inventory, dependency graph, diff:
  **verified** (`backend/tests/test_sbom.py`).
* Syft / cdxgen generation: **implemented**, executable availability checked,
  argv-only subprocess, timeouts; the binaries are not installed here, so the
  "tool missing" path is what the tests exercise.

## Phase 3 — Vulnerability intelligence (existing)

* OSV/NVD/KEV/EPSS adapters, correlation, version-range matching, risk
  prioritisation: **verified** (`backend/tests/test_vulnerabilities.py`,
  `backend/tests/test_versioning.py`).
* Continuous sync, scheduler, notifications: **verified**
  (`backend/tests/test_intelligence.py`).

## Phase 4 — CRA compliance intelligence

* Requirement library: **verified**.
* Control assessment and readiness indicator: **verified**.
* **New**: applicability assessment, classification and conformity route —
  implemented in `backend/app/services/cra_classification.py`, exposed at
  `/api/v1/products/{id}/cra-profile`, covered by
  `backend/tests/test_cra_classification.py`.

## Phase 5 — Standards intelligence

**Missing.** No standards registry exists. Design constraint for whoever
implements it: publication must never be presented as harmonisation, and only a
reference cited in the Official Journal carries a presumption of conformity
(Article 27 CRA). The Commission standardisation request is M/606 as amended.

## Phase 6 — Remediation and evidence (existing)

* Remediation tasks with verification: **verified**.
* Evidence vault, SHA-256 verification, audit: **verified**.

## Phase 7 — Incident response (existing)

* Article 14 clocks with separate triggers: **verified**.
* Submission records, report export: **verified**.

## Phase 8 — Product security lifecycle

* **New**: release gate — policies, deterministic checks, approval workflow,
  `/api/v1/release-policies` and `/api/v1/products/{id}/release-assessments`,
  covered by `backend/tests/test_release_gate.py`.
* Product Security Passport: **partial** — data is available through the product
  tabs and the history endpoint; no dedicated page.

## Phase 9 — AI copilot

* Deterministic assistant over stored records: **verified**. No LLM, no
  external API, and it refuses questions outside its advertised capability set.
* Retrieval-augmented generation with a local model: **missing** and optional by
  design.

## Phase 10 — Analytics and reports

* Dashboards read from real queries: **verified**.
* PDF/JSON export: **verified**. CSV component/licence exports: **partial**.

## Phase 11 — Enterprise UI

* Design system, dark/light theme, responsive shell: **verified**
  (`frontend/src/components/ui/*`).
* New surfaces added with this work must use the same primitives and include
  loading, empty and error states.

## Phase 12 — Production hardening

* Ruff, mypy, Bandit, pip-audit in CI: **verified**.
* OWASP ZAP and Semgrep: **not executed** in this environment.
* Compose stack: **implemented**, single-host HTTP only.

## Definition of done for this increment

1. Applicability and classification are stored per product with version history,
   a review workflow and an audit entry per change.
2. Every classification cites the annex and item of Regulation (EU) 2024/2847
   verbatim, and the conformity route cites Article 32.
3. The release gate returns a decision with the reason for every check, and can
   never approve itself: approval needs a human with the right permission.
4. Backend tests, frontend unit tests, type checks and the production build pass.
5. Documentation states exactly what was and was not verified.
