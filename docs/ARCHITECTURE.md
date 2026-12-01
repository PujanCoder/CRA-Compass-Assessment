# Architecture

## Shape

CRA Compass is a modular monolith: one FastAPI application, one relational
database, one Next.js application. Modules are separated by package and by
service boundary rather than by network hop, because the workload (ingest an
SBOM, call four public APIs, write evidence) is dominated by database and HTTP
latency, not by independent scaling needs.

```
Browser ──► Next.js (3000) ──proxy /api/*──► FastAPI (8000) ──► SQLAlchemy
                                                    │                 │
                                                    │                 ├── SQLite (dev)
                                                    │                 └── PostgreSQL (prod)
                                                    ├── storage/  (SBOM files, evidence objects)
                                                    ├── OSV / NVD / KEV / EPSS  (public HTTP)
                                                    └── syft / cdxgen  (optional subprocesses)
```

The browser never talks to the API origin directly. A catch-all route handler
(`src/app/api/[...path]/route.ts`) proxies `/api/*` to `BACKEND_URL`, so the session
cookie is first-party and the double-submit CSRF token works without cross-site
exceptions. The proxy reads `BACKEND_URL` per request rather than baking it into the
build, so the same web image works locally and in Compose.

## Backend packages

| Package | Responsibility |
|---|---|
| `app/api/v1` | HTTP layer only: validation, authorisation checks, response models. 86 routes. |
| `app/core` | Settings, structured logging, error types, password/token/CSRF helpers. |
| `app/db` | Declarative base, naming conventions, engine and session factory. |
| `app/models` | 29 SQLAlchemy models grouped as `core`, `product`, `security`, `compliance`. |
| `app/schemas` | Pydantic request/response models. |
| `app/services` | Domain logic, the part that is unit-tested most heavily. |
| `app/templates` | Report and VEX rendering templates. |

### Services

| Service | Function |
|---|---|
| `sbom_parser` | Format detection, defused XML parsing, CycloneDX/SPDX normalisation, PURL identity. |
| `sbom_ingest` | Transactional persistence of parsed SBOMs, duplicate suppression, component and dependency rows. |
| `sbom_generator` | Syft/cdxgen subprocess execution with timeouts and binary detection. |
| `vuln_sources` | OSV, NVD, KEV, EPSS adapters, caching, retries, rate limiting. |
| `http_client` | Shared HTTP policy: timeout, retry with backoff, per-host rate limit. |
| `correlation` | Component → vulnerability matching, dedupe, product association. |
| `versioning` | Ecosystem-aware version comparison and range evaluation. |
| `assessment` | Rule-based exploitability assessment producing status, confidence, factors, reasoning. |
| `vex` | VEX statement lifecycle and schema-validated export. |
| `evidence` | Evidence creation, SHA-256 digests, integrity verification. |
| `cra_requirements` | Seeded regulatory catalogue with EUR-Lex references. |
| `incidents` | Article 14 clocks, timeline, report drafting. |
| `audit` | Append-only audit records for security-relevant actions. |

## Data flow: SBOM to assessment

```
upload ──► validate (size, extension, magic, depth)
       ──► parse (CycloneDX JSON/XML | SPDX JSON/tag-value)
       ──► normalise (PURL, ecosystem, licences, dependencies, direct flags)
       ──► persist SBOM + components + dependency edges   [one transaction]
       ──► correlate: component identity ──► OSV ──► NVD enrichment
                                             └──► KEV flag, EPSS score
       ──► write vulnerability + source-record rows      [one transaction]
       ──► assess: version range × dependency position × KEV/EPSS/VEX
       ──► write assessment with factors, reasoning, evidence references
       ──► notify: KEV match, critical finding, failed processing
```

Each stage is idempotent per SBOM: re-running correlation updates existing rows
instead of duplicating them, enforced by unique constraints on
`(organisation_id, purl)` component identity and
`(product_id, vulnerability_id)` associations.

## Assessment model

A finding is never promoted to "affected" because a scanner said so. The engine
evaluates ordered factors and records all of them:

1. Component present in this product's SBOMs?
2. Installed version inside a range the source reports as affected?
3. Fixed version published?
4. Direct or transitive dependency?
5. Reachability evidence available (dependency graph only by default)?
6. VEX statement present?
7. KEV / EPSS signals?

Output is a status (`confirmed_affected`, `potentially_affected`,
`not_affected`, `under_investigation`, `insufficient_evidence`) plus a
confidence (`high`, `medium`, `low`, `unknown`) and a human-readable reasoning
string. Unknown reachability never maps to "not affected".

## Article 14 clocks

Three independent clocks, computed from the moment of awareness and from
regulatory events, never from one another:

| Clock | Trigger | Deadline |
|---|---|---|
| Early warning | Awareness of an actively exploited vulnerability | 24 hours |
| Vulnerability notification | Awareness | 72 hours |
| Final report | Availability of a corrective measure, or notification | 14 days after the measure; at most 1 month after the notification |

The final-report clock deliberately stays in `not_started` until a corrective
measure date is recorded, because starting it early would display a deadline
that has no legal basis.

## Frontend

Next.js App Router, React 19, TypeScript, Tailwind, Recharts, TanStack Query,
React Hook Form + Zod. Server state lives in TanStack Query; forms validate
client-side and surface server-side field errors. Every list has loading, empty
and error states; destructive actions require a confirmation dialog.

Route groups:

- `(marketing)` — landing, features, pricing, docs.
- `(auth)` — login, register.
- `(app)` — dashboard, products, SBOMs, vulnerabilities, assessments, VEX,
  compliance, incidents, reports, evidence, notifications, settings.

## Threat model (summary)

| Asset | Threat | Control |
|---|---|---|
| Tenant data | Cross-tenant read/write | `organisation_id` on every row, scoped queries, cross-tenant tests |
| Session | Token theft, CSRF | HttpOnly cookie, `SameSite=Lax`, double-submit CSRF header, session rotation on login, server-side session records |
| Credentials | Offline cracking | Argon2id, per-user lockout, dummy-hash timing equalisation |
| Uploads | XXE, zip bomb, path traversal, oversized payloads | defusedxml, DOCTYPE rejection, size and component limits, extension allow-list, generated filenames only |
| Subprocesses | Command injection | Argument lists, no shell, allow-listed binaries, timeouts, fixed workspace |
| Evidence | Silent tampering | SHA-256 digest per record, verification endpoint, append-only audit log |
| Intelligence | Fabrication / staleness | Source provenance per record, retrieval timestamps, explicit stale markers, no synthetic fallback |

Detailed controls and residual risks: [SECURITY.md](SECURITY.md).
