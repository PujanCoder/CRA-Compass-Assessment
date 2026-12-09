# CRA Compass API documentation

The API is versioned under `/api/v1`. The interactive specification is served by the running
backend at `/api/docs` (Swagger UI) and `/api/openapi.json` (machine readable).

## Conventions

* **Authentication** — `POST /api/v1/auth/login` sets an `HttpOnly` session cookie (`cra_session`)
  and a CSRF cookie (`cra_csrf`). Mutating requests must echo the CSRF cookie in the
  `X-CSRF-Token` header. `Authorization: Bearer <token>` is also accepted for API clients.
* **Tenancy** — every organisation-scoped request is filtered by the caller's organisation.
  The active organisation can be selected with `X-Org-Id` when a user belongs to several.
* **Pagination** — list endpoints accept `page` and `page_size` and return
  `{"items": [...], "total": n, "page": n, "page_size": n, "pages": n}`.
* **Errors** — failures return `{"error": {"code": "...", "message": "...", "details": ...}}`
  with a matching HTTP status. Validation failures use `422` and code `validation_error`.
* **Rate limiting** — authentication endpoints use a stricter bucket than the rest of the API;
  a `429` response carries `Retry-After`.
* **Security headers** — every response includes `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Content-Security-Policy`, `Permissions-Policy` and `X-Request-Id`.

## Endpoint index

The running build exposes **86 operations**.

### Authentication and sessions

| Method | Path | Purpose |
|---|---|---|
| `DELETE` | `/api/v1/auth/sessions/{session_id}` | Revoke Session |
| `GET` | `/api/v1/auth/me` | Me |
| `GET` | `/api/v1/auth/sessions` | List Sessions |
| `POST` | `/api/v1/auth/invitations/accept` | Accept Invitation |
| `POST` | `/api/v1/auth/login` | Login |
| `POST` | `/api/v1/auth/logout` | Logout |
| `POST` | `/api/v1/auth/password/change` | Change Password |
| `POST` | `/api/v1/auth/password/reset/confirm` | Confirm Password Reset |
| `POST` | `/api/v1/auth/password/reset/request` | Request Password Reset |
| `POST` | `/api/v1/auth/register` | Register |

### Organisations, membership and invitations

| Method | Path | Purpose |
|---|---|---|
| `DELETE` | `/api/v1/organisations/members/{membership_id}` | Remove Member |
| `GET` | `/api/v1/organisations` | List Organisations |
| `GET` | `/api/v1/organisations/members` | List Members |
| `PATCH` | `/api/v1/organisations` | Update Organisation |
| `PATCH` | `/api/v1/organisations/members/{membership_id}` | Update Member Role |
| `POST` | `/api/v1/organisations` | Create Organisation |
| `POST` | `/api/v1/organisations/members/invite` | Invite Member |

### Products, versions and component inventory

| Method | Path | Purpose |
|---|---|---|
| `DELETE` | `/api/v1/products/{product_id}` | Delete Product |
| `GET` | `/api/v1/products` | List Products |
| `GET` | `/api/v1/products/{product_id}` | Get Product Detail |
| `GET` | `/api/v1/products/{product_id}/history` | Product History |
| `GET` | `/api/v1/products/{product_id}/versions` | List Versions |
| `PATCH` | `/api/v1/products/{product_id}` | Update Product |
| `POST` | `/api/v1/products` | Create Product |
| `POST` | `/api/v1/products/{product_id}/archive` | Archive Product |
| `POST` | `/api/v1/products/{product_id}/versions` | Create Version |

### SBOM ingestion and generation

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/sboms` | List Sboms |
| `GET` | `/api/v1/sboms/tools` | Generator Tools |
| `GET` | `/api/v1/sboms/{sbom_id}` | Get Sbom Detail |
| `GET` | `/api/v1/sboms/{sbom_id}/components` | List Components |
| `GET` | `/api/v1/sboms/{sbom_id}/download` | Download Sbom |
| `POST` | `/api/v1/sboms/generate` | Generate |
| `POST` | `/api/v1/sboms/upload` | Upload Sbom |

### Vulnerability intelligence

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/products/{product_id}/vulnerabilities` | Product Vulnerabilities |
| `GET` | `/api/v1/vulnerabilities` | List Vulnerabilities |
| `GET` | `/api/v1/vulnerabilities/sources/status` | Sources Status |
| `GET` | `/api/v1/vulnerabilities/{vulnerability_id}` | Get Vulnerability Detail |
| `POST` | `/api/v1/vulnerabilities/sync` | Sync Vulnerabilities |

### Exploitability assessments

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/assessments` | List Assessments |
| `GET` | `/api/v1/assessments/{assessment_id}` | Get Assessment Detail |
| `PATCH` | `/api/v1/assessments/{assessment_id}` | Update Assessment |
| `POST` | `/api/v1/assessments` | Create Assessment |
| `POST` | `/api/v1/assessments/{assessment_id}/review` | Review Assessment |

### VEX statements

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/vex` | List Vex |
| `GET` | `/api/v1/vex/{vex_id}` | Get Vex Detail |
| `PATCH` | `/api/v1/vex/{vex_id}` | Update Vex |
| `POST` | `/api/v1/vex` | Create Vex |
| `POST` | `/api/v1/vex/{vex_id}/export` | Export Vex |

### Evidence vault

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/evidence` | List Evidence |
| `GET` | `/api/v1/evidence/{evidence_id}` | Get Evidence Detail |
| `POST` | `/api/v1/evidence` | Create Evidence |
| `POST` | `/api/v1/evidence/{evidence_id}/verify` | Verify |

### CRA compliance mapping

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/compliance/requirements` | List Requirements |
| `GET` | `/api/v1/compliance/summary` | Organisation Compliance Summary |
| `GET` | `/api/v1/products/{product_id}/compliance` | Product Compliance |
| `PATCH` | `/api/v1/products/{product_id}/compliance/{requirement_id}` | Update Mapping |
| `POST` | `/api/v1/compliance/seed` | Refresh Requirements |

### CRA applicability, classification and the release gate

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/cra/categories` | List Annex III and Annex IV categories (verbatim, with EUR-Lex source) |
| `GET` | `/api/v1/products/{product_id}/cra-profile` | Current screening, version history and the disclaimer |
| `POST` | `/api/v1/products/{product_id}/cra-profile` | Record a screening; the engine returns applicability, classification, conformity route and citations |
| `POST` | `/api/v1/products/{product_id}/cra-profile/review` | Approve, reject or request changes on the current screening |
| `GET` | `/api/v1/release-policies` | List release policies for the organisation |
| `PATCH` | `/api/v1/release-policies/{policy_id}` | Update a policy's thresholds |
| `GET` | `/api/v1/release-assessments` | List assessments (`?status=` filter, paginated) |
| `GET` | `/api/v1/products/{product_id}/release-assessments` | Assessments for one product |
| `POST` | `/api/v1/products/{product_id}/release-assessments` | Evaluate a release against a policy |
| `POST` | `/api/v1/release-assessments/{assessment_id}/approve` | Approve a non-blocked assessment |

Every `POST /products/{id}/cra-profile` writes a new immutable version and marks
the previous one superseded, so a re-assessment never erases the reasoning an
earlier decision was based on. `approve` returns `422` for a blocked assessment:
the block has to be cleared by fixing the checks, not by approving harder.

### Article 14 incidents and reports

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/incidents` | List Incidents |
| `GET` | `/api/v1/incidents/{incident_id}` | Get Incident Detail |
| `GET` | `/api/v1/reports` | List Reports |
| `GET` | `/api/v1/reports/{report_id}` | Get Report |
| `PATCH` | `/api/v1/incidents/{incident_id}` | Update Incident |
| `POST` | `/api/v1/incidents` | Create Incident |
| `POST` | `/api/v1/incidents/{incident_id}/reports` | Create Report |
| `POST` | `/api/v1/incidents/{incident_id}/timeline` | Add Timeline Entry |
| `POST` | `/api/v1/reports/{report_id}/export` | Export Report |
| `POST` | `/api/v1/reports/{report_id}/submit` | Submit Report |
| `POST` | `/api/v1/reports/{report_id}/transition` | Transition Report |

### Continuous intelligence: risk, remediation, attack surface and monitoring

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/products/{product_id}/risk` | Contextual risk score with per-finding factors and recommendations |
| `GET` | `/api/v1/products/{product_id}/risk/history` | Stored risk snapshots (`limit` 1-365, default 30) |
| `POST` | `/api/v1/products/{product_id}/risk/recompute` | Persist a snapshot and return it |
| `GET` | `/api/v1/remediation` | Remediation tasks (`status`, `priority`, `product_id`, pagination) |
| `GET` | `/api/v1/remediation/{task_id}` | One remediation task |
| `PATCH` | `/api/v1/remediation/{task_id}` | Update status, assignee, priority or note |
| `POST` | `/api/v1/remediation/{task_id}/verify` | Re-check the installed version against the fix |
| `POST` | `/api/v1/products/{product_id}/remediation/backfill` | Create tasks for existing open findings (idempotent) |
| `GET` | `/api/v1/products/{product_id}/attack-surface` | Entry points, dependency paths and critical components |
| `POST` | `/api/v1/products/{product_id}/reachability` | Upload a source ZIP for import/call-path evidence |
| `GET` | `/api/v1/products/{product_id}/reachability/tools` | Which optional analysers are installed |
| `GET` | `/api/v1/sboms/{sbom_id}/graph` | Component dependency graph |
| `GET` | `/api/v1/sboms/{sbom_id}/supply-chain` | Licence and supplier summary |
| `GET` | `/api/v1/sboms/{sbom_id}/diff/{other_id}` | Version, licence and finding differences |
| `GET` | `/api/v1/products/{product_id}/compliance/readiness` | Requirement gaps and evidence completeness |
| `GET` | `/api/v1/products/{product_id}/compliance/export` | Readiness export (`format=json|csv`) |
| `POST` | `/api/v1/assistant/ask` | Deterministic, record-grounded question answering |
| `GET` | `/api/v1/assistant/capabilities` | Supported question shapes |
| `GET` | `/api/v1/system/sources/health` | Per-source availability, staleness and cache size |
| `GET` | `/api/v1/system/scheduler` | Background scheduler state and the ten latest jobs |
| `POST` | `/api/v1/system/sync/run` | Trigger an organisation-wide sync cycle |
| `GET` | `/api/v1/system/events` | Durable security event log (`limit`, `after`) |
| `GET` | `/api/v1/system/events/stream` | Server-sent events; reconnects replay missed events |

Notes on response semantics that clients rely on:

- Risk counts (`counts.critical`, `counts.high`) are **risk bands**, not CVSS severities. The
  severity distribution is served by `/api/v1/dashboard/overview`.
- `GET /api/v1/sboms/{a}/diff/{b}` reports `summary.vulnerability_comparison`. It is
  `both_scanned` only when both documents have a `scanned_at` timestamp; otherwise it is
  `not_comparable`, the new/resolved lists are empty, and `note` explains why. An unscanned
  document must never be presented as "all findings resolved".
- `POST /api/v1/system/sync/run` returns `202` with a job id when a cycle starts, or `200`
  with `skipped` when a cycle is already running.

### Dashboard, notifications, audit, integrations and system status

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/audit-logs` | List Audit Logs |
| `GET` | `/api/v1/dashboard/compliance` | Dashboard Compliance |
| `GET` | `/api/v1/dashboard/evidence` | Dashboard Evidence |
| `GET` | `/api/v1/dashboard/incidents` | Dashboard Incidents |
| `GET` | `/api/v1/dashboard/overview` | Dashboard Overview |
| `GET` | `/api/v1/dashboard/products/{product_id}` | Dashboard Product |
| `GET` | `/api/v1/dashboard/vulnerabilities` | Dashboard Vulnerabilities |
| `GET` | `/api/v1/integrations` | List Integrations |
| `GET` | `/api/v1/jobs` | List Jobs |
| `GET` | `/api/v1/meta` | Meta |
| `GET` | `/api/v1/notifications` | List Notifications |
| `GET` | `/api/v1/notifications/unread-count` | Unread Count |
| `GET` | `/health` | Health |
| `PATCH` | `/api/v1/integrations/{kind}` | Update Integration |
| `POST` | `/api/v1/notifications/read-all` | Mark All Read |
| `POST` | `/api/v1/notifications/{notification_id}/read` | Mark Read |

### Demo data

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/demo/status` | Demo Status |
| `POST` | `/api/v1/demo/seed` | Seed Demo |

## Worked example

```bash
# Register, create a product, upload an SBOM and read the dashboard
curl -c cookies.txt -X POST http://127.0.0.1:8000/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"analyst@example.com","password":"Str0ngPassw0rd!",
       "full_name":"Ada Analyst","organisation_name":"Acme Devices"}'

CSRF=$(grep cra_csrf cookies.txt | awk '{print $7}')

curl -b cookies.txt -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -X POST http://127.0.0.1:8000/api/v1/products \
  -d '{"name":"Gateway","version":"1.0.0","manufacturer":"Acme Devices"}'

curl -b cookies.txt -H "X-CSRF-Token: $CSRF" \
  -F 'product_id=<product-uuid>' -F 'file=@sbom.json' \
  http://127.0.0.1:8000/api/v1/sboms/upload

curl -b cookies.txt http://127.0.0.1:8000/api/v1/dashboard/overview
```

## Response models

Every endpoint declares a Pydantic response model, so the OpenAPI document is the
authoritative schema reference. Regenerate this index with:

```bash
curl -s http://127.0.0.1:8000/api/openapi.json | python -c "import json,sys; d=json.load(sys.stdin); print(len(d['paths']), 'paths')"
```
