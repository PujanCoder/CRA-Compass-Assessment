# Database schema

35 tables, defined in `backend/app/models/` and created either by
`alembic upgrade head` (all environments) or by `Base.metadata.create_all` in
development and test. The Alembic baseline is
`backend/alembic/versions/b0ae707e8ccb_initial_schema.py`.

Conventions applied to every table:

- UUID primary keys (`Uuid`), generated in Python so IDs exist before commit.
- `created_at` / `updated_at` with UTC defaults and `onupdate`.
- `organisation_id` foreign key on every tenant-owned row, indexed, cascading.
- Named constraints via SQLAlchemy naming convention (`pk_`, `fk_`, `uq_`, `ix_`, `ck_`).

## Identity and tenancy

| Table | Purpose | Key constraints |
|---|---|---|
| `users` | Accounts | unique `email`; Argon2id `password_hash`; `failed_login_attempts`, `locked_until`, `is_super_admin` |
| `organisations` | Tenant root | unique `slug` |
| `organisation_memberships` | User ↔ organisation with role | unique `(user_id, organisation_id)`; role enum |
| `user_sessions` | Server-side sessions | unique `token_hash`; `expires_at`, `revoked_at`, `last_seen_at`, IP, user agent |
| `password_reset_tokens` | One-time reset tokens | unique `token_hash`; `expires_at`, `used_at` |

Roles: `super_admin`, `org_admin`, `security_analyst`, `compliance_officer`, `viewer`.

## Products and SBOMs

| Table | Purpose | Key constraints |
|---|---|---|
| `products` | Product record | `(organisation_id, name, version)` unique; status `active`/`archived` |
| `product_versions` | Released versions | `(product_id, version)` unique |
| `sboms` | Imported or generated SBOM | `sha256` stored; `format`, `spec_version`, `source` (`upload`/`syft`/`cdxgen`), `status`, component count, raw file path, `scanned_at` (null until a vulnerability sync ran against this document) |
| `sbom_components` | Normalised component | `(sbom_id, purl_key)` unique; `purl`, `ecosystem`, `supplier`, licences, hashes, `is_direct` |
| `component_dependencies` | Dependency edges | unique `(sbom_id, parent_key, child_key)` |

`purl_key` is the normalised package identity (PURL with qualifiers stripped,
falling back to `ecosystem:name@version`), which is what deduplication and
correlation key on.

## Vulnerability intelligence

| Table | Purpose | Key constraints |
|---|---|---|
| `vulnerabilities` | Normalised advisory | unique `canonical_id`; `cve_id`, `ghsa_id`, CVSS score/version/vector, severity, EPSS score + retrieval date, KEV flag + date, published/modified |
| `vulnerability_source_records` | Provenance per source | `(vulnerability_id, source, source_id)` unique; raw payload reference, fetched timestamp |
| `vulnerability_cache` | HTTP response cache | unique `cache_key`; `payload`, `fetched_at`, `expires_at` |
| `source_sync_state` | Per-source sync bookkeeping | `source` unique; last sync, status, error |
| `product_vulnerabilities` | Product ↔ vulnerability association | `(product_id, vulnerability_id)` unique; `component_id`, matched range, fixed version, `is_known_exploited` |

## Assessment, VEX, evidence

| Table | Purpose | Key constraints |
|---|---|---|
| `exploitability_assessments` | Evidence-backed judgement | `(product_id, vulnerability_id)` current row unique; status, confidence, reachability, factors (JSON), reasoning, source refs, analyst notes, reviewer, review status |

Auto-generated assessments are keyed on the *package identity* of the matched
component, not on `component_id`. The same package can appear in several SBOMs
of one product (re-uploads, per-version documents), and keying on the component
row would create one assessment per duplicate instead of one per finding. A
resync therefore updates the existing row; auto rows that no longer match any
component of the product are deleted.
| `vex_statements` | VEX record | `(product_id, vulnerability_id, version)` unique; format `cyclonedx`/`csaf`, status, justification, reviewer, export hash |
| `evidence` | Immutable-ish evidence object | `sha256` indexed; type, source, source URL, collected_at, content or object path, related vulnerability/assessment, collection method |
| `audit_logs` | Append-only audit trail | action, entity type/id, actor, IP, metadata JSON |

## Regulatory

| Table | Purpose | Key constraints |
|---|---|---|
| `compliance_requirements` | CRA requirement catalogue | unique `requirement_id`; reference, title, description, category (`legal_requirement`/`technical_interpretation`/`internal_recommendation`), source URL, verified date |
| `compliance_mappings` | Product ↔ requirement status | `(product_id, requirement_id)` unique; status, evidence ids, notes, assessor |
| `security_incidents` | Article 14 incident | reference unique per organisation; type, severity, status, `aware_at`, `detected_at`, `reportable`, corrective measure, rationale |
| `incident_products` | Incident ↔ product | `(incident_id, product_id)` unique |
| `incident_timeline` | Chronological record | incident, entry type, occurred_at, description, actor |
| `regulatory_reports` | Report drafts and versions | `(incident_id, report_type, version)` unique; status, content JSON, hash, submitted_at, submission reference |
| `notifications` | In-app alerts | user, organisation, kind, title, body, read_at |
| `integration_configurations` | Per-org integration settings | `(organisation_id, kind)` unique; enabled flag, non-secret config JSON |
| `background_jobs` | Job bookkeeping | kind, status, payload, result, error, timings; an in-flight row per kind/org is the scheduler's concurrency guard |

## CRA applicability and release gate

| Table | Purpose | Key constraints |
|---|---|---|
| `cra_product_categories` | Annex III / Annex IV category catalogue | unique `code`; annex, class, item number, verbatim name, EUR-Lex source URL and document version, `last_verified_at` |
| `cra_product_profiles` | Declared facts plus the engine's reading | `(product_id, version)` unique; one `is_current` row per product; applicability, classification, conformity route, confidence, reasoning JSON, open questions, review status and reviewer |
| `release_policies` | Organisation thresholds | one `is_default` per organisation; critical/high/KEV ceilings, SBOM requirements, minimum CRA coverage |
| `release_assessments` | A gate decision for one product version | product, version, policy, status, checks JSON, metrics, accepted risks, approver and timestamp |

`cra_product_profiles` is append-only per product: a new screening inserts
`version + 1` and clears `is_current` on the previous row inside one transaction.
`release_assessments.checks` stores the evaluated result, not a pointer to the
policy, so a later policy change cannot rewrite the basis of an approved release.

## Continuous intelligence

| Table | Purpose | Key constraints |
|---|---|---|
| `product_risk_snapshots` | Point-in-time risk score | `product_id`, score, band, model, counts and explanation JSON, `trigger` (`manual`/`scheduled`/`sync`), `computed_at` |
| `remediation_tasks` | Actionable fix work | `(product_id, vulnerability_id, component_id)` unique; status, priority, action, recommended/installed version, assignee, due date, verification note and timestamp |
| `security_events` | Durable event feed | organisation, `event_type`, severity, title, message, payload JSON, product/entity references, `created_at`; read by the SSE stream |
| `compliance_mappings.verification_level` | Evidence strength per requirement | `not_assessed` → `claimed` → `evidence_linked` → `analyst_reviewed` → `independently_assessed`; a level above `claimed` requires linked evidence |

`product_risk_snapshots` is append-only: recomputing writes a new row so the trend
series survives recalculation. `remediation_tasks` is idempotent by the unique
key, which lets `POST /products/{id}/remediation/backfill` be re-run safely.

## Indexes worth knowing

- `ix_products_organisation_id`, `ix_sboms_product_id`,
  `ix_sbom_components_sbom_id`, `ix_sbom_components_purl_key` — the hot listing
  paths.
- `ix_vulnerabilities_cve_id`, `ix_vulnerabilities_severity`,
  `ix_vulnerabilities_is_known_exploited` — dashboard filters.
- `ix_evidence_sha256`, `ix_evidence_type` — integrity verification and vault
  filtering.
- `ix_product_vulnerabilities_product_id` and
  `ix_exploitability_assessments_product_id` — product detail pages.

## Transactions

Multi-step writes are transactional:

- SBOM import: SBOM row + all components + dependency edges in one commit; a
  parse or constraint failure rolls the whole import back.
- Correlation: vulnerability upsert + source record + product association +
  assessment in one commit per batch, so a partial sync cannot leave an
  association without its source record.
- Incident report generation: report row + timeline entry + audit record.

## Migration workflow

```bash
cd backend
alembic revision --autogenerate -m "describe change"
alembic upgrade head
alembic downgrade -1        # verify reversibility
```

`tests/test_migrations.py` asserts that the migration chain produces exactly the
tables the models declare, and that `downgrade base` leaves nothing behind.
