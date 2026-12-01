# Security

CRA Compass is security-sensitive software: it stores a manufacturer's SBOMs,
vulnerability posture and regulatory evidence. This document describes the
implemented controls, the tests that exercise them, and the residual risks.

## Authentication

- **Hashing**: Argon2id (`time_cost=3`, `memory_cost=65536`, `parallelism=2`).
  Rehash-on-login when parameters change.
- **Password policy**: minimum length (default 10), upper, lower and digit
  required, small common-password deny list.
- **Timing equalisation**: unknown email addresses still cost one hash
  verification against a dummy digest, so a failed login does not reveal
  whether the account exists. (A regression test covers this: an unknown email
  must return `401`, never `500`.)
- **Lockout**: `MAX_FAILED_LOGINS` (default 5) failures lock the account for
  `LOCKOUT_MINUTES` (default 15); counters reset on success.
- **Sessions**: server-side session rows with hashed tokens, expiry, IP and
  user agent, revocation on logout, and "sign out everywhere" via
  `DELETE /auth/sessions/{id}`.
- **Reset**: single-use hashed tokens with expiry; the reset request response is
  identical for known and unknown addresses.

## Sessions and CSRF

- Session cookie: `HttpOnly`, `SameSite=Lax`, `Secure` when `COOKIE_SECURE=true`.
- CSRF: double-submit. A readable `cra_csrf` cookie must be echoed in
  `X-CSRF-Token` on every unsafe method; the server compares both in constant
  time. Missing or mismatched token → `403`.
- The frontend obtains the token from the cookie, so no token is embedded in
  page HTML or JavaScript bundles.

## Tenant isolation

Every tenant-owned table carries `organisation_id`. The API resolves the active
organisation from the session membership (optionally narrowed with `X-Org-Id`,
which is validated against the caller's memberships) and every query is scoped.
Object lookups are `WHERE id = :id AND organisation_id = :org`, so a valid UUID
from another tenant returns `404`, not data.

`tests/test_auth_tenancy.py` performs cross-tenant reads and writes across
products, SBOMs, vulnerabilities, assessments, evidence, compliance mappings,
incidents and reports, and asserts denial in each case.

## Authorisation

| Role | Capability |
|---|---|
| `super_admin` | Cross-organisation administration (no implicit data access inside a tenant beyond membership) |
| `org_admin` | Members, invitations, organisation settings, all product data |
| `security_analyst` | Products, SBOMs, vulnerability sync, assessments, VEX, evidence |
| `compliance_officer` | Compliance mappings, incidents, reports, evidence |
| `viewer` | Read-only |

Write endpoints declare their required roles explicitly; `viewer` receives
`403` on mutations.

## File upload security

| Threat | Control |
|---|---|
| Oversized upload | `MAX_UPLOAD_MB` enforced before parsing |
| Wrong file type | Extension allow-list (`.json`, `.xml`, `.spdx`, `.txt`, `.cdx`, `.bom`) plus content sniffing |
| XXE / entity expansion | `defusedxml`, DOCTYPE and ENTITY rejected outright |
| Deeply nested JSON | Depth check before parsing |
| Component flood | `MAX_SBOM_COMPONENTS` cap |
| Path traversal | Client filenames never used for storage; server generates UUID paths inside `STORAGE_DIR` |
| Malicious archives | Archives are not accepted or extracted |
| Execution | Uploaded files are parsed as data only, never executed |

## Subprocess safety

SBOM generation runs `syft` or `cdxgen` with an argument list (no shell), an
allow-list of binaries, a fixed working directory, and
`TOOL_TIMEOUT_SECONDS` (default 300). Targets are constrained to local paths
inside the workspace or container-image references; arbitrary shell input is
rejected before execution.

## Application security controls

- **Input validation**: Pydantic models on every endpoint; JSON Schema validation
  for VEX exports.
- **SQL injection**: SQLAlchemy Core/ORM with bound parameters only.
- **XSS**: React escaping by default; no `dangerouslySetInnerHTML` on
  user-controlled content.
- **Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: strict-origin-when-cross-origin`, restrictive
  `Permissions-Policy` (set in `next.config.mjs`), plus backend equivalents.
- **CORS**: explicit allow-list (`CORS_ORIGINS`), credentials enabled only for
  those origins.
- **Rate limiting**: sliding window, global and stricter for auth endpoints.
- **Errors**: structured JSON with stable codes; stack traces are logged, never
  returned.
- **Logging**: structured JSON with request IDs; passwords, tokens, cookies and
  SBOM bodies are never logged.

## Evidence integrity

Each evidence record stores a SHA-256 digest of its content and, when stored as
an object, the object path. `POST /evidence/{id}/verify` recomputes the digest
and reports `verified` or `tampered`, plus the stored and computed values.

This detects accidental or malicious modification of the stored object. It is
**not** cryptographic immutability: an attacker with database and filesystem
write access could rewrite both content and digest. The append-only audit log
raises the cost of doing so undetected, and the correct deployment control is
storage-level immutability (object lock, WORM bucket) plus offsite copies.

## Audit logging

Security-relevant actions write `audit_logs` rows: registration, login success
and failure, logout, session revocation, password change/reset, membership
changes, product and SBOM mutations, vulnerability sync, assessment review, VEX
export, evidence creation and verification, incident and report transitions.
Rows record actor, organisation, entity, IP and metadata. The API exposes them
read-only (`GET /audit-logs`).

## Dependency and static analysis

| Tool | Scope | Command |
|---|---|---|
| `bandit` | Python SAST | `bandit -r app -q` |
| `pip-audit` | Known CVEs in dependencies | `pip-audit -r requirements.txt` |
| `ruff` | Lint and security-relevant rules | `ruff check app tests` |
| `mypy` | Type correctness | `mypy app` |
| `npm audit` | Frontend dependency CVEs | `npm audit --omit=dev` |
| `eslint` + `tsc` | Frontend correctness | `npm run lint && npm run typecheck` |

Results from the current tree are recorded in [TESTING.md](TESTING.md).

### Hardening log (this build)

| Issue | Resolution |
|---|---|
| `pip-audit` reported advisories in FastAPI, lxml and python-multipart | Upgraded to `fastapi 0.165.0`, `lxml 6.2.1`, `python-multipart 0.0.34`; audit is now clean. |
| XML parsing had to resist entity expansion | All CycloneDX XML parsing uses `defusedxml`; an XXE payload is covered by `tests/test_sbom.py`. |
| Evidence files could be re-written after the fact | Every evidence record stores a SHA-256 digest and `POST /api/v1/evidence/{id}/verify` re-hashes the stored object and reports a mismatch. |
| Session cookies were readable by scripts | Cookies are `HttpOnly`, `SameSite=Lax`, `Secure` when `COOKIE_SECURE=true`, with a companion CSRF cookie enforced on every unsafe method. |
| A cross-tenant read could leak existence | Organisation-scoped lookups return `404` for foreign resources; 12 security tests assert this for every collection. |
| JSON columns could not be compared on PostgreSQL | Columns use `JSONB` on PostgreSQL via `JSONType`; vulnerability listing no longer relies on `SELECT DISTINCT` over JSON. |
| Production could start with development defaults | Startup validation rejects a short secret, SQLite or `COOKIE_SECURE=false` when `ENVIRONMENT=production`. |

## Deployment hardening checklist

1. `SECRET_KEY` from a secret manager, not `.env` in the image.
2. `ENVIRONMENT=production`, `COOKIE_SECURE=true`, TLS terminated in front of
   the API.
3. PostgreSQL with a least-privilege role; no superuser.
4. `CORS_ORIGINS` limited to the real UI origin.
5. Object storage with versioning/object lock for evidence.
6. Backups encrypted, restores tested (see DEPLOYMENT.md).
7. Logs shipped off-host; alert on repeated `auth.login_failed` and `403`.
8. `OFFLINE_MODE=true` if the deployment must not make outbound requests.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Send a description,
reproduction steps and affected version to the maintainers privately, and allow
reasonable time for a fix before disclosure. Include the commit or release tag
you tested.
