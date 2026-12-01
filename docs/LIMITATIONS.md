# Known limitations

This file is deliberately blunt. It records what CRA Compass does **not** do, so no
reader mistakes evidence preparation for certification.

## Regulatory position

* CRA Compass does not certify compliance and does not provide legal advice.
* It does not decide whether an incident is reportable; the manufacturer does.
* It does not submit anything to ENISA or a CSIRT. The Article 14 module prepares and
  exports reports and records what the manufacturer says was submitted; there is no
  official submission API.
* Regulatory text is quoted from Regulation (EU) 2024/2847 with source URLs and
  verification dates. Requirements are re-checked against EUR-Lex before release; they
  are not a substitute for reading the regulation.
* Requirement status is derived from evidence the organisation has uploaded or recorded.
  "Evidence complete" means records exist — not that an auditor will accept them.

## Exploitability

* Reachability levels are `none`, `dependency_presence`, `static_call_path`,
  `runtime_evidence`, `manual_assessment` and `unknown`. The engine can only establish **dependency presence**
  automatically. Nothing in the product claims runtime reachability without an analyst
  supplying static or runtime evidence.
* Unknown reachability is never treated as safe. The default assessment for a version
  match is *potentially affected* with *low* confidence, and it stays open until reviewed.
* VEX statements are analyst assertions backed by evidence records. They are schema
  validated on export; they are not proof of non-exploitability.

## Vulnerability intelligence

* Coverage depends on what the public sources publish. OSV, NVD, KEV and EPSS are
  queried per component; a package that none of them index will produce no findings —
  absence of a finding is not evidence of absence of a vulnerability.
* NVD rate-limits anonymous access aggressively; the adapter backs off and reports the
  source as unavailable or stale rather than fabricating data.
* Cached intelligence can be out of date. Every record carries `last_synced_at`, and the
  UI marks stale data. Offline mode is explicitly a degraded mode.
* EPSS and KEV are enrichment signals, not exploitability proof.

## SBOM tooling

* Syft and cdxgen are optional external binaries. If they are absent, SBOM generation is
  disabled with a clear error and the rest of the product still works. The binaries are
  never bundled and never downloaded at runtime.
* Container-image scanning requires a working container runtime on the API host.
* CycloneDX XML and SPDX tag-value support covers the fields CRA Compass consumes; exotic
  extensions are ignored rather than stored verbatim in the component table.

## Platform

* Background work runs in-process. Redis and Celery are provisioned for future use but no
  worker is required or shipped; long scans block a request until they finish.
* Email notifications are optional and disabled by default. In-app notifications always
  work.
* The optional Ollama integration is not enabled in this build; nothing depends on an LLM.
* Multi-region replication, SSO/SAML and SCIM provisioning are not implemented.
* Rate limiting is per process, not global across replicas.
* The Compose stack was verified on a single host with plain HTTP. TLS termination,
  multiple API replicas and container-orchestrator deployments are documented but were
  not executed here.
* `OWASP ZAP` and `Semgrep` scans were not executed here; Bandit, pip-audit, Ruff and mypy
  were, and are part of CI.

## Data handling

* Evidence integrity uses SHA-256 digests plus an append-only audit trail. This detects
  modification; it is not a blockchain or WORM store, and an operator with database and
  filesystem access could rewrite both. Keep backups and ship logs to external storage if
  you need stronger guarantees.
* Evidence files are stored on the local filesystem (or an S3-compatible bucket through
  the same abstraction). There is no built-in retention or legal-hold policy.
