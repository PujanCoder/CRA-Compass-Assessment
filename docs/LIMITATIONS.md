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
  worker is required or shipped. Long scans block the request that triggers them; the
  scheduled cycle and `POST /system/sync/run` move that work to a thread and record it as
  a `background_jobs` row, but there is still no durable queue.
* The scheduler is a single-process loop. The database job guard prevents two concurrent
  cycles per organisation, but running several API replicas means every replica has its
  own loop; enable it on one replica only, or use the endpoint with external cron.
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

## Continuous intelligence

* The contextual risk score is a CRA Compass prioritisation model (`cra-compass-contextual-v1`).
  It is not CVSS, EPSS or a regulator-recognised metric, and its weights are a product
  decision recorded in settings, not a standard.
* Attack-surface paths follow SBOM dependency edges. They are hypotheses for triage; the UI
  and the API label them as such. Nothing here proves an attacker can reach a component.
* Reachability analysis is static and best-effort: it reads imports and simple call sites in
  Python, JavaScript/TypeScript, Java, Go and PHP source files inside an uploaded ZIP. It
  does not parse every language, does not follow dynamic dispatch, and does not execute the
  code. Runtime reachability is never claimed.
* Remediation verification compares versions. A verified task means "the installed version
  is at or above the published fix, or the component is gone" — not "the product is safe".
* The assistant answers only the question shapes it advertises, using stored records. It is
  deterministic and does not generalise; unsupported questions get a capability message
  rather than an invented answer.
* Risk snapshots are appended on manual recompute and on scheduled sync cycles. A sync run
  through `POST /vulnerabilities/sync` does not write a snapshot, so the trend chart stays
  flat until a snapshot is taken.

## CRA applicability and the release gate

* The screening is a reading of Regulation (EU) 2024/2847 produced from declared facts, not a
  legal opinion. It does not decide compliance, does not certify, and does not replace the
  Article 32 conformity assessment procedure. See `docs/CRA_APPLICABILITY_METHOD.md` for every
  rule and its citation.
* Annex III/IV categories are selected by the user from a verbatim catalogue. The keyword
  suggestion only raises `needs_review` with the candidates named; it never classifies.
* Harmonised standards, common specifications and certification schemes are not enumerated.
  The engine records whether the organisation says it applied them, and takes the conservative
  Article 32(2) route when the answer is unknown.
* Annex I essential requirements are tracked in the compliance module, not in the screening.
* The release gate is an engineering control with organisation-defined thresholds. A blocked
  release is not a legal finding and an approved release is not a declaration of conformity.
  Approval is a human action with `report:approve`; the gate never approves itself.
* A gate decision stores the checks it evaluated. Later policy changes do not rewrite it, so a
  historical approval can be read against the thresholds that existed at the time.

## Data handling

* Evidence integrity uses SHA-256 digests plus an append-only audit trail. This detects
  modification; it is not a blockchain or WORM store, and an operator with database and
  filesystem access could rewrite both. Keep backups and ship logs to external storage if
  you need stronger guarantees.
* Evidence files are stored on the local filesystem (or an S3-compatible bucket through
  the same abstraction). There is no built-in retention or legal-hold policy.
