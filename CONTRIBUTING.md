# Contributing to CRA Compass

## Ground rules

* **No paid services.** A change must not introduce a required API key, subscription or
  hosted LLM. Optional integrations must degrade gracefully.
* **No invented intelligence or law.** Vulnerability data must come from a named public
  source with provenance. CRA requirements must quote EUR-Lex material with a source URL
  and a verification date.
* **No mock implementations.** If something cannot be implemented reliably, document the
  limitation instead of faking behaviour.

## Workflow

1. Create a branch from `main`.
2. Make the change with tests.
3. Run the full local gate:

   ```bash
   cd backend && .venv/bin/python -m pytest && .venv/bin/ruff check app tests && .venv/bin/mypy
   cd ../frontend && npm run lint && npm run typecheck && npm run test
   ```

4. Update documentation that the change invalidates (`docs/`, `README.md`).
5. Open a pull request describing the behaviour change, the evidence that it works
   (test names, commands, screenshots for UI changes) and any new limitation.

## Code style

### Backend

* Type hints everywhere; `mypy` must stay clean.
* Pydantic models for all request and response bodies.
* Raise the shared errors in `app/core/errors.py` rather than returning ad-hoc JSON.
* Organisation scoping is mandatory: every query filters on `organisation_id`, and
  cross-tenant access must return `404` (not `403`) so existence is not leaked.
* Record an audit event for state changes that matter to compliance.
* Keep functions small; put domain logic in `app/services/`, not in routers.

### Frontend

* TypeScript strict; no `any` unless unavoidable and commented.
* Server components fetch data; client components handle interaction with TanStack Query.
* Every list view needs loading, empty and error states, plus pagination.
* No dead buttons: if a control is not wired, remove it.

## Commit messages

`area: imperative summary` — for example `sbom: reject SPDX documents without packages`
or `ui: show KEV badge on vulnerability detail`. Keep the body focused on why.

## Security

* Never commit secrets, `.env` files or database dumps.
* Report vulnerabilities privately to the maintainers rather than in a public issue.
* New file upload paths need size limits, extension allow-lists, content validation and a
  test that proves malformed input is rejected.

## Licensing

Contributions are accepted under the Apache-2.0 licence in `LICENSE`.
