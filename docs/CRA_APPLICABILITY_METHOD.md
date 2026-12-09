# CRA applicability, classification and release gate: method

This document explains exactly what the engine decides, which words of Regulation
(EU) 2024/2847 it cites for each decision, and what it deliberately does not
decide. Every citation below was taken from the official text published on
EUR-Lex (CELEX 32024R2847, OJ L, 10.12.2024):
<https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng>.

The engine is deterministic. It reads the facts a person declared, applies a
fixed rule list, and returns the reading together with the rule, the citation and
an outcome for each step. No model, no heuristics beyond an explicit keyword
suggestion, and no hidden inference.

## What the engine is not

- It is not a legal opinion and not a conformity assessment. The output is a
  preliminary reading that a named reviewer must confirm.
- It does not decide that a product is compliant, and it does not certify
  anything. Certification, where required, is performed by notified bodies or
  under a European cybersecurity certification scheme.
- It does not read Annex I essential requirements. Those are tracked separately
  in the compliance module, where each requirement has its own evidence state.
- It does not guess a category. If the declared category text resembles Annex III
  or Annex IV entries that were not selected, the result is `needs_review` with
  the candidates named, not an automatic classification.

## Scope screening

The rules run in this order. The first one that applies ends the screening.

| # | Condition | Reading | Citation |
|---|---|---|---|
| 1 | Any declared exclusion (medical device, IVD, vehicles, aviation, marine equipment, spare part, national security/defence/classified) | out of scope | Article 2 |
| 2 | Not placed on the EU market | out of scope | Article 2(1); Article 3 "making available on the market" |
| 3 | Free and open-source and not supplied in the course of a commercial activity | out of scope | Article 2(1), recital 18, Article 24 |
| 4 | No data connection and no remote data processing | out of scope | Article 2(1) |
| 5 | Otherwise | in scope | Article 2(1) |

Rule 3 and rule 4 are the two that most often need a second look, so both carry an
open question in the result. The exclusion in rule 1 applies to the whole product,
never to one component inside it, and the engine says so.

`confidence` is `high` when the fact that decided the rule is a yes/no answer the
user declared, `medium` when the rule depends on how a commercial activity is
characterised, and `low` when the result needs review.

## Operator role

| Role | What the engine records | Citation |
|---|---|---|
| Manufacturer | Obligations of Articles 13 and 14, including reporting | Article 13, Article 14 |
| Importer, distributor | Obligations of Articles 17 and 18; the manufacturer of record has to be confirmed | Article 17, Article 18 |
| Open-source software steward | Light-touch regime; Articles 13 and 14 do not apply in the same way | Article 24 |

An unrecognised role produces `unknown_role` and drops confidence to `low` rather
than mapping obligations that do not exist.

## Classification

| Declared Annex category | Classification | Citation |
|---|---|---|
| Annex IV entry | `critical` | Annex IV, item *n* |
| Annex III, class II entry | `important_class_ii` | Annex III, class II, item *n* |
| Annex III, class I entry | `important_class_i` | Annex III, class I, item *n* |
| None declared | `default` | Article 6, Article 7, Annex III, Annex IV |
| None declared, but the category text matches annex keywords | `needs_review` | Annex III, Annex IV |

The category catalogue is seeded from the annexes with the verbatim category name,
the item number, the annex and class, the EUR-Lex source URL and the document
version. Seeding is idempotent and keyed on a stable code, so re-running it never
duplicates rows.

Annex III categories describe the *core functionality* of a product. A library
embedded in a product does not by itself move the product into a category, which
is why the engine records `missing_information` when no category is declared
instead of defaulting to "not important".

## Conformity route

| Situation | Route proposed | Citation |
|---|---|---|
| Critical (Annex IV) | European cybersecurity certification scheme under Article 8(1); the Article 32(3) procedures apply where Article 8(1) conditions are not met | Article 32(4) |
| Important class II | EU-type examination (module B + C) or full quality assurance (module H) or a certification scheme at assurance level at least "substantial" | Article 32(3) |
| Important class I, harmonised standards/common specifications/scheme applied in full | Internal control (module A) or any other Article 32(1) procedure | Article 32(1)-(2) |
| Important class I, standards not applied or applied only in part | EU-type examination (module B + C) or full quality assurance (module H) | Article 32(2) |
| Important class I, FOSS with Article 31 documentation public at placing on the market | Internal control (Article 32(1) procedures) | Article 32(5) |
| Default | Internal control (module A) | Article 32(1) |
| Classification unsettled | No route proposed | Article 32 |

Two deliberate choices:

- When the answer to "were harmonised standards applied?" is unknown, the engine
  takes the conservative branch (EU-type examination) and records the missing
  information, rather than assuming the cheaper route.
- For class II FOSS the engine still proposes EU-type examination but records an
  open question citing Article 32(5), because that paragraph covers Annex III
  categories generally and the reading should be confirmed legally rather than
  assumed by the tool.

## Review and versioning

Each screening is stored as a new version. The previous version is kept, so the
reasoning behind an earlier decision remains readable after the facts change. A
screening starts as `pending`; `approved`, `rejected` and `changes_requested`
require the `report:approve` permission and record the reviewer and the notes.

Nothing in the product treats a `pending` screening as a decision. The release gate
reports "no approved CRA screening" in that case.

## Release gate

The gate evaluates a policy against live data. Each check returns `pass`, `warn`,
`fail` or `not_applicable` with the reason and, where the check reflects a
regulatory obligation, the citation.

| Check | Fails when | Citation |
|---|---|---|
| SBOM present | The policy requires an SBOM and none is recorded for the product | Annex I, Part II(1) — identify and document vulnerabilities and components, including by drawing up a software bill of materials |
| SBOM scanned | The policy requires an analysed SBOM and the newest one has no scan timestamp | Annex I, Part II(3) — apply effective and regular tests and reviews of the security of the product |
| Open critical findings | Count exceeds the policy ceiling | Annex I, Part II(2) — address and remediate vulnerabilities without delay |
| Open high findings | Count exceeds the policy ceiling | Annex I, Part II(2) |
| Known exploited findings | Count exceeds the policy ceiling | Annex I, Part II(2) |
| Overdue remediation | An open task is past its due date (when the policy requires it) | Annex I, Part II(2) |
| CRA requirement coverage | Evidence coverage of the requirement catalogue is below the policy minimum | Article 31 and Annex VII — technical documentation including the vulnerability handling processes |
| CRA screening approved by a reviewer | No screening is recorded, or the current one is still `pending`, `rejected` or `changes_requested`. A warning, never a failure: the decision to ship stays with the organisation | Organisation policy |

Decision:

- `blocked` when any check failed. A blocked assessment cannot be approved; the
  API returns `422`.
- `ready_with_accepted_risks` when nothing failed, the gate raised warnings and the
  caller recorded an accepted risk with a reason.
- `ready` when nothing failed.
- `approved` after an authorised person approves it, with the approver and the
  notes recorded in the audit trail.

The evaluated checks are stored with the assessment. Changing the policy later does
not rewrite the basis of an approved release.

## Limitations

- Annex I essential requirements are tracked in the compliance module, not here.
- Harmonised standards are not enumerated; the engine only records whether the
  organisation says it applied them.
- Annex III/IV category assignment is declared by the user from a verbatim
  catalogue. The keyword suggestion is a prompt to look, never a decision.
- The release gate is an engineering control. Passing it is not a declaration of
  conformity and does not replace a conformity assessment procedure.
- Microenterprise and SME provisions (Article 33) and open-source steward
  obligations are described at the level needed to route the work, not assessed.
