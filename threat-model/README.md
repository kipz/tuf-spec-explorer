# TUF threat model catalogue

`tuf-threat-model.json` holds attackers, threats, attack paths, invariants and TAP effects for the TUF specification. `schema.json` is a JSON Schema (draft 2020-12) of the same format for external consumers. The explorer validates the file with `src/threat-model/validate.ts`, which is the authority where the two differ.

## IDs

IDs are unique across all entity types, including effects. They are never reused.

| Entity | Pattern | Example |
| --- | --- | --- |
| Attacker | `ATK-<SLUG>` | `ATK-NETWORK` |
| Threat | `T-<SLUG>` | `T-ROLLBACK` |
| Attack path | `AP-<SLUG>` | `AP-ROLLBACK-MIRROR` |
| Invariant | `INV-<AREA>-<NN>` | `INV-ROOT-01` |
| Effect | `EFF-<NN>` | `EFF-01` |

`SLUG` is upper-case letters and digits, with parts joined by hyphens. `NN` is at least two digits. `AREA` is one of `ROOT`, `DELEG`, `FRESH` and `REPO`.

Every reference (a path's `threat`, `attacker` and `blockedBy`, an invariant's `threats`, an effect's `target` and `replacedBy`) must name an existing ID. An invariant's `introducedBy` TAPs must each have an `added` effect for it, and every `added` effect must be listed in the invariant's `introducedBy`.

## Review states

Every entity carries a `review` field.

| State | Fields | Meaning |
| --- | --- | --- |
| `unreviewed` | none | Drafted, not checked by a person. |
| `reviewed` | `by`, `date` (YYYY-MM-DD) | A person checked the entry against its sources. |
| `disputed` | `note` | A reviewer disagrees; the note says why. |

## Citations

Every entity except attack paths has a non-empty `source` list of citations.

| Kind | Fields | Points at |
| --- | --- | --- |
| `spec` | `anchor`, `excerpt`, optional `hash` | A section of the TUF specification at `specCommit`. |
| `tap` | `tap`, `section`, `excerpt`, optional `hash` | A section of a TAP at `tapsCommit`. |

`excerpt` is a verbatim quote from the cited section. `hash`, when present, is the lowercase hex SHA-256 of the whole cited section's text with whitespace runs collapsed (64 characters). The refresh skill writes it with `scrape_sources.py --write-catalogue-hashes` and reports any citation whose section has changed since.
