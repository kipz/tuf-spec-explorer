# TUF threat model catalogue

`tuf-threat-model.json` holds attackers, threats, attack paths, invariants and TAP effects for the TUF specification. `schema.json` is a JSON Schema (draft 2020-12) of the same format for external consumers. The explorer validates the file with `src/threat-model/validate.ts`, which is the authority where the two differ.

## IDs

IDs are unique across all entity types, including effects. They are never reused.

| Entity      | Pattern           | Example              |
| ----------- | ----------------- | -------------------- |
| Attacker    | `ATK-<SLUG>`      | `ATK-NETWORK`        |
| Threat      | `T-<SLUG>`        | `T-ROLLBACK`         |
| Attack path | `AP-<SLUG>`       | `AP-ROLLBACK-MIRROR` |
| Invariant   | `INV-<AREA>-<NN>` | `INV-ROOT-01`        |
| Effect      | `EFF-<NN>`        | `EFF-01`             |

`SLUG` is upper-case letters and digits, with parts joined by hyphens. `NN` is at least two digits. `AREA` is one of `ROOT`, `DELEG`, `FRESH` and `REPO`.

Every reference (a path's `threat`, `attacker` and `blockedBy`, an invariant's `threats`, an effect's `target` and `replacedBy`) must name an existing ID. An invariant's `introducedBy` TAPs must each have an `added` effect for it, and every `added` effect must be listed in the invariant's `introducedBy`.

## Review states

Every entity carries a `review` field.

| State        | Fields                    | Meaning                                         |
| ------------ | ------------------------- | ----------------------------------------------- |
| `unreviewed` | none                      | Drafted, not checked by a person.               |
| `reviewed`   | `by`, `date` (YYYY-MM-DD) | A person checked the entry against its sources. |
| `disputed`   | `note`                    | A reviewer disagrees; the note says why.        |

### Reviewing an area

`npm run review-area -- <AREA> --by "<name>"` marks the unreviewed entries of one area as reviewed, dated today. An invariant belongs to the area in its ID, and an effect follows its target. A threat belongs to every area with an invariant that lists it or blocks a step of one of its attack paths. Attack paths follow their threat, and attackers follow the threats and paths they appear on. A threat, path or attacker becomes reviewed only once all of its areas are reviewed, where an area counts as reviewed when every invariant in it is reviewed or disputed. Entries that no area covers are left alone and their IDs are printed, so you can review them by hand.

`npm run review-area -- --dispute <ID> --note "<text>"` marks one entry disputed. Disputed entries stay disputed when an area is reviewed.

Both forms run the scraper's hash check before writing anything. The check fetches current upstream text, because a review should confirm each citation against the text as it is now. It fails if a reviewed entry cites a section that has changed, is missing or has no hash, or whose excerpt no longer appears in it. It also fails if the check cannot run, for example when `python3` is missing, the fetch fails or the scraper's report has no threat model group. On any failure the command exits non-zero and leaves the catalogue unchanged.

Add `--offline` to compare against the cached clones instead, for example without network access. The command prints a warning, because that check does not show the citations match current upstream text.

## Citations

Every entity except attack paths has a non-empty `source` list of citations.

| Kind   | Fields                                       | Points at                                           |
| ------ | -------------------------------------------- | --------------------------------------------------- |
| `spec` | `anchor`, `excerpt`, optional `hash`         | A section of the TUF specification at `specCommit`. |
| `tap`  | `tap`, `section`, `excerpt`, optional `hash` | A section of a TAP at `tapsCommit`.                 |

`excerpt` is a verbatim quote from the cited section. A TAP section is the text under one Markdown heading up to the next heading of any level, so a subsection is its own section and a citation names the heading directly above its excerpt. `hash`, when present, is the lowercase hex SHA-256 of the whole cited section's text with whitespace runs collapsed (64 characters). The refresh skill writes it with `scrape_sources.py --write-catalogue-hashes` and reports any citation whose section has changed since.
