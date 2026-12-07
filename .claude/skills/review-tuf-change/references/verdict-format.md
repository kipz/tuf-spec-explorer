# Verdict format

Output for a PR review, in this order.

## 1. Scope line

```
Scope: <spec | client | repository-tooling>, <owner/repo>#<number> at <headRefOid short SHA>
```

For a PR outside TUF, use `Scope: out-of-scope` and the repository, then see "Out of scope" below.

## 2. TAPs used

One line naming the TAPs and where they came from:

```
TAPs: 4, 16 (argument)
TAPs: 8 (diff: the PR adds rotate-file handling)
TAPs: 12, 15 (tapSupport in src/tuf-spec-data.json)
TAPs: none (baseline only)
```

Say so if `src/tuf-spec-data.json` was read.

## 3. Invariant table

One row per invariant in force. Order by ID. Rows with "not assessed" may be collapsed into a single line listing their IDs when there are more than ten, but violated and holds rows are always listed in full.

| ID | Verdict | Evidence | Review status |
| --- | --- | --- | --- |
| INV-ROOT-01 | violated | `tuf/client/updater.py:1406` `validated = validated + 1` counts every valid signature, so one key signing twice meets a threshold of 2 | unreviewed |
| INV-FRESH-01 | not assessed | diff does not touch timestamp handling | unreviewed |

- Verdict is exactly `holds`, `violated` or `not assessed`.
- Evidence for `holds` and `violated` is `file:line` and a quote. `not assessed` gives a short reason or nothing.
- Review status is the invariant's `review.state`: `unreviewed`, `reviewed` or `disputed`. For `disputed`, add the note to the evidence cell.
- A conflict between effects is reported in the evidence cell with the effect IDs.
- If a TAP effect removed or replaced an invariant, list it after the table: `Out of force: INV-X-NN (removed by EFF-NN)`.

## 4. Uncovered changes

A list of files or hunks that no invariant in force covers, one line each with a reason. Write "None" if the invariants cover the whole diff.

## Out of scope

For a PR outside TUF, replace sections 2 to 4 with:

```
Out of scope: <owner/repo> is not a TUF specification, TAP, client or repository tool. No invariants assessed.
```
