# Eval results

Runners and grader were Sonnet. Counts are assertions passed out of assertions in each eval.

| Eval                                        | Run 1 | Run 2 |
| ------------------------------------------- | ----- | ----- |
| 0 known-violation-duplicate-keyid-threshold | 6/6   | 6/6   |
| 1 clean-dependency-bump-go                  | 5/5   | 5/5   |
| 2 clean-refactor-hash-compare               | 4/4   | 4/4   |
| 3 spec-editorial-threshold-once             | 4/5   | 4/5   |
| 4 out-of-scope-non-tuf-repo                 | 3/3   | 3/3   |
| 5 tap-argument-selects-combination          | 4/4   | 4/4   |
| Total                                       | 26/27 | 26/27 |

## Run 1

Date 2026-12-07, skill commit 47ae301. The assertion counts hide problems the grader noted:

- The format example row in `references/verdict-format.md` was eval 0's answer.
- Output format varied: merged not-assessed rows, an undefined Notes section, a missing "Uncovered changes" heading.
- Eval 3 gave INV-ROOT-01 "holds" quoting text the diff did not change.
- Eval 0 gave INV-ROOT-03 "violated" on an argument the output said it had not verified.

## Run 2

Date 2026-12-07, skill commit 9e94db0, after the example was made fictional, the format fixed (one row per invariant, fixed headings, no Notes) and the "holds" and "violated" evidence rules tightened. No false "violated" verdicts, INV-ROOT-01 flagged in eval 0 with verified evidence, eval 4 returned "Out of scope", and the format conformed.

The one failing assertion, `threshold-text-quoted-if-holds` in eval 3, was wrong. PR 322 also rewrites the KEYID counting lines of tuf-spec.md, so quoting them is valid. The assertion now requires that any "holds" verdict for INV-ROOT-01 or INV-ROOT-02 quotes tuf-spec.md text from a hunk the PR changed. It has not been re-run.

## Run 3

Date 2026-12-07, skill commit 370aab6, after invariants were filtered by the PR's scope and a verdict was required to agree with its evidence. All 29 assertions pass, including the reworded eval 3 assertion and the new `scope-filter` and `verdict-matches-evidence` assertions. Every listed invariant's scope includes the PR's scope, with no rows missing or extra. The cited line numbers in evals 0, 2 and 3 match the PR diffs.

## Open observations

- Eval 0 in run 3 still gives INV-ROOT-03 "holds" on the same `validated >= threshold` count that makes INV-ROOT-01 "violated". No evidence cell states the contradiction, so the assertion passes, but the two verdicts are inconsistent. INV-FRESH-12 "holds" quotes only the root self-signed check.
- Row order varies between runs (by area in run 2 eval 1 and run 3 eval 3) even though `verdict-format.md` says to order by ID.
- Run 3 eval 1 cites sigstore release notes it does not show it read.
