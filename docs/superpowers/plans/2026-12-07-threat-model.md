# TUF Threat Model Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a cited threat model and invariant catalogue for TUF 1.0.37 and its 21 TAPs, show it in the explorer from both the TAP side and the threat side, and add a local skill that reviews PRs against the invariants.

**Architecture:** A self-contained catalogue in `threat-model/` (JSON plus JSON Schema) is validated by a TypeScript validator alongside `tuf-spec-data.json`. Pure selectors resolve the invariant set and threat delta for a TAP selection. React components render them, and a skill under `.claude/skills/review-tuf-change/` applies the catalogue to a PR diff. The catalogue content comes from a 9-agent workflow, and the refresh scraper hashes the text each entry cites.

**Tech Stack:** React 19, TypeScript 5.7, Vite 6, Vitest 4, Python 3 (scraper, `unittest`), `gh` CLI, Claude Code Workflow tool.

**Spec:** `docs/superpowers/specs/2026-12-04-threat-model-design.md`

## Global Constraints

- No new runtime dependencies; no change to the CSP `<meta>` in `index.html`.
- `npm run validate-data && npm run typecheck && npm test -- --run && npm run lint && npm run test:skill` passes after every task.
- `tuf-spec-data.json` is not modified by this work.
- The catalogue never imports from or requires `tuf-spec-data.json`; only the explorer's cross-reference check reads both.
- Every attacker, threat, attack path, invariant and effect carries `review`; all workflow output starts as `{"state":"unreviewed"}`.
- Every invariant and effect has at least one citation. A claim with no citation is not written.
- IDs are stable and never reused: `ATK-<SLUG>`, `T-<SLUG>`, `AP-<SLUG>`, `INV-<AREA>-<NN>`, `EFF-<NN>`. Area codes are `ROOT`, `DELEG`, `FRESH` and `REPO`.
- User-facing text uses British spelling and the house style (no em-dashes, no hype words).
- Features outside Baseline "widely available" (View Transitions, CSS anchor positioning) are progressive enhancement; the panel works fully without them.
- Work goes to `main` after the user approves each push; run the Codex pre-push review before every push.

## Review Focus

1. **A URL that names an unknown threat** (`?threat=T-NOPE`, or a hand-edited value): the panel ignores it and shows the list. It must not crash or open an empty dialog. Test in Task 6.
2. **A threat with no recorded defence**, meaning no blocking invariant on any path: it must appear with an explicit "no defence recorded" marker. Hiding it would hide a gap. Test in Task 4.
3. **Turning on a TAP from browse mode whose dependencies are not selected:** the existing dependency warning appears, and the threat delta still renders. Test in Task 7.
4. **Long statements and citations on a narrow viewport** (this has caused overflow before): the text wraps and the page does not scroll horizontally. Check in Task 7 with a Playwright run at 360px.
5. **The review skill given a PR it can't scope** (a repo that isn't a TUF repo or a known client, or a docs-only change): it says the PR is out of scope or that nothing is covered. It must not give a verdict for every invariant. Covered by an eval case in Task 9.

---

## File Structure

| Path | Responsibility |
|---|---|
| `threat-model/tuf-threat-model.json` | The catalogue |
| `threat-model/schema.json` | JSON Schema (draft 2020-12) for non-TS consumers |
| `threat-model/README.md` | How to read entries, review status, ID rules |
| `src/threat-model/types.ts` | Catalogue types |
| `src/threat-model/validate.ts` | Shape validation, internal cross-references, conflict check |
| `src/threat-model/resolve.ts` | `resolveEffects`, `resolveInvariants`, `computeThreatDelta`, `threatNeighbourhood` |
| `src/threat-model/index.ts` | Loads and validates the catalogue for the app |
| `src/threat-model/*.test.ts` | Vitest tests |
| `scripts/validate-data.ts` | Extended: validates catalogue and cross-checks it against spec data |
| `src/hooks/useThreatParam.ts` | `?threat=` and `?view=` URL state |
| `src/components/Threats/*` | Panel, delta list, browse index, detail dialog, citation popover |
| `.claude/skills/refresh-tuf-data/scripts/scrape_sources.py` | Section hashing and catalogue drift report |
| `.claude/skills/review-tuf-change/` | Review skill, prompt, evals |

---

### Task 1: Catalogue types, validator and empty catalogue

**Files:**
- Create: `src/threat-model/types.ts`, `src/threat-model/validate.ts`, `src/threat-model/validate.test.ts`, `src/threat-model/index.ts`, `threat-model/tuf-threat-model.json`, `threat-model/schema.json`, `threat-model/README.md`
- Modify: `scripts/validate-data.ts`

**Interfaces:**
- Produces, in `types.ts`:

```ts
export type ReviewStatus =
  | { state: 'unreviewed' }
  | { state: 'reviewed'; by: string; date: string }   // date YYYY-MM-DD
  | { state: 'disputed'; note: string }
export type Citation =
  | { kind: 'spec'; anchor: string; excerpt: string; hash?: string }
  | { kind: 'tap'; tap: number; section: string; excerpt: string; hash?: string }
export type Scope = 'spec' | 'client' | 'repository-tooling'
export interface Attacker { id: string; name: string; capabilities: string[]; assumedNot: string[]; source: Citation[]; review: ReviewStatus }
export interface Threat { id: string; title: string; description: string; specAttack?: string; attackers: string[]; introducedBy?: number[]; source: Citation[]; review: ReviewStatus }
export interface AttackPath { id: string; threat: string; attacker: string; preconditions: string[]; steps: Array<{ text: string; blockedBy: string[] }>; review: ReviewStatus }
export interface Invariant { id: string; statement: string; scope: Scope[]; rationale: string; threats: string[]; source: Citation[]; constraints: string[]; checkGuidance: { violation: string; evidence: string }; examples?: Array<{ kind: 'cve' | 'advisory' | 'conformance-test'; ref: string; note: string }>; introducedBy?: number[]; review: ReviewStatus }
export interface InvariantEffect { id: string; kind: 'invariant'; type: 'added' | 'relaxed' | 'replaced' | 'removed'; target: string; taps: number[]; description: string; statement?: string; replacedBy?: string; source: Citation[]; review: ReviewStatus }
export interface ThreatEffect { id: string; kind: 'threat'; type: 'mitigates' | 'creates' | 'weakens'; target: string; taps: number[]; description: string; source: Citation[]; review: ReviewStatus }
export type Effect = InvariantEffect | ThreatEffect
export interface ThreatModel { formatVersion: 1; specVersion: string; tapsCommit: string; specCommit: string; attackers: Attacker[]; threats: Threat[]; attackPaths: AttackPath[]; invariants: Invariant[]; effects: Effect[]; noEffectTaps: Array<{ tap: number; reason: string }> }
```

- Produces, in `validate.ts`: `validateThreatModel(input: unknown): ThreatModel`, which throws `ValidationError` (re-exported from `src/data/validate.ts`), and `crossCheckThreatModel(model: ThreatModel): string[]`, which covers internal references only.
- Produces, in `index.ts`: `export const threatModel: ThreatModel`.

- [ ] **Step 1: Write the failing tests** in `validate.test.ts`, with a `minimalModel` fixture (one attacker, one threat, one path, one invariant, empty effects):
  - `accepts the minimal model`
  - `rejects an invariant with empty source`: throws, with a message containing `source`
  - `rejects an unknown review state`, for example `{state:'approved'}`
  - `rejects relaxed and replaced effects without statement`: `relaxed` needs `statement`; `replaced` needs `replacedBy`
  - `rejects effects with empty taps`
  - `crossCheck reports a path whose blockedBy names a missing invariant`: the result contains `AP-X` and `INV-ROOT-99`
  - `crossCheck reports an introducedBy invariant with no matching added effect`, and the reverse case
  - `crossCheck reports duplicate ids across entity types`

- [ ] **Step 2: Run** `npm test -- --run src/threat-model`. Expected: FAIL, with module not found.

- [ ] **Step 3: Implement the validator and cross-check.** Reuse the `require*` helpers by exporting them from `src/data/validate.ts`; don't copy them. Hash format, when present, is `/^[0-9a-f]{64}$/`.

- [ ] **Step 4: Write the empty catalogue.** `threat-model/tuf-threat-model.json` has `formatVersion: 1`, `specVersion: "1.0.37"`, `tapsCommit: "21efd9762c6bae5c6f61199d1fce7756c9dd18d2"`, `specCommit: "e2bc7d83"` resolved to its full SHA from the cache clone, and all arrays empty. Write `schema.json` to mirror `types.ts`. Write `README.md` to cover ID rules, review states and citation kinds.

- [ ] **Step 5: Extend `scripts/validate-data.ts`** to load `threat-model/tuf-threat-model.json` and run `validateThreatModel` and `crossCheckThreatModel`. Print `tuf-threat-model.json OK: N attackers, N threats, N paths, N invariants, N effects.`

- [ ] **Step 6: Run the global checks** (see Global Constraints). Expected: all pass, and `validate-data` prints both OK lines.

- [ ] **Step 7: Commit** with the message "Add threat model catalogue format and validator".

### Task 2: Cross-check against spec data, completeness and conflict rule

**Files:**
- Create: `src/threat-model/resolve.ts` (only `resolveEffects` in this task), `src/threat-model/resolve.test.ts`, `src/threat-model/conflicts.test.ts`
- Modify: `src/threat-model/validate.ts`, `scripts/validate-data.ts`

**Interfaces:**
- Consumes: the types from Task 1, and `SpecData` from `src/types.ts`.
- Produces:
  - `resolveEffects(effects: InvariantEffect[], active: Set<number>): { winner: InvariantEffect | null; conflict: InvariantEffect[] }`
  - `findUnresolvedConflicts(model: ThreatModel): Array<{ invariant: string; taps: number[] }>`
  - `crossCheckAgainstSpec(model: ThreatModel, spec: SpecData): string[]`, which lives in `validate.ts` but is imported only by `scripts/validate-data.ts`, so the app bundle and upstream consumers never need spec data.

- [ ] **Step 1: Write failing tests for `resolveEffects`:**
  - `no applicable effect gives null winner`
  - `single applicable effect wins`
  - `largest fully selected tap set wins`: TAP 8 relaxes, TAP 16 removes, combination [8,16] relaxes with statement S; selecting {8,16} picks the combination effect
  - `equal-size differing effects are a conflict`: both single-TAP effects are returned in `conflict`, and `winner` is null
  - `equal-size identical outcomes are not a conflict`: same `type` and `statement` counts as the same outcome

- [ ] **Step 2: Write failing tests for `findUnresolvedConflicts`:**
  - `reports the pair with no combination effect`: the result is `{invariant:'INV-ROOT-01', taps:[8,16]}`
  - `three taps: pairwise combinations do not resolve the triple`: TAPs 3, 8 and 16 have three different effects and all three pairs have combination effects that differ, so `[3,8,16]` is reported
  - `throws when more than 12 taps touch one invariant`, because the check enumerates subsets

- [ ] **Step 3: Write failing tests for `crossCheckAgainstSpec`:**
  - `effect taps must be toggleable taps`: TAP 9 is incorporated, so it is rejected
  - `invariant.constraints must be spec constraint ids or TAP-introduced ids`
  - `every spec.attacks string maps to exactly one threat.specAttack`: the result names the missing attack
  - `every toggleable tap has an effect or a noEffectTaps entry`
  - `spec citations anchor must be a spec constraint section or listed in a known-anchors set passed in`: the signature takes `specAnchors: Set<string>`, which `validate-data` builds by reading `.claude/skills/refresh-tuf-data/.cache/specification/tuf-spec.md` when present and skips with a printed notice when absent

- [ ] **Step 4: Run** `npm test -- --run src/threat-model`. Expected: the new tests FAIL.

- [ ] **Step 5: Implement.**
  - `resolveEffects` filters effects whose `taps` are all in `active`, takes those at the maximum `taps.length`, and compares the outcome `(type, statement ?? '', replacedBy ?? '')`.
  - `findUnresolvedConflicts` works per invariant: it takes the union `U` of TAPs across that invariant's effects, enumerates every subset of `U` of size 2 or more, and reports each subset where `resolveEffects` returns a non-empty `conflict`.
  - Wire `findUnresolvedConflicts` into `crossCheckThreatModel`, and wire `crossCheckAgainstSpec` into `validate-data`.

- [ ] **Step 6: Run the global checks.** Expected: all pass. The empty catalogue reports the 10 unmapped attacks and 15 TAPs with no effect.

  This is expected until Task 4, so in this task `validate-data` treats completeness as a warning when `threats.length === 0`, and as an error from Task 4 onwards. Add a test for that switch: `completeness is a warning only for an empty catalogue`.

- [ ] **Step 7: Commit** with the message "Validate threat model against spec data and reject unresolved TAP conflicts".

### Task 3: Section hashing in the refresh scraper

**Files:**
- Modify: `.claude/skills/refresh-tuf-data/scripts/scrape_sources.py`, `.claude/skills/refresh-tuf-data/scripts/test_scrape_sources.py`, `.claude/skills/refresh-tuf-data/SKILL.md`

**Interfaces:**
- Produces:
  - `split_tap_sections(text: str) -> dict[str, str]`: keys are Markdown heading text with leading `#`s removed, and values are bodies with whitespace collapsed.
  - `section_hash(body: str) -> str`: SHA-256 hex.
  - `check_catalogue(catalogue: dict, spec_sections: dict[str,str], tap_sections: dict[int, dict[str,str]]) -> Report`.
  - A `--write-catalogue-hashes PATH` flag that fills `hash` on every citation in place.
  - A new report group, `Threat model (threat-model/)`.

- [ ] **Step 1: Write failing tests:**
  - `test_split_tap_sections_headings`: uses the TAP 21 heading set `Abstract`, `Motivation`, `Specification`, `TUF metadata parameters:` and `Security Analysis`
  - `test_section_hash_ignores_whitespace_runs`
  - `test_check_catalogue_flags_changed_section`: the stored hash differs from the current one, and the report names the invariant ID
  - `test_check_catalogue_flags_missing_section`: the cited anchor is gone, so the report says the section is missing; it must not count as clean
  - `test_check_catalogue_flags_missing_hash`: a citation with no hash is reported as "not yet hashed"
  - `test_check_catalogue_empty_extraction_is_failure`: `tap_sections[21] == {}` while the catalogue cites TAP 21, so it is reported as an extraction failure, not as clean (this follows the test file's existing rule about empty extractions)

- [ ] **Step 2: Run** `npm run test:skill`. Expected: the new tests FAIL.

- [ ] **Step 3: Implement.** `main()` reads `threat-model/tuf-threat-model.json` when it exists, and its absence is a no-op. `--write-catalogue-hashes` rewrites the file with `json.dumps(indent=2, ensure_ascii=False)` plus a trailing newline, then runs `npx prettier --write` on it.

- [ ] **Step 4: Run** `npm run test:skill` and the global checks. Expected: PASS.

- [ ] **Step 5: Update SKILL.md.** Step 1's report description gains the threat-model group, with one paragraph on when to write catalogue hashes: at creation, and again at review.

- [ ] **Step 6: Commit** with the message "Hash catalogue citations and report threat model drift".

### Task 4: Produce the threat model with the expert workflow

This task produces data. Its "test" is the validator from Tasks 1 to 3 together with a citation spot check.

**Files:**
- Create: `threat-model/work/{root,deleg,fresh,repo}.json` (reviewer output, later removed), and the populated `threat-model/tuf-threat-model.json`

**Interfaces:**
- Consumes: the schema and `README.md` from Task 1, the cache clones under `.claude/skills/refresh-tuf-data/.cache/`, and `src/tuf-spec-data.json`.

- [ ] **Step 1: Load the `workflow-authoring` skill** before writing the script.

- [ ] **Step 2: Write and run the workflow.** It has 9 agents in three phases: Review, Verify and Synthesise.

  Reviewer areas and their TAPs:

  | Area | Spec sections | TAPs |
  |---|---|---|
  | `ROOT` (root and keys) | root role, keys, signatures, key management | 8, 9, 12, 17, 18, 20, 21 |
  | `DELEG` (delegation and targets) | targets, delegations, target search | 3, 13, 15, 19 |
  | `FRESH` (freshness) | snapshot, timestamp, consistent snapshots, client update steps 5.3 to 5.5, the rollback, freeze and fast-forward attacks | 10, 16 |
  | `REPO` (repositories, mirrors, network, versions) | the repository, mirrors, download steps, the endless data and malicious mirror attacks | 4, 5, 6, 7, 11, 14 |

  TAPs 1 and 2 go into `noEffectTaps`, with the reason "Process TAP; governs the TAP process, not the protocol".

  Each reviewer gets this brief:
  - The attacker model in the spec's goals section is the starting point.
  - Write schema-conformant JSON to `threat-model/work/<area>.json`.
  - Cite every claim with an exact excerpt.
  - Phrase each invariant so a diff can be judged against it, and give `checkGuidance` for it.
  - Mark everything `unreviewed`.
  - Do not invent CVEs: include an `examples` entry only with a URL the agent fetched.

  Each verifier re-reads the cited text for every item and returns confirmed, corrected or rejected, with the reason. Rejected items are removed.

  The synthesiser:
  - merges the four areas, removes duplicate attackers and threats, and assigns final IDs;
  - maps each of the 10 `spec.attacks` to exactly one threat;
  - adds combination effects for every set that `findUnresolvedConflicts` would report, citing both TAPs.

- [ ] **Step 3: Run** `npm run validate-data`. Expected: both OK lines, with no completeness warnings. Fix the data where it fails, and never loosen a check.

- [ ] **Step 4: Spot-check citations yourself.** Pick 10 random citations (`python3 -c` with `random.sample`) and confirm each excerpt appears verbatim in the cached source. Expected: 10 of 10. Any miss is a reason to re-run that area's verifier.

- [ ] **Step 5: Run** `python3 .claude/skills/refresh-tuf-data/scripts/scrape_sources.py --offline --write-catalogue-hashes threat-model/tuf-threat-model.json`, then the scraper without the flag. Expected: the threat-model group reports no drift and no unhashed citations.

- [ ] **Step 6: Delete `threat-model/work/`,** then run the global checks.

- [ ] **Step 7: Commit** with the message "Add TUF 1.0.37 threat model and invariants (unreviewed)". Report the counts by area to the user and ask them to start the area review.

### Task 5: Resolver selectors

**Files:**
- Modify: `src/threat-model/resolve.ts`, `src/threat-model/resolve.test.ts`

**Interfaces:**
- Consumes: `resolveEffects` (Task 2).
- Produces:

```ts
export interface ResolvedInvariant { invariant: Invariant; status: 'base' | 'added' | 'relaxed' | 'replaced' | 'removed' | 'conflict'; statement: string; effect: InvariantEffect | null; conflict: InvariantEffect[] }
export function resolveInvariants(model: ThreatModel, active: Set<number>): ResolvedInvariant[]
export type ThreatStatus = 'created' | 'weakened' | 'mitigated' | 'unchanged'
export interface ThreatDeltaRow { threat: Threat; status: ThreatStatus; effects: ThreatEffect[]; defended: boolean }
export function computeThreatDelta(model: ThreatModel, active: Set<number>): ThreatDeltaRow[]
export interface ThreatNeighbourhood { threat: Threat; attackers: Attacker[]; paths: AttackPath[]; invariants: Invariant[]; effectsByTap: Map<string, ThreatEffect[]> }  // key is taps.join('+')
export function threatNeighbourhood(model: ThreatModel, threatId: string): ThreatNeighbourhood | null
export function invariantCounts(rows: ResolvedInvariant[]): { base: number; added: number; relaxed: number; replaced: number; removed: number }
```

- [ ] **Step 1: Write failing tests:**
  - `resolveInvariants excludes introducedBy invariants until their added effect applies`
  - `resolveInvariants uses effect.statement for relaxed`
  - `resolveInvariants uses the replacing invariant's statement for replaced`
  - `resolveInvariants surfaces conflict status instead of picking one`, using a fixture that bypasses the validator
  - `computeThreatDelta with no taps lists base threats only, all unchanged`
  - `computeThreatDelta status is the worst applicable effect`: mitigated by 8 and weakened by 16 gives `weakened`, and both effects are listed
  - `created threats appear only when their creating tap set is selected`
  - `combination effects apply only when every tap in the set is selected`
  - `defended is false when no path step has a blockedBy invariant in force`. This is Review Focus item 2: the row must still be returned.
  - `threatNeighbourhood returns null for an unknown id`
  - `threatNeighbourhood groups effects by tap set key`

  Ranking: `created` is worse than `weakened`, which is worse than `mitigated`, which is worse than `unchanged`.

- [ ] **Step 2: Run** `npm test -- --run src/threat-model/resolve`. Expected: FAIL.

- [ ] **Step 3: Implement.** For `defended`, a row is defended when at least one path for the threat has a step whose `blockedBy` contains an invariant whose resolved status is not `removed`.

- [ ] **Step 4: Run** the global checks. Expected: PASS.

- [ ] **Step 5: Commit** with the message "Resolve invariants and threat delta for a TAP selection".

### Task 6: URL state for threats

**Files:**
- Create: `src/hooks/useThreatParam.ts`, `src/hooks/useThreatParam.test.ts`

**Interfaces:**
- Produces:
  - `parseThreatParams(search: string, knownIds: Set<string>): { view: 'delta' | 'browse'; threat: string | null }`
  - `useThreatParam(knownIds: Set<string>): { view; threat; setView(v): void; openThreat(id: string | null): void }`

  The hook writes with `history.replaceState`, keeps `?taps=` as it is (as `useActiveTaps` already does), and listens to `popstate`.

- [ ] **Step 1: Write failing tests** for `parseThreatParams`:
  - `defaults to delta and no threat`
  - `reads view=browse`
  - `ignores an unknown view value`
  - `ignores an unknown threat id` (Review Focus 1)
  - `accepts a known threat id`

- [ ] **Step 2: Run the tests.** Expected: FAIL.

- [ ] **Step 3: Implement** the parser and the hook.

- [ ] **Step 4: Run the tests and lint.** Expected: PASS.

- [ ] **Step 5: Commit** with the message "Keep threat view and open threat in the URL".

### Task 7: Threat panel UI

**Files:**
- Create in `src/components/Threats/`:
  - `ThreatPanel.tsx`: the mode switch and both modes
  - `ThreatDeltaList.tsx`
  - `ThreatIndex.tsx`
  - `ThreatDialog.tsx`: `<dialog>`, `showModal()`, Escape closes
  - `CitationPopover.tsx`: the `popover` attribute and `popovertarget`
  - `ReviewBadge.tsx`
- Modify:
  - `src/App.tsx`: render `ThreatPanel` in `<main>` after `SecurityImpactSection`, and show it when no TAPs are selected as well
  - `src/styles.css`
  - `src/components/Header/DisclaimerBanner.tsx`
  - `README.md`

**Interfaces:**
- Consumes: everything from Task 5, `useThreatParam` (Task 6), `computeActiveInteractions` and `safeHref`, and `toggle` from `useActiveTaps`.
- `ThreatPanel` props: `{ model: ThreatModel; spec: SpecData; activeTaps: Set<number>; onToggleTap(n: number): void }`.

- [ ] **Step 1: Build delta mode.**
  - Each row shows a status chip, the threat title, and each responsible TAP set.
  - A set of two or more TAPs links to its interaction card. The match is `interaction.taps` equal to the effect's `taps` as sets.
  - A row where `defended === false` shows the text "No defence recorded".
  - The footer reads "Invariants in force: N base, +N added, N relaxed, N replaced, N removed", from `invariantCounts`.
  - The status is in the chip's text, not only its colour.

- [ ] **Step 2: Build browse mode and the dialog.**
  - The index lists all threats, including `introducedBy` threats, each labelled with the TAPs that create it.
  - Opening a threat calls `openThreat(id)`. The dialog shows the neighbourhood: attackers, paths with their blocking invariants, and effects grouped by TAP set.
  - Each TAP has a toggle button that calls `onToggleTap`.
  - Citations use `CitationPopover`, with links through `safeHref`. Spec links go to the spec URL plus `#anchor`. TAP links go to the TAP URL from spec data.

- [ ] **Step 3: Apply the web platform features.**
  - Wrap mode and threat changes in `document.startViewTransition` when it exists and `prefers-reduced-motion` is not set.
  - Put `container-type: inline-size` on the panel, and use `@container` rules to stack the delta rows below 480px.
  - Style rows with `:has(.chip-weakened, .chip-created)`.
  - Position the popover with `position-anchor` inside `@supports (anchor-name: --a)`, and fall back to default popover placement.
  - Long text wraps (`overflow-wrap: anywhere`), using the same rules as the constraint card fix.

- [ ] **Step 4: Mark review status, and update the banner and README.**
  - Every unreviewed item shows `ReviewBadge`, with the text "Unreviewed".
  - The disclaimer banner adds one sentence saying the threat model is machine-generated and under review.
  - The README gains a short "Threat model" section and appendix links.

- [ ] **Step 5: Verify in the browser** with the `run` skill or Playwright (`npm run dev`):
  1. No TAPs selected: base threats are listed.
  2. Select TAPs 4 and 16: the delta changes, and each row names its TAPs.
  3. Open a threat: the URL gains `?threat=`. Reload, and the dialog reopens.
  4. Load `?threat=T-NOPE`: the list shows and there is no dialog (Review Focus 1).
  5. In browse mode, turn on a TAP with a non-empty `dependencies` list while its dependencies are off: the dependency warning shows (Review Focus 3).
  6. At 360px width: no horizontal scroll (Review Focus 4).
  7. Keyboard only: open, move through and close the dialog.

  Take screenshots of steps 2, 3 and 6, and record the results in the task report.

- [ ] **Step 6: Run the global checks** and `npm run build`. Report the gzip size change of the main bundle. If it grows by more than 40 KB gzip, switch `src/threat-model/index.ts` to a dynamic `import()` when the panel first renders.

- [ ] **Step 7: Commit** with the message "Show threat delta and threat browser in the explorer".

### Task 8: Review status workflow for James

**Files:**
- Create: `scripts/review-area.ts`
- Modify: `package.json`, adding the script `"review-area": "tsx scripts/review-area.ts"`, and `threat-model/README.md`

**Interfaces:**
- Produces: `npm run review-area -- <AREA> --by "<name>"`.
  - It marks every entity whose ID carries `<AREA>` as `{state:'reviewed', by, date}`, using today's date. For threats, attackers and paths (which have no area in their ID), it uses those referenced only by that area's invariants.
  - `--dispute <ID> --note "<text>"` sets `disputed` on a single entity.
  - It then runs the scraper hash re-check, and exits non-zero if any reviewed entry's citation hash differs from current upstream.

- [ ] **Step 1: Write a failing test,** `src/threat-model/review-area.test.ts`. Extract the pure function `applyAreaReview(model, area, by, date): ThreatModel` and test:
  - `marks only that area's invariants and effects`
  - `leaves disputed entries disputed`
  - `marks a shared threat reviewed only when every area citing it is reviewed`

- [ ] **Step 2: Run the test.** Expected: FAIL.

- [ ] **Step 3: Implement** `applyAreaReview` and the CLI.

- [ ] **Step 4: Run the tests and the global checks.** Expected: PASS.

- [ ] **Step 5: Commit** with the message "Add per-area review command for the threat model".

### Task 9: Review skill and evaluation

**Files:**
- Create: `.claude/skills/review-tuf-change/SKILL.md`, `.claude/skills/review-tuf-change/references/verdict-format.md`, `.claude/skills/review-tuf-change/evals/evals.json`

**Interfaces:**
- Consumes: `threat-model/tuf-threat-model.json` only. Reading `src/tuf-spec-data.json` `tapSupport` is optional, and the report states when it was used.
- Input: a PR URL, plus an optional `--taps 4,16`.
- Output, defined in `verdict-format.md`:
  - a scope line;
  - the TAPs used and where they came from (argument, diff, or `tapSupport`);
  - a table of invariants with columns `ID | verdict (holds / violated / not assessed) | evidence (file:line, quote) | review status`;
  - an "Uncovered changes" list;
  - an "Out of scope" result as the alternative to the table.

- [ ] **Step 1: Write SKILL.md.**
  - Steps: fetch the diff with `gh pr diff`; classify the scope by repo (`theupdateframework/specification` is `spec`, `theupdateframework/taps` is `spec`, a known client repo is `client`, and repository tools such as tuf-on-ci and rstuf are `repository-tooling`); resolve TAPs; load the invariants in force using the same rule as `resolveInvariants`, described in prose so the skill doesn't depend on the TypeScript; then judge each invariant.
  - Rules:
    - "not assessed" is the default when the diff doesn't touch the invariant's area;
    - "holds" needs quoted evidence;
    - never give a verdict for an invariant with `review.state` `disputed` without saying so.

- [ ] **Step 2: Write `evals.json`** with at least 5 cases, each pinned to a commit SHA with the expected verdicts:
  - a known violation (a historical client fix whose parent commit violated a freshness or threshold invariant; find one with `gh search prs` in python-tuf or go-tuf, linked from a GHSA advisory);
  - two clean changes (dependency bump, refactor);
  - one spec editorial PR (#322 "Only define THRESHOLD once": expected all holds or not assessed, no violations);
  - one out-of-scope PR (Review Focus 5).

- [ ] **Step 3: Run the evals** with the skill-creator evaluation tooling, as the refresh skill did. Expected: the known violation is flagged with the right invariant ID, there are no false "violated" verdicts, and the out-of-scope case returns "Out of scope". Record the results in `evals/` and fix the skill until they pass.

- [ ] **Step 4: Run the global checks.**

- [ ] **Step 5: Commit** with the message "Add review-tuf-change skill with evals".

---

## Self-review notes

- **Spec coverage:** catalogue and schema (Task 1); conflict rule and cross-checks (Task 2); hashes written at creation and checked at review (Tasks 3, 4, 8); 9-agent workflow (Task 4); both explorer views, the URL, web platform features and the review markers (Tasks 6, 7); area-level review (Task 8); portable skill and evals (Task 9); publishing to `main` (Global Constraints).
- **Area review:** the design doc doesn't name a mechanism for it. Task 8 is my addition, because without it the review status can only be changed by hand-editing JSON.
