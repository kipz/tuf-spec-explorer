# TUF threat model and security invariants

## Intent

The explorer shows what each TAP changes in the TUF spec, but it says almost nothing about security. Each TAP lists which of the spec's ten named attacks it mitigates, and that is all. There is no threat model for TUF or its TAPs anywhere, so nobody can see which spec mechanisms defend against which threats, or what a TAP combination makes weaker.

This work has three parts:

1. A threat model of TUF spec 1.0.37 and all 21 TAPs (15 toggleable, 4 incorporated, 2 process), produced by a team of security-reviewer agents and then reviewed by James.
2. A catalogue of security invariants derived from it. Its main consumers are agents that review PRs against the spec, the TAP repo and client implementations. For now they run locally from this repo. Later they should run in upstream TUF CI.
3. Additions to the explorer so a person can browse the threat model and see how the spec and TAPs relate to it, from either direction.

## Goals

- A threat model that names attackers, what each needs, the attack paths, and which spec mechanisms and invariants stop each path, every claim cited to spec or TAP text.
- An invariant catalogue that an agent can apply to a diff: each invariant is a checkable statement with scope, source and check guidance.
- Invariants that change with TAPs, in the same way constraints already do: a TAP can add, relax, replace or remove an invariant.
- In the explorer, two ways in:
  - **From TAPs**: select TAPs as today, and a threat panel shows the change against the base spec (threats newly mitigated, threats created, defences weakened) and the invariant set in force.
  - **From a threat**: pick a threat and see every spec mechanism, TAP and invariant that touches it.
- A local review skill that takes a PR URL and reports each applicable invariant as holding, violated or not assessed, with evidence.
- Source tracking, so the refresh skill can flag invariants whose cited spec or TAP text has moved.

## Non-goals

- Running in upstream CI now. The catalogue and skill are built so they can be moved there later, but no GitHub Action or upstream PR is part of this work.
- Threat-modelling the implementations themselves. Implementations are in scope only as the subject of invariant checks.
- Rewriting existing analysis in `tuf-spec-data.json` (constraint changes, interactions, `tapSupport`). The threat model references it and does not change it.
- New runtime dependencies or changes to the page's content security policy.

## Anti-goals

These would make the work a failure even if it technically ran:

- Invariants or threat claims with no citation to spec or TAP text. An uncited invariant gives a reviewing agent false confidence, which is worse than having no invariant.
- Machine-generated analysis shown as reviewed when no human has reviewed it.
- A review skill that reports "holds" when it did not actually check. "Not assessed" must be a normal, expected answer.
- Invariants worded so loosely that any diff passes, or so specifically that they only fit one implementation's code.
- Coupling the catalogue to the explorer so that upstream cannot adopt it without the app.

## Approaches

Three ways to hold the expert output were considered. The question was what both the explorer and the review agents read.

| | A. Structured catalogue (chosen) | B. Prose documents, catalogue extracted | C. Extend `tuf-spec-data.json` |
|---|---|---|---|
| Source of truth | One validated JSON file | Markdown per area and per TAP | The existing data file |
| Explorer and agents read | The same file | The extracted JSON | The data file |
| Human review | Reasoning sits in text fields, which is less pleasant to read | Easiest to read | Same as A |
| Drift risk | One source | Prose and extraction drift; every edit needs re-extraction | One source |
| Upstream adoption | Take the file as is | Take the docs, re-run extraction | Has to bring the explorer's data model |

James picked A. B was rejected because two sources drift and the explorer's relationships would depend on extraction being right. C was rejected because it ties the invariants to the explorer.

The explorer view was chosen from three mockups (a threat by feature matrix, linked columns, and a threat delta in the current explorer). James picked the threat delta, with a second way in that starts from a threat.

## Deliverables

### 1. Threat model catalogue

A new top-level `threat-model/` directory, kept separate from `src/` so it can be copied upstream as a unit (my call on the location):

- `threat-model/tuf-threat-model.json`: the catalogue.
- `threat-model/schema.json`: a JSON Schema for it, so non-TypeScript consumers (upstream CI, Python tooling) can validate it.
- `threat-model/README.md`: what the catalogue is, how to read an invariant, and its review status.

The TypeScript types and a validator also go in `src/data/`, following the pattern of `validate.ts`. `npm run validate-data` covers both files.

#### Content model

The entities and their links:

```mermaid
erDiagram
  ATTACKER ||--o{ THREAT : "can carry out"
  THREAT ||--o{ ATTACK_PATH : "realised by"
  ATTACK_PATH }o--o{ INVARIANT : "blocked by"
  INVARIANT }o--o{ SPEC_CONSTRAINT : "expresses"
  TAP_EFFECT }o--|| INVARIANT : "adds / relaxes / replaces / removes"
  TAP_EFFECT }o--|| THREAT : "mitigates / creates / weakens"
```

- **Attacker**: a capability class, taken from the attacker model in the spec's goals section, extended where the experts find it incomplete. Examples: network attacker, compromised mirror, holder of k compromised keys for role R, compromised repository infrastructure. Each has the capabilities it is assumed to have and the ones it is assumed not to have.
- **Threat**: an outcome an attacker wants, such as a client installing an older target. Each of the spec's ten attacks (`spec.attacks`) is a threat, with a `specAttack` field that holds the exact string so existing `securityImpact.mitigates` data links up. The experts add threats the spec's list does not name.
- **Attack path**: the concrete steps an attacker takes, the preconditions, and which invariants block which step.
- **Invariant**: see below.
- **TAP effect**: a record of how one TAP, or a combination of TAPs, changes a threat or an invariant. Each record has a type, a target ID, a `taps` array (one number for a single TAP, several for a combination effect), a description and a citation. The catalogue identifies combinations by their own TAP set instead of pointing into `tapInteractions`, because those records have no IDs and upstream will not have that file. The explorer links a combination effect to every interaction card whose `taps` equal that set (my call).

IDs are stable strings (`ATK-…`, `T-…`, `INV-…`) and are never reused. Cross-references to `tuf-spec-data.json` use its existing keys: constraint IDs such as `C-THRESH`, TAP numbers, and attack strings.

#### Invariant shape

Each invariant has:

| Field | Purpose |
|---|---|
| `id` | Stable, area-prefixed, e.g. `INV-ROOT-03` |
| `statement` | One sentence, phrased so a diff can be judged against it |
| `scope` | One or more of `spec`, `client`, `repository-tooling` |
| `rationale` | Why it exists, in terms of the threats and attack paths it blocks |
| `threats` | Threat IDs it defends |
| `source` | Spec section anchors and/or TAP numbers with section names, plus a short quoted excerpt |
| `sourceHash` | Hash of each cited section's text, written by the refresh skill |
| `constraints` | Related `tuf-spec-data.json` constraint IDs |
| `checkGuidance` | What a violating change looks like, and what evidence shows the invariant still holds |
| `examples` | Optional known-bad cases: CVEs, advisories, conformance test names |
| `review` | `unreviewed`, `reviewed` (with reviewer and date) or `disputed` (with note) |

Every entity type (attacker, threat, attack path, invariant, TAP effect) carries the same `review` field, so the explorer can mark any unreviewed item (my call).

The set in force for a TAP combination is the base invariants plus the effects of the selected TAPs, plus any combination effects whose TAP set is fully selected. Effects do not silently override each other (my call):

- **Invariants**: for each invariant, the validator considers every set of TAPs (of any size) whose single-TAP effects on that invariant differ. Each such set must have a combination effect for exactly that set, stating the result. Without one, `validate-data` fails. When resolving a selection, the combination effect for the largest fully selected set wins over smaller ones, and two equally large conflicting sets are themselves a validation error. This means the review skill never judges a diff against a resolution order nobody chose.
- **Threats**: the panel shows every effect side by side (for example, mitigated by TAP 8 and weakened by TAP 16), and the threat's summary status is the worst of them.

### 2. Producing the threat model

A workflow of at most 9 agents (the session guideline is under 10):

```mermaid
flowchart LR
  subgraph Review
    R1[Root and keys]
    R2[Delegation and targets]
    R3[Freshness: snapshot, timestamp, rollback]
    R4[Repositories, mirrors, network, crypto]
  end
  R1 --> V1[Verify]
  R2 --> V2[Verify]
  R3 --> V3[Verify]
  R4 --> V4[Verify]
  V1 & V2 & V3 & V4 --> S[Synthesise]
```

- Each reviewer covers its area of the spec and every TAP that touches that area. Each one reads the spec and TAP text from the refresh skill's cache, together with `tuf-spec-data.json`.
- Each reviewer writes entries in the catalogue schema. A claim without a citation is dropped.
- Each verifier works adversarially: it re-reads the cited text for every threat, path, invariant and TAP effect, and it marks each item as confirmed, corrected or rejected.
- The synthesiser merges the four areas, removes duplicate attackers and threats, assigns final IDs, and resolves cross-area references. A TAP that touches several areas, such as TAP 4 or TAP 13, is the obvious place for these references.
- Everything leaves the workflow with `review: unreviewed`. James reviews one area at a time and approves it as a whole, which marks every entry in the area as reviewed. He can mark individual entries `disputed` with a note (my call, because James is the only reviewer). No separate review page is built.
- The explorer shows the review status, and the review skill reports it with every verdict.
- Unreviewed content is published as it is merged. Work goes straight to `main` and deploys to GitHub Pages, with unreviewed entries marked as such (James's decision, because he is the only user for now).

The refresh skill's provenance approach extends to the catalogue. Source hashes are written when the workflow produces an entry, so drift during the review period is caught. When an entry is marked reviewed, its hashes are re-checked against current upstream text (my call).

### 3. Explorer additions

A threat panel in the main view alongside the existing sections, with two modes that share one URL state.

**From TAPs (delta mode).** With TAPs selected, the panel lists, against the base spec:

```
Selected: TAP 4, TAP 16
created    Repo map tampering                     (TAP 4)
weakened   Mix-and-match: snapshot no longer      (TAP 16)
           lists every targets file
unchanged  Key compromise: threshold signing
Invariants in force: 31 base, +3 added, 1 relaxed
```

(The figures are illustrative.)

- Each entry names the TAP or interaction responsible.
- A combination effect that comes from an interaction and from no single TAP is shown as its own entry, linked to the interaction card.
- With no TAPs selected, the panel lists the base threat model.

**From a threat (browse mode).** A threat index lets you pick any threat and see:
- the attackers able to carry it out and the attack paths;
- the spec mechanisms and invariants that block each path;
- every TAP that mitigates, creates or weakens it, whether or not that TAP is selected.

Selecting one of those TAPs from here turns it on in the sidebar.

**Shared behaviour**
- The open threat is stored in the URL alongside the existing TAP selection, so a link points at a specific finding.
- Spec and TAP citations link out through the existing `safe-href` guard.
- Unreviewed entries carry a visible marker, and the disclaimer banner text is extended to cover the threat model.

#### Web platform features

These are my calls. All of them work under the current CSP and add no dependencies:

- `<dialog>` for the threat detail view: the browser handles focus trapping and Escape.
- The `popover` attribute for invariant and citation previews on hover or focus.
- The View Transitions API for switching between delta and browse mode and between threats, behind a check that the browser supports it, and switched off under `prefers-reduced-motion`.
- Container queries, so the panel's layout follows its own width. The panel then works in both the main column and a narrow viewport.
- `:has()` to style a threat row according to the state of its children (for example, a threat with any weakened defence), instead of adding classes in JavaScript.
- `URLSearchParams` and `history.replaceState` for state, extending what `useActiveTaps` already does.
- CSS anchor positioning for popovers where supported, with ordinary positioning as the fallback.

Anything outside the Baseline "widely available" set is progressive enhancement: the panel has to be fully usable without it.

Accessibility follows the existing keyboard and contrast work: every interaction can be done from the keyboard, and the mitigates, creates and weakens states are carried by text as well as colour.

### 4. Review skill

`.claude/skills/review-tuf-change/`:

- **Input:** a PR URL from `theupdateframework/specification`, `theupdateframework/taps`, or a client repo listed in `implementations[]`.
- **Steps:**
  1. Read the diff with `gh`.
  2. Work out the scope: spec, client or repository tooling.
  3. Work out which TAPs are relevant: from an explicit TAP list passed as input, otherwise from TAP numbers and TAP-specific fields in the diff. When the skill runs in this repo it may also read the client's `tapSupport` from `tuf-spec-data.json` as an optional extra source, and it says when it did.
  4. Load the invariant set in force for those TAPs and that scope.
  5. Judge the diff against each invariant.
- **Output:** a verdict for each invariant (holds, violated or not assessed), with evidence (file and line, quoted text), each invariant's review status, and a list of changed areas no invariant covers.
- **Portability:** the skill needs only `threat-model/`, a PR URL and, optionally, a TAP list. `tuf-spec-data.json` is never required, so the skill can later be moved into an upstream workflow.
- **Evaluation:** an evaluation set of past PRs and advisories where the right answer is known, run with the skill-creator evaluation tooling as for `refresh-tuf-data`. It includes at least one known violation, several known-clean changes, and one PR that touches nothing the invariants cover.

### 5. Refresh skill changes

`scrape_sources.py` hashes the spec and TAP sections each invariant cites, and reports drift for each invariant in a new section of the report. There are tests for both the empty-extraction case and the malformed-input case, in line with the existing test file's focus on failure behaviour.

## Constraints

- No new runtime dependencies. The CSP in `index.html` does not change, and the catalogue is bundled.
- Bundle growth should be justified; the catalogue may be large enough that it should be loaded lazily when the panel first opens (left to the builder).
- `npm run validate-data && npm run typecheck && npm test && npm run lint` must pass, and CI must run the new validator.
- British spelling and the house writing style apply to all catalogue text, since it is user-facing.
- Commits and pushes need James's approval.

## Left to the builder

- Exact component breakdown and file names under `src/components/`.
- Whether the catalogue is bundled or lazily imported.
- The internal prompt wording for each workflow agent, within the areas and rules above.
- The exact JSON Schema shape, within the fields listed above.
- Which past PRs and advisories make up the review skill's evaluation set, as long as it covers the cases listed.
- Also: add `.superpowers/` to `.gitignore`.
