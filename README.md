# TUF Spec Explorer

**[Live Demo](https://kipz.github.io/tuf-spec-explorer/)**

An interactive single-page application for exploring how [TUF Augmentation Proposals (TAPs)](https://github.com/theupdateframework/taps) modify the constraints defined by [The Update Framework (TUF) specification](https://theupdateframework.github.io/specification/latest/).

![TUF Spec Explorer](docs/demo.gif)

Toggle any combination of 15 TAPs and see how the spec constraints change, which TAPs interact (synergies, tensions, conflicts), dependency warnings, security impacts, and implementation coverage across 18 TUF client libraries — all computed in real time. The sidebar also lists 4 TAPs already incorporated into the spec (TAPs 6, 9, 10, 11).

The current selection round-trips through the URL — share `?taps=4,19` with a colleague and they'll land on the same view.

> **Note:** the live URL uses the project's previous name (`tuf-spec-explorer`); the source repo is now `tuf-tap-explorer`.

## Threat model

The explorer includes a threat model of the TUF specification: attackers, threats, attack paths, the invariants that block them, and how each TAP changes them. The threat panel has two views:

- **From TAPs** lists the threats created, weakened or mitigated by the selected TAPs against the base spec, and counts the invariants in force. With no TAPs selected it lists the base threat model.
- **Browse threats** lists every threat. Opening one shows its attackers, attack paths, blocking invariants and every TAP that affects it, with a button to turn each TAP on.

The open threat is kept in the URL (`?threat=T-ROLLBACK`), so a link points at a specific finding. The catalogue is machine-generated and under review: every entry not yet checked by a person is marked "Unreviewed".

## Building and Running Locally

**Prerequisites:** Node.js (v18+) and npm.

```bash
# Install dependencies
npm install

# Start the dev server (with hot reload)
npm run dev

# Or build for production
npm run build

# Preview the production build
npm run preview

# Run linter, typecheck, tests, and data validation
npm run lint
npm run typecheck
npm test
npm run validate-data
```

The dev server runs at `http://localhost:5173` by default.

## Tech Stack

- **React 19** with TypeScript 5.7
- **Vite 6** for bundling and dev server
- Plain CSS with custom properties for theming

---

## Appendix: Data Model

All TAP and constraint data lives in [`src/tuf-spec-data.json`](src/tuf-spec-data.json). The TypeScript interfaces are defined in [`src/types.ts`](src/types.ts).

### Top-Level Structure

```
SpecData
├── spec              # Base TUF spec metadata (v1.0.37)
│   ├── roles         # root, targets, snapshot, timestamp
│   ├── attacks[]     # Attacks TUF mitigates
│   └── constraints{} # 13 base spec constraints (C-KEYID, C-DELEG, C-POUF, etc.)
├── incorporatedTaps  # 4 TAPs already merged into the spec (6, 9, 10, 11)
├── taps[]            # 15 toggleable TAPs with constraint changes and security impacts
├── tapInteractions[] # 42 cross-TAP interactions (synergies, tensions, conflicts, compounds)
├── implementations[] # TUF client libraries with TAP support tracking
└── processTaps[]     # Process-oriented TAPs (1, 2) not modeled as constraint changes
```

### Key Entities

**Tap** — A single TAP with its status, dependencies, constraint changes, and security impact.

| Field | Description |
|---|---|
| `tap` | TAP number |
| `status` | `Accepted`, `Draft`, `Rejected`, or `Deferred` |
| `dependencies` | TAP numbers this TAP depends on |
| `requiresMajorBump` | Whether adoption requires a spec v2.x |
| `constraintChanges[]` | How this TAP adds, removes, or relaxes constraints |
| `securityImpact` | What attacks are mitigated and how |

**Constraint** — A base TUF spec constraint (e.g. `C-DELEG`, `C-THRESH`).

| Field | Description |
|---|---|
| `id` | Identifier like `C-KEYID` |
| `description` | Full constraint text |
| `specSection` | Section in the TUF spec (e.g. `4.2`) |

**ConstraintChange** — How a TAP modifies a constraint.

| Field | Description |
|---|---|
| `type` | `added`, `removed`, or `relaxed` |
| `constraintId` | Which constraint is affected |
| `before` / `after` | The constraint text before and after the change |

**TapInteraction** — An emergent effect when two or more TAPs are active together.

| Field | Description |
|---|---|
| `taps` | Array of 2–4 TAP numbers involved |
| `type` | `synergy`, `tension`, `conflict`, or `compound` |
| `severity` | `info`, `warning`, or `breaking` |
| `constraintEffects[]` | Additional constraint changes caused by the interaction |

There are 42 interactions total: 11 synergies, 20 tensions, 2 conflicts, and 9 compound effects. Compound effects involve 3+ TAPs and capture emergent behaviour (e.g. the "AND-delegation ratchet" from TAPs 3+8+20).

**Implementation** — A TUF client library with its TAP support matrix.

| Field | Description |
|---|---|
| `id` | Unique identifier (e.g. `python-tuf`) |
| `name` | Display name |
| `language` | Implementation language |
| `githubUrl` | Link to the GitHub repository |
| `status` | `active`, `pre-production`, `alpha`, or `archived` |
| `tier` | `core` (theupdateframework org), `third-party`, `sigstore`, or `system` |
| `specVersion` | TUF spec version targeted |
| `conformancePercent` | Optional conformance test pass rate |
| `tapSupport[]` | Array of `{ tap, level, notes? }` — which TAPs are supported and at what level (`full` or `partial`) |
| `notes` | Optional description |

Implementations are grouped by tier in the UI. When TAPs are toggled, each implementation card shows which active TAPs it supports (green) or doesn't (red), and the summary bar reports how many implementations fully cover the selected TAP combination.

### Constraint Resolution

When TAPs are toggled in the UI, constraints are resolved as follows:

1. Start with the 13 base spec constraints (all `unchanged`).
2. Apply each active TAP's `constraintChanges` — status becomes `modified`, `removed`, or `new`.
3. Apply any `constraintEffects` from active interactions.
4. Flag dependency violations and incompatibilities.
5. Compute implementation coverage — for each implementation, check its `tapSupport` against the active TAPs.

### Threat Model Catalogue

The threat model lives in [`threat-model/tuf-threat-model.json`](threat-model/tuf-threat-model.json), with a JSON Schema in [`threat-model/schema.json`](threat-model/schema.json). [`threat-model/README.md`](threat-model/README.md) explains how to read entries, review status and ID rules. The TypeScript types are in [`src/threat-model/types.ts`](src/threat-model/types.ts), and the resolution rules for a TAP selection are in [`src/threat-model/resolve.ts`](src/threat-model/resolve.ts).

### Resources Used to Generate the Data Model

The data model was constructed by analyzing the following primary sources:

- [TUF Specification v1.0.37](https://theupdateframework.github.io/specification/latest/) — the base constraints and role definitions
- [TAP repository](https://github.com/theupdateframework/taps) — individual TAP documents:
  - [TAP 6](https://github.com/theupdateframework/taps/blob/master/tap6.md) — Include Specification Version in Metadata (incorporated)
  - [TAP 9](https://github.com/theupdateframework/taps/blob/master/tap9.md) — Mandatory Metadata Signing Schemes (incorporated)
  - [TAP 10](https://github.com/theupdateframework/taps/blob/master/tap10.md) — Remove Native Compressed Metadata (incorporated)
  - [TAP 11](https://github.com/theupdateframework/taps/blob/master/tap11.md) — Using POUFs for Interoperability (incorporated)
  - [TAP 3](https://github.com/theupdateframework/taps/blob/master/tap3.md) — Multi-role Delegations
  - [TAP 4](https://github.com/theupdateframework/taps/blob/master/tap4.md) — Multiple Repository Consensus
  - [TAP 5](https://github.com/theupdateframework/taps/blob/master/tap5.md) — Setting URLs for roles in the root metadata file
  - [TAP 7](https://github.com/theupdateframework/taps/blob/master/tap7.md) — Conformance Testing
  - [TAP 8](https://github.com/theupdateframework/taps/blob/master/tap8.md) — Key rotation and explicit self-revocation
  - [TAP 12](https://github.com/theupdateframework/taps/blob/master/tap12.md) — Improving keyid flexibility
  - [TAP 13](https://github.com/theupdateframework/taps/blob/master/tap13.md) — User Selection of the Top-Level Targets Files Through Mapping Metadata
  - [TAP 14](https://github.com/theupdateframework/taps/blob/master/tap14.md) — Managing TUF Versions
  - [TAP 15](https://github.com/theupdateframework/taps/blob/master/tap15.md) — Succinct Hashed Bin Delegations
  - [TAP 16](https://github.com/theupdateframework/taps/blob/master/tap16.md) — Snapshot Merkle Trees
  - [TAP 17](https://github.com/theupdateframework/taps/blob/master/tap17.md) — Remove Signature Wrapper from the TUF Specification
  - [TAP 18](https://github.com/theupdateframework/taps/blob/master/tap18.md) — Ephemeral identity verification using sigstore's Fulcio for TUF developer key management
  - [TAP 19](https://github.com/theupdateframework/taps/blob/master/tap19.md) — Content Addressable Targets
  - [TAP 20](https://github.com/theupdateframework/taps/blob/master/tap20.md) — Self-Revocation
  - [TAP 21](https://github.com/theupdateframework/taps/blob/master/tap21.md) — ML-DSA Signing Scheme for TUF Metadata

- TUF implementation repositories — TAP support and conformance data was gathered from:
  - [python-tuf](https://github.com/theupdateframework/python-tuf) — Python (core)
  - [go-tuf v2](https://github.com/theupdateframework/go-tuf) — Go (core)
  - [tuf-js](https://github.com/theupdateframework/tuf-js) — TypeScript (core)
  - [rust-tuf](https://github.com/theupdateframework/rust-tuf) — Rust (core)
  - [tough (AWS)](https://github.com/awslabs/tough) — Rust (third-party)
  - [php-tuf](https://github.com/php-tuf/php-tuf) — PHP (third-party)
  - [hackage-security](https://github.com/haskell/hackage-security) — Haskell (third-party)
  - [tuf-browser](https://github.com/freedomofpress/tuf-browser) — TypeScript (third-party)
  - [DataDog/go-tuf](https://github.com/DataDog/go-tuf) — Go (third-party)
  - [sigstore-go](https://github.com/sigstore/sigstore-go) — Go (sigstore)
  - [sigstore-java](https://github.com/sigstore/sigstore-java) — Java (sigstore)
  - [sigstore-ruby](https://github.com/sigstore/sigstore-ruby) — Ruby (sigstore)
  - [sigstore-rust](https://github.com/sigstore/sigstore-rust) — Rust (sigstore)
  - [Notary](https://github.com/notaryproject/notary) — Go (system, archived)
  - [TUF-on-CI](https://github.com/theupdateframework/tuf-on-ci) — Python (system)
  - [RSTUF](https://github.com/repository-service-tuf/repository-service-tuf) — Python (system)
  - [Uptane](https://github.com/uptane/aktualizr) — C++ (system)
  - [TAF](https://github.com/openlawlibrary/taf) — Python (system)

The constraint extraction, TAP interaction analysis, security impact summaries, and implementation TAP support data were generated with the assistance of Claude (Anthropic), using the above sources as input context. The data was then reviewed for correctness against the source material.
