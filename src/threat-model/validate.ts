import {
  ValidationError,
  isObject,
  isString,
  isNumber,
  requireArray,
  requireField,
  requireNumber,
  requireObject,
  requireOneOf,
  requireString,
} from '../data/validate'
import type { SpecData } from '../types'
import { resolveEffects } from './resolve'
import type {
  Attacker,
  AttackPath,
  Citation,
  Effect,
  Invariant,
  InvariantEffect,
  ReviewStatus,
  Scope,
  Threat,
  ThreatModel,
} from './types'

export { ValidationError }

const SCOPES = ['spec', 'client', 'repository-tooling'] as const
const EXAMPLE_KINDS = ['cve', 'advisory', 'conformance-test'] as const
const INVARIANT_EFFECT_TYPES = ['added', 'relaxed', 'replaced', 'removed'] as const
const THREAT_EFFECT_TYPES = ['mitigates', 'creates', 'weakens'] as const
const HASH_RE = /^[0-9a-f]{64}$/
const SLUG = '[A-Z0-9]+(?:-[A-Z0-9]+)*'
const ATTACKER_ID_RE = new RegExp(`^ATK-${SLUG}$`)
const THREAT_ID_RE = new RegExp(`^T-${SLUG}$`)
const PATH_ID_RE = new RegExp(`^AP-${SLUG}$`)
const INVARIANT_ID_RE = /^INV-(ROOT|DELEG|FRESH|REPO)-\d{2,}$/
const EFFECT_ID_RE = /^EFF-\d{2,}$/
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/

// Keyed by schema.json $defs name; a test keeps the schema's id patterns in step.
export const ID_PATTERNS: Record<string, RegExp> = {
  attacker: ATTACKER_ID_RE,
  threat: THREAT_ID_RE,
  attackPath: PATH_ID_RE,
  invariant: INVARIANT_ID_RE,
  effect: EFFECT_ID_RE,
}

function obj(raw: unknown, path: string): Record<string, unknown> {
  if (!isObject(raw)) throw new ValidationError(path, 'expected object')
  return raw
}

// schema.json sets additionalProperties: false; checking input keys against the built object catches typos the same way.
function exact<T extends object>(o: Record<string, unknown>, path: string, out: T): T {
  for (const key of Object.keys(o)) {
    if (!(key in out)) throw new ValidationError(path ? `${path}.${key}` : key, 'unknown property')
  }
  return out
}

function stringArray(o: Record<string, unknown>, path: string, key: string): string[] {
  return requireArray(o, path, key).map((v, i) => {
    if (!isString(v)) throw new ValidationError(`${path}.${key}[${i}]`, 'expected string')
    return v
  })
}

function requireTap(o: Record<string, unknown>, path: string, key: string): number {
  const v = requireNumber(o, path, key)
  if (!Number.isInteger(v)) throw new ValidationError(`${path}.${key}`, 'expected integer')
  return v
}

function tapArray(o: Record<string, unknown>, path: string, key: string, nonEmpty: boolean): number[] {
  const arr = requireArray(o, path, key).map((v, i) => {
    if (!isNumber(v) || !Number.isInteger(v)) {
      throw new ValidationError(`${path}.${key}[${i}]`, 'expected integer')
    }
    return v
  })
  if (nonEmpty && arr.length === 0) throw new ValidationError(`${path}.${key}`, 'must not be empty')
  // Effect resolution ranks tap sets by length, so a repeated tap would outrank the real set.
  if (new Set(arr).size !== arr.length) throw new ValidationError(`${path}.${key}`, 'duplicate tap')
  return arr
}

function optionalTaps(o: Record<string, unknown>, path: string, key: string): number[] | undefined {
  return key in o ? tapArray(o, path, key, true) : undefined
}

function requireId(o: Record<string, unknown>, path: string, re: RegExp): string {
  const id = requireString(o, path, 'id')
  if (!re.test(id)) throw new ValidationError(`${path}.id`, `"${id}" does not match ${re}`)
  return id
}

function validateReview(raw: unknown, path: string): ReviewStatus {
  const o = obj(raw, path)
  const state = requireOneOf(o, path, 'state', ['unreviewed', 'reviewed', 'disputed'] as const)
  if (state === 'unreviewed') return exact(o, path, { state })
  if (state === 'disputed') return exact(o, path, { state, note: requireString(o, path, 'note') })
  const date = requireString(o, path, 'date')
  if (!DATE_RE.test(date)) throw new ValidationError(`${path}.date`, `expected YYYY-MM-DD, got "${date}"`)
  return exact(o, path, { state, by: requireString(o, path, 'by'), date })
}

function validateCitation(raw: unknown, path: string): Citation {
  const o = obj(raw, path)
  const kind = requireOneOf(o, path, 'kind', ['spec', 'tap'] as const)
  const excerpt = requireString(o, path, 'excerpt')
  let hash: string | undefined
  if ('hash' in o) {
    hash = requireString(o, path, 'hash')
    if (!HASH_RE.test(hash)) throw new ValidationError(`${path}.hash`, 'expected 64 lowercase hex characters')
  }
  const withHash = hash === undefined ? {} : { hash }
  if (kind === 'spec') return exact(o, path, { kind, anchor: requireString(o, path, 'anchor'), excerpt, ...withHash })
  return exact(o, path, { kind, tap: requireTap(o, path, 'tap'), section: requireString(o, path, 'section'), excerpt, ...withHash })
}

function sources(o: Record<string, unknown>, path: string): Citation[] {
  const arr = requireArray(o, path, 'source')
  if (arr.length === 0) throw new ValidationError(`${path}.source`, 'must not be empty')
  return arr.map((c, i) => validateCitation(c, `${path}.source[${i}]`))
}

function validateAttacker(raw: unknown, path: string): Attacker {
  const o = obj(raw, path)
  return exact(o, path, {
    id: requireId(o, path, ATTACKER_ID_RE),
    name: requireString(o, path, 'name'),
    capabilities: stringArray(o, path, 'capabilities'),
    assumedNot: stringArray(o, path, 'assumedNot'),
    source: sources(o, path),
    review: validateReview(requireField(o, path, 'review'), `${path}.review`),
  })
}

function validateThreat(raw: unknown, path: string): Threat {
  const o = obj(raw, path)
  const threat: Threat = {
    id: requireId(o, path, THREAT_ID_RE),
    title: requireString(o, path, 'title'),
    description: requireString(o, path, 'description'),
    attackers: stringArray(o, path, 'attackers'),
    source: sources(o, path),
    review: validateReview(requireField(o, path, 'review'), `${path}.review`),
  }
  if ('specAttack' in o) threat.specAttack = requireString(o, path, 'specAttack')
  const introducedBy = optionalTaps(o, path, 'introducedBy')
  if (introducedBy) threat.introducedBy = introducedBy
  return exact(o, path, threat)
}

function validateAttackPath(raw: unknown, path: string): AttackPath {
  const o = obj(raw, path)
  return exact(o, path, {
    id: requireId(o, path, PATH_ID_RE),
    threat: requireString(o, path, 'threat'),
    attacker: requireString(o, path, 'attacker'),
    preconditions: stringArray(o, path, 'preconditions'),
    steps: requireArray(o, path, 'steps').map((s, i) => {
      const sp = `${path}.steps[${i}]`
      const so = obj(s, sp)
      return exact(so, sp, { text: requireString(so, sp, 'text'), blockedBy: stringArray(so, sp, 'blockedBy') })
    }),
    review: validateReview(requireField(o, path, 'review'), `${path}.review`),
  })
}

function validateInvariant(raw: unknown, path: string): Invariant {
  const o = obj(raw, path)
  const guidance = requireObject(o, path, 'checkGuidance')
  const gp = `${path}.checkGuidance`
  const inv: Invariant = {
    id: requireId(o, path, INVARIANT_ID_RE),
    statement: requireString(o, path, 'statement'),
    scope: requireArray(o, path, 'scope').map((s, i) => {
      if (!SCOPES.includes(s as Scope)) {
        throw new ValidationError(`${path}.scope[${i}]`, `expected one of ${SCOPES.join(', ')}`)
      }
      return s as Scope
    }),
    rationale: requireString(o, path, 'rationale'),
    threats: stringArray(o, path, 'threats'),
    source: sources(o, path),
    constraints: stringArray(o, path, 'constraints'),
    checkGuidance: exact(guidance, gp, {
      violation: requireString(guidance, gp, 'violation'),
      evidence: requireString(guidance, gp, 'evidence'),
    }),
    review: validateReview(requireField(o, path, 'review'), `${path}.review`),
  }
  if (inv.scope.length === 0) throw new ValidationError(`${path}.scope`, 'must not be empty')
  if ('examples' in o) {
    inv.examples = requireArray(o, path, 'examples').map((e, i) => {
      const ep = `${path}.examples[${i}]`
      const eo = obj(e, ep)
      return exact(eo, ep, {
        kind: requireOneOf(eo, ep, 'kind', EXAMPLE_KINDS),
        ref: requireString(eo, ep, 'ref'),
        note: requireString(eo, ep, 'note'),
      })
    })
  }
  const introducedBy = optionalTaps(o, path, 'introducedBy')
  if (introducedBy) inv.introducedBy = introducedBy
  return exact(o, path, inv)
}

function validateEffect(raw: unknown, path: string): Effect {
  const o = obj(raw, path)
  const base = {
    id: requireId(o, path, EFFECT_ID_RE),
    target: requireString(o, path, 'target'),
    taps: tapArray(o, path, 'taps', true),
    description: requireString(o, path, 'description'),
    source: sources(o, path),
    review: validateReview(requireField(o, path, 'review'), `${path}.review`),
  }
  const kind = requireOneOf(o, path, 'kind', ['invariant', 'threat'] as const)
  if (kind === 'threat') {
    return exact(o, path, { ...base, kind, type: requireOneOf(o, path, 'type', THREAT_EFFECT_TYPES) })
  }
  const type = requireOneOf(o, path, 'type', INVARIANT_EFFECT_TYPES)
  const effect: Effect = { ...base, kind, type }
  if (type === 'relaxed') effect.statement = requireString(o, path, 'statement')
  if (type === 'replaced') effect.replacedBy = requireString(o, path, 'replacedBy')
  return exact(o, path, effect)
}

function list<T>(o: Record<string, unknown>, key: string, fn: (raw: unknown, path: string) => T): T[] {
  return requireArray(o, '', key).map((v, i) => fn(v, `${key}[${i}]`))
}

export function validateThreatModel(input: unknown): ThreatModel {
  const o = obj(input, 'threatModel')
  if (o.formatVersion !== 1) throw new ValidationError('formatVersion', 'expected 1')
  return exact(o, '', {
    formatVersion: 1,
    specVersion: requireString(o, '', 'specVersion'),
    tapsCommit: requireString(o, '', 'tapsCommit'),
    specCommit: requireString(o, '', 'specCommit'),
    attackers: list(o, 'attackers', validateAttacker),
    threats: list(o, 'threats', validateThreat),
    attackPaths: list(o, 'attackPaths', validateAttackPath),
    invariants: list(o, 'invariants', validateInvariant),
    effects: list(o, 'effects', validateEffect),
    noEffectTaps: list(o, 'noEffectTaps', (raw, path) => {
      const n = obj(raw, path)
      return exact(n, path, { tap: requireTap(n, path, 'tap'), reason: requireString(n, path, 'reason') })
    }),
  })
}

export function crossCheckThreatModel(model: ThreatModel): string[] {
  const msgs: string[] = []
  const seen = new Set<string>()
  const all = [
    ...model.attackers,
    ...model.threats,
    ...model.attackPaths,
    ...model.invariants,
    ...model.effects,
  ]
  for (const { id } of all) {
    if (seen.has(id)) msgs.push(`duplicate id "${id}"`)
    seen.add(id)
  }

  const attackerIds = new Set(model.attackers.map(a => a.id))
  const threatIds = new Set(model.threats.map(t => t.id))
  const invariantIds = new Set(model.invariants.map(i => i.id))

  const requireRef = (owner: string, field: string, ref: string, ids: Set<string>): void => {
    if (!ids.has(ref)) msgs.push(`${owner}: ${field} references missing id "${ref}"`)
  }

  for (const t of model.threats) {
    for (const a of t.attackers) requireRef(t.id, 'attackers', a, attackerIds)
  }
  for (const p of model.attackPaths) {
    requireRef(p.id, 'threat', p.threat, threatIds)
    requireRef(p.id, 'attacker', p.attacker, attackerIds)
    for (const step of p.steps) {
      for (const b of step.blockedBy) requireRef(p.id, 'blockedBy', b, invariantIds)
    }
  }
  for (const inv of model.invariants) {
    for (const t of inv.threats) requireRef(inv.id, 'threats', t, threatIds)
  }
  for (const e of model.effects) {
    requireRef(e.id, 'target', e.target, e.kind === 'invariant' ? invariantIds : threatIds)
    if (e.kind === 'invariant' && e.replacedBy !== undefined) {
      requireRef(e.id, 'replacedBy', e.replacedBy, invariantIds)
    }
  }

  const added = model.effects.filter(e => e.kind === 'invariant' && e.type === 'added')
  for (const inv of model.invariants) {
    for (const tap of inv.introducedBy ?? []) {
      if (!added.some(e => e.target === inv.id && e.taps.includes(tap))) {
        msgs.push(`${inv.id}: introducedBy TAP ${tap} has no matching "added" effect`)
      }
    }
  }
  for (const e of added) {
    const inv = model.invariants.find(i => i.id === e.target)
    if (!inv) continue
    for (const tap of e.taps) {
      if (!(inv.introducedBy ?? []).includes(tap)) {
        msgs.push(`${e.id}: adds ${inv.id} for TAP ${tap} but the invariant's introducedBy does not list it`)
      }
    }
  }

  const creates = model.effects.filter(e => e.kind === 'threat' && e.type === 'creates')
  for (const t of model.threats) {
    for (const tap of t.introducedBy ?? []) {
      if (!creates.some(e => e.target === t.id && e.taps.includes(tap))) {
        msgs.push(`${t.id}: introducedBy TAP ${tap} has no matching "creates" effect`)
      }
    }
  }
  for (const e of creates) {
    const t = model.threats.find(th => th.id === e.target)
    if (!t) continue
    if (!t.introducedBy) {
      msgs.push(`${e.id}: creates ${t.id}, which has no introducedBy and so exists without any TAP`)
      continue
    }
    for (const tap of e.taps) {
      if (!t.introducedBy.includes(tap)) {
        msgs.push(`${e.id}: creates ${t.id} for TAP ${tap} but the threat's introducedBy does not list it`)
      }
    }
  }

  for (const c of findUnresolvedConflicts(model)) {
    msgs.push(`${c.invariant}: TAPs ${c.taps.join(', ')} have conflicting effects and no combination effect resolves them`)
  }

  return msgs
}

const MAX_CONFLICT_TAPS = 12

export function findUnresolvedConflicts(model: ThreatModel): Array<{ invariant: string; taps: number[] }> {
  const found: Array<{ invariant: string; taps: number[] }> = []
  for (const inv of model.invariants) {
    const effects = model.effects.filter((e): e is InvariantEffect => e.kind === 'invariant' && e.target === inv.id)
    const union = [...new Set(effects.flatMap(e => e.taps))].sort((a, b) => a - b)
    if (union.length > MAX_CONFLICT_TAPS) {
      throw new Error(`${inv.id}: ${union.length} TAPs touch this invariant, more than the ${MAX_CONFLICT_TAPS} the conflict check can enumerate`)
    }
    for (let mask = 1; mask < 1 << union.length; mask++) {
      const subset = union.filter((_, i) => mask & (1 << i))
      if (resolveEffects(effects, new Set(subset)).conflict.length > 0) found.push({ invariant: inv.id, taps: subset })
    }
  }
  return found
}

function citations(model: ThreatModel): Array<{ owner: string; citation: Citation }> {
  const owners = [
    ...model.attackers,
    ...model.threats,
    ...model.invariants,
    ...model.effects,
  ]
  return owners.flatMap(o => o.source.map(citation => ({ owner: o.id, citation })))
}

export function checkCompleteness(model: ThreatModel, spec: SpecData): string[] {
  const msgs: string[] = []
  for (const attack of spec.spec.attacks) {
    const mapped = model.threats.filter(t => t.specAttack === attack)
    if (mapped.length === 0) msgs.push(`spec attack "${attack}" is not mapped by any threat.specAttack`)
    if (mapped.length > 1) {
      msgs.push(`spec attack "${attack}" is mapped by ${mapped.length} threats (${mapped.map(t => t.id).join(', ')})`)
    }
  }
  const covered = new Set([...model.effects.flatMap(e => e.taps), ...model.noEffectTaps.map(n => n.tap)])
  for (const { tap } of spec.taps) {
    if (!covered.has(tap)) msgs.push(`TAP ${tap} has no effect and no noEffectTaps entry`)
  }
  return msgs
}

// Completeness is left to checkCompleteness (reported as warnings) while the catalogue is empty.
export function crossCheckAgainstSpec(model: ThreatModel, spec: SpecData, specAnchors: Set<string> | null): string[] {
  const msgs: string[] = []
  const toggleable = new Set(spec.taps.map(t => t.tap))

  for (const e of model.effects) {
    for (const tap of e.taps) {
      if (!toggleable.has(tap)) msgs.push(`${e.id}: TAP ${tap} is not a toggleable TAP in the spec data`)
    }
  }

  const knownTaps = new Set([...toggleable, ...spec.incorporatedTaps.map(t => t.tap), ...spec.processTaps.map(t => t.tap)])
  const effectTaps = new Set(model.effects.flatMap(e => e.taps))
  const declared = new Set<number>()
  for (const { tap } of model.noEffectTaps) {
    if (!knownTaps.has(tap)) msgs.push(`noEffectTaps: TAP ${tap} is not a TAP in the spec data`)
    if (declared.has(tap)) msgs.push(`noEffectTaps: TAP ${tap} is listed more than once`)
    if (effectTaps.has(tap)) msgs.push(`noEffectTaps: TAP ${tap} has effects, so it cannot be listed as having none`)
    declared.add(tap)
  }

  const constraintIds = new Set(Object.values(spec.spec.constraints).map(c => c.id))
  for (const tap of spec.taps) {
    for (const change of tap.constraintChanges) constraintIds.add(change.constraintId)
    if (tap.incompatibilities) constraintIds.add(`INCOMPAT-TAP${tap.tap}`)
  }
  for (const interaction of spec.tapInteractions) {
    for (const effect of interaction.constraintEffects ?? []) constraintIds.add(effect.constraintId)
  }
  for (const inv of model.invariants) {
    for (const c of inv.constraints) {
      if (!constraintIds.has(c)) msgs.push(`${inv.id}: constraint "${c}" is not a spec constraint or TAP-introduced id`)
    }
  }

  const attacks = new Set(spec.spec.attacks)
  for (const t of model.threats) {
    if (t.specAttack !== undefined && !attacks.has(t.specAttack)) {
      msgs.push(`${t.id}: specAttack "${t.specAttack}" is not in spec.attacks`)
    }
  }

  if (specAnchors) {
    const sections = new Set(Object.values(spec.spec.constraints).map(c => c.specSection))
    for (const { owner, citation } of citations(model)) {
      if (citation.kind === 'spec' && !sections.has(citation.anchor) && !specAnchors.has(citation.anchor)) {
        msgs.push(`${owner}: spec anchor "${citation.anchor}" is not a spec constraint section or known anchor`)
      }
    }
  }

  if (model.threats.length > 0) msgs.push(...checkCompleteness(model, spec))
  return msgs
}
