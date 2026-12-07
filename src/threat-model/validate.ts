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
import type {
  Attacker,
  AttackPath,
  Citation,
  Effect,
  Invariant,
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

function obj(raw: unknown, path: string): Record<string, unknown> {
  if (!isObject(raw)) throw new ValidationError(path, 'expected object')
  return raw
}

function stringArray(o: Record<string, unknown>, path: string, key: string): string[] {
  return requireArray(o, path, key).map((v, i) => {
    if (!isString(v)) throw new ValidationError(`${path}.${key}[${i}]`, 'expected string')
    return v
  })
}

function tapArray(o: Record<string, unknown>, path: string, key: string, nonEmpty: boolean): number[] {
  const arr = requireArray(o, path, key).map((v, i) => {
    if (!isNumber(v) || !Number.isInteger(v)) {
      throw new ValidationError(`${path}.${key}[${i}]`, 'expected integer')
    }
    return v
  })
  if (nonEmpty && arr.length === 0) throw new ValidationError(`${path}.${key}`, 'must not be empty')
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
  if (state === 'unreviewed') return { state }
  if (state === 'disputed') return { state, note: requireString(o, path, 'note') }
  const date = requireString(o, path, 'date')
  if (!DATE_RE.test(date)) throw new ValidationError(`${path}.date`, `expected YYYY-MM-DD, got "${date}"`)
  return { state, by: requireString(o, path, 'by'), date }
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
  if (kind === 'spec') return { kind, anchor: requireString(o, path, 'anchor'), excerpt, ...withHash }
  return { kind, tap: requireNumber(o, path, 'tap'), section: requireString(o, path, 'section'), excerpt, ...withHash }
}

function sources(o: Record<string, unknown>, path: string): Citation[] {
  const arr = requireArray(o, path, 'source')
  if (arr.length === 0) throw new ValidationError(`${path}.source`, 'must not be empty')
  return arr.map((c, i) => validateCitation(c, `${path}.source[${i}]`))
}

function validateAttacker(raw: unknown, path: string): Attacker {
  const o = obj(raw, path)
  return {
    id: requireId(o, path, ATTACKER_ID_RE),
    name: requireString(o, path, 'name'),
    capabilities: stringArray(o, path, 'capabilities'),
    assumedNot: stringArray(o, path, 'assumedNot'),
    source: sources(o, path),
    review: validateReview(requireField(o, path, 'review'), `${path}.review`),
  }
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
  return threat
}

function validateAttackPath(raw: unknown, path: string): AttackPath {
  const o = obj(raw, path)
  return {
    id: requireId(o, path, PATH_ID_RE),
    threat: requireString(o, path, 'threat'),
    attacker: requireString(o, path, 'attacker'),
    preconditions: stringArray(o, path, 'preconditions'),
    steps: requireArray(o, path, 'steps').map((s, i) => {
      const sp = `${path}.steps[${i}]`
      const so = obj(s, sp)
      return { text: requireString(so, sp, 'text'), blockedBy: stringArray(so, sp, 'blockedBy') }
    }),
    review: validateReview(requireField(o, path, 'review'), `${path}.review`),
  }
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
    checkGuidance: { violation: requireString(guidance, gp, 'violation'), evidence: requireString(guidance, gp, 'evidence') },
    review: validateReview(requireField(o, path, 'review'), `${path}.review`),
  }
  if (inv.scope.length === 0) throw new ValidationError(`${path}.scope`, 'must not be empty')
  if ('examples' in o) {
    inv.examples = requireArray(o, path, 'examples').map((e, i) => {
      const ep = `${path}.examples[${i}]`
      const eo = obj(e, ep)
      return {
        kind: requireOneOf(eo, ep, 'kind', EXAMPLE_KINDS),
        ref: requireString(eo, ep, 'ref'),
        note: requireString(eo, ep, 'note'),
      }
    })
  }
  const introducedBy = optionalTaps(o, path, 'introducedBy')
  if (introducedBy) inv.introducedBy = introducedBy
  return inv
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
    return { ...base, kind, type: requireOneOf(o, path, 'type', THREAT_EFFECT_TYPES) }
  }
  const type = requireOneOf(o, path, 'type', INVARIANT_EFFECT_TYPES)
  const effect: Effect = { ...base, kind, type }
  if (type === 'relaxed') effect.statement = requireString(o, path, 'statement')
  if (type === 'replaced') effect.replacedBy = requireString(o, path, 'replacedBy')
  return effect
}

function list<T>(o: Record<string, unknown>, key: string, fn: (raw: unknown, path: string) => T): T[] {
  return requireArray(o, '', key).map((v, i) => fn(v, `${key}[${i}]`))
}

export function validateThreatModel(input: unknown): ThreatModel {
  const o = obj(input, 'threatModel')
  if (o.formatVersion !== 1) throw new ValidationError('formatVersion', 'expected 1')
  return {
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
      return { tap: requireNumber(n, path, 'tap'), reason: requireString(n, path, 'reason') }
    }),
  }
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

  return msgs
}
