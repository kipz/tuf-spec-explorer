import type {
  Attacker,
  AttackPath,
  Effect,
  Invariant,
  InvariantEffect,
  Threat,
  ThreatEffect,
  ThreatModel,
} from './types'

const outcome = (e: InvariantEffect): string =>
  JSON.stringify([e.type, e.statement ?? '', e.replacedBy ?? ''])

// A combination effect overrides single-TAP effects, so only the widest applicable tap sets compete.
export function resolveEffects(
  effects: InvariantEffect[],
  active: Set<number>,
): { winner: InvariantEffect | null; conflict: InvariantEffect[] } {
  const applicable = effects.filter(e => e.taps.every(t => active.has(t)))
  if (applicable.length === 0) return { winner: null, conflict: [] }
  const widest = Math.max(...applicable.map(e => e.taps.length))
  const top = applicable.filter(e => e.taps.length === widest)
  const outcomes = new Set(top.map(outcome))
  return outcomes.size === 1 ? { winner: top[0], conflict: [] } : { winner: null, conflict: top }
}

export interface ResolvedInvariant {
  invariant: Invariant
  status: 'base' | 'added' | 'relaxed' | 'replaced' | 'removed' | 'conflict'
  statement: string
  effect: InvariantEffect | null
  effects: InvariantEffect[]
  conflict: InvariantEffect[]
}

const applies = (e: { taps: number[] }, active: Set<number>): boolean =>
  e.taps.every(t => active.has(t))

export function resolveInvariants(model: ThreatModel, active: Set<number>): ResolvedInvariant[] {
  const invariantEffects = model.effects.filter((e): e is InvariantEffect => e.kind === 'invariant')
  const byId = new Map(model.invariants.map(i => [i.id, i]))
  const rows: ResolvedInvariant[] = []
  for (const invariant of model.invariants) {
    const effects = invariantEffects.filter(e => e.target === invariant.id)
    if (invariant.introducedBy && !effects.some(e => e.type === 'added' && applies(e, active)))
      continue
    const { winner, conflict } = resolveEffects(effects, active)
    if (conflict.length > 0) {
      rows.push({
        invariant,
        status: 'conflict',
        statement: invariant.statement,
        effect: null,
        effects: [],
        conflict,
      })
    } else if (!winner) {
      rows.push({
        invariant,
        status: 'base',
        statement: invariant.statement,
        effect: null,
        effects: [],
        conflict: [],
      })
    } else {
      const statement =
        winner.type === 'relaxed'
          ? (winner.statement ?? invariant.statement)
          : winner.type === 'replaced'
            ? (byId.get(winner.replacedBy ?? '')?.statement ?? invariant.statement)
            : invariant.statement
      const agreeing = effects.filter(
        e =>
          applies(e, active) &&
          e.taps.length === winner.taps.length &&
          outcome(e) === outcome(winner),
      )
      rows.push({
        invariant,
        status: winner.type,
        statement,
        effect: winner,
        effects: agreeing,
        conflict: [],
      })
    }
  }
  return rows
}

export type ThreatStatus = 'created' | 'weakened' | 'mitigated' | 'unchanged'

export interface ThreatDeltaRow {
  threat: Threat
  status: ThreatStatus
  effects: ThreatEffect[]
  defended: boolean
}

const effectStatus: Record<ThreatEffect['type'], ThreatStatus> = {
  creates: 'created',
  weakens: 'weakened',
  mitigates: 'mitigated',
}
const severity: ThreatStatus[] = ['unchanged', 'mitigated', 'weakened', 'created']

export function computeThreatDelta(model: ThreatModel, active: Set<number>): ThreatDeltaRow[] {
  const threatEffects = model.effects.filter((e): e is ThreatEffect => e.kind === 'threat')
  const inForce = new Set(
    resolveInvariants(model, active)
      .filter(r => r.status !== 'removed' && r.status !== 'replaced')
      .map(r => r.invariant.id),
  )
  const rows: ThreatDeltaRow[] = []
  for (const threat of model.threats) {
    const effects = threatEffects.filter(e => e.target === threat.id && applies(e, active))
    if (threat.introducedBy && !effects.some(e => e.type === 'creates')) continue
    const status = effects.reduce<ThreatStatus>((worst, e) => {
      const s = effectStatus[e.type]
      return severity.indexOf(s) > severity.indexOf(worst) ? s : worst
    }, 'unchanged')
    const defended = model.attackPaths.some(
      p => p.threat === threat.id && p.steps.some(s => s.blockedBy.some(id => inForce.has(id))),
    )
    rows.push({ threat, status, effects, defended })
  }
  return rows
}

export interface ThreatNeighbourhood {
  threat: Threat
  attackers: Attacker[]
  paths: AttackPath[]
  invariants: Invariant[]
  effectsByTap: Map<string, Effect[]>
}

export function threatNeighbourhood(
  model: ThreatModel,
  threatId: string,
): ThreatNeighbourhood | null {
  const threat = model.threats.find(t => t.id === threatId)
  if (!threat) return null
  const paths = model.attackPaths.filter(p => p.threat === threatId)
  const blockers = new Set(paths.flatMap(p => p.steps.flatMap(s => s.blockedBy)))
  const invariants = model.invariants.filter(i => blockers.has(i.id) || i.threats.includes(threatId))
  const invariantIds = new Set(invariants.map(i => i.id))
  // A TAP that changes one of these invariants changes the threat too, even with no threat effect.
  const effectsByTap = new Map<string, Effect[]>()
  for (const e of model.effects) {
    const relevant = e.kind === 'threat' ? e.target === threatId : invariantIds.has(e.target)
    if (!relevant) continue
    const key = [...e.taps].sort((a, b) => a - b).join('+')
    effectsByTap.set(key, [...(effectsByTap.get(key) ?? []), e])
  }
  return {
    threat,
    attackers: model.attackers.filter(a => threat.attackers.includes(a.id)),
    paths,
    invariants,
    effectsByTap,
  }
}

export function invariantCounts(rows: ResolvedInvariant[]): {
  base: number
  added: number
  relaxed: number
  replaced: number
  removed: number
} {
  const counts = { base: 0, added: 0, relaxed: 0, replaced: 0, removed: 0 }
  for (const r of rows) if (r.status !== 'conflict') counts[r.status] += 1
  return counts
}
