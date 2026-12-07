import type { InvariantEffect } from './types'

const outcome = (e: InvariantEffect): string => JSON.stringify([e.type, e.statement ?? '', e.replacedBy ?? ''])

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
