import { safeHref } from '../../lib/safe-href'
import type { invariantCounts, ThreatDeltaRow, ThreatStatus } from '../../threat-model/resolve'
import type { Citation, Threat, ThreatEffect, ThreatModel } from '../../threat-model/types'
import type { SpecData, TapInteraction } from '../../types'

const sortedTaps = (taps: number[]): number[] => [...new Set(taps)].sort((a, b) => a - b)
const tapKey = (taps: number[]): string => sortedTaps(taps).join('+')

export function matchingInteractions(
  interactions: TapInteraction[],
  taps: number[],
): TapInteraction[] {
  const key = tapKey(taps)
  return interactions.filter(i => i.taps.length === taps.length && tapKey(i.taps) === key)
}

export function interactionAnchorId(interaction: TapInteraction): string {
  return `interaction-${interaction.type}-${sortedTaps(interaction.taps).join('-')}`
}

function distinctSets(sets: number[][]): number[][] {
  const seen = new Map<string, number[]>()
  for (const s of sets) if (!seen.has(tapKey(s))) seen.set(tapKey(s), sortedTaps(s))
  return [...seen.values()]
}

export function responsibleTapSets(effects: ThreatEffect[]): number[][] {
  return distinctSets(effects.map(e => e.taps))
}

export function tapSetLabel(taps: number[]): string {
  return sortedTaps(taps)
    .map(t => `TAP ${t}`)
    .join(' + ')
}

export function creatingTapSets(model: ThreatModel, threat: Threat): number[][] {
  const sets = model.effects
    .filter(e => e.kind === 'threat' && e.type === 'creates' && e.target === threat.id)
    .map(e => e.taps)
  if (sets.length > 0) return distinctSets(sets)
  return threat.introducedBy ? distinctSets(threat.introducedBy.map(t => [t])) : []
}

export function formatInvariantFooter(c: ReturnType<typeof invariantCounts>): string {
  return `Invariants in force: ${c.base} base, +${c.added} added, ${c.relaxed} relaxed, ${c.replaced} replaced, ${c.removed} removed`
}

const statusOrder: ThreatStatus[] = ['created', 'weakened', 'mitigated', 'unchanged']

export function sortDeltaRows(rows: ThreatDeltaRow[]): ThreatDeltaRow[] {
  return [...rows].sort((a, b) => statusOrder.indexOf(a.status) - statusOrder.indexOf(b.status))
}

export function tapUrl(spec: SpecData, tap: number): string {
  return (
    spec.taps.find(t => t.tap === tap)?.url ??
    `https://github.com/theupdateframework/taps/blob/master/tap${tap}.md`
  )
}

export function citationHref(spec: SpecData, citation: Citation): string {
  return safeHref(
    citation.kind === 'spec' ? `${spec.spec.url}#${citation.anchor}` : tapUrl(spec, citation.tap),
  )
}

const ENTITIES: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', '#39': "'" }

// Spec excerpts are copied from the rendered HTML spec, so they carry inline markup.
export function excerptText(excerpt: string): string {
  return excerpt
    .replace(/<[^>]*>/g, '')
    .replace(/&(lt|gt|amp|quot|#39);/g, (_, name: string) => ENTITIES[name])
    .replace(/\s+/g, ' ')
    .trim()
}

export interface TransitionEnv {
  startViewTransition?: (update: () => void) => unknown
  matchMedia?: (query: string) => { matches: boolean }
}

export function withViewTransition(update: () => void, env: TransitionEnv): void {
  const reduced = env.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false
  if (env.startViewTransition && !reduced) env.startViewTransition(update)
  else update()
}
