import { safeHref } from '../../lib/safe-href'
import {
  resolveInvariants,
  type invariantCounts,
  type ResolvedInvariant,
  type ThreatDeltaRow,
  type ThreatStatus,
} from '../../threat-model/resolve'
import type {
  Citation,
  Invariant,
  InvariantEffect,
  Threat,
  ThreatEffect,
  ThreatModel,
} from '../../threat-model/types'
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

export function tapSetLinks(
  interactions: TapInteraction[],
  taps: number[],
): Array<{ text: string; href: string }> {
  if (sortedTaps(taps).length < 2) return []
  const matches = matchingInteractions(interactions, taps)
  const label = tapSetLabel(taps)
  return matches.map(i => ({
    text: matches.length === 1 ? label : `${label} (${i.type})`,
    href: `#${interactionAnchorId(i)}`,
  }))
}

export interface InvariantView {
  invariant: Invariant
  // not-selected: an introducedBy invariant whose introducing TAPs are not all on.
  status: ResolvedInvariant['status'] | 'not-selected'
  statement: string
  effect: InvariantEffect | null
  tapSets: number[][]
  introducedBy: number[]
}

function viewOf(row: ResolvedInvariant): InvariantView {
  const responsible = row.status === 'conflict' ? row.conflict : row.effects
  return {
    invariant: row.invariant,
    status: row.status,
    statement: row.statement,
    effect: row.effect,
    tapSets: distinctSets(responsible.map(e => e.taps)),
    introducedBy: row.invariant.introducedBy ?? [],
  }
}

export function invariantViews(
  model: ThreatModel,
  invariants: Invariant[],
  active: Set<number>,
): InvariantView[] {
  const resolved = new Map(resolveInvariants(model, active).map(r => [r.invariant.id, r]))
  return invariants.map(invariant => {
    const row = resolved.get(invariant.id)
    if (row) return viewOf(row)
    return {
      invariant,
      status: 'not-selected',
      statement: invariant.statement,
      effect: null,
      tapSets: [],
      introducedBy: invariant.introducedBy ?? [],
    }
  })
}

const changeOrder: InvariantView['status'][] = [
  'added',
  'relaxed',
  'replaced',
  'removed',
  'conflict',
]

export function changedInvariantViews(rows: ResolvedInvariant[]): InvariantView[] {
  return rows
    .filter(r => r.status !== 'base')
    .map(viewOf)
    .sort((a, b) => changeOrder.indexOf(a.status) - changeOrder.indexOf(b.status))
}

export function invariantStatusLabel(status: InvariantView['status']): string {
  return status === 'not-selected' ? 'not in force' : status
}

export function introducedLabel(taps: number[]): string {
  return `Introduced by ${sortedTaps(taps)
    .map(t => `TAP ${t}`)
    .join(', ')}`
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

export function citationLabel(citation: Citation): string {
  return citation.kind === 'spec'
    ? `Spec: ${citation.anchor}`
    : `TAP ${citation.tap}: ${citation.section}`
}

// One dialog cites the same section from several entities, and sometimes twice from one entity.
export function citationAriaLabels(citations: Citation[], owner: string): string[] {
  const labels = citations.map(citationLabel)
  return labels.map((label, i) => {
    const same = labels.filter(l => l === label).length
    const nth = labels.slice(0, i + 1).filter(l => l === label).length
    const base = `${label}, cited by ${owner}`
    return same > 1 ? `${base}, excerpt ${nth} of ${same}` : base
  })
}

export function citationHref(spec: SpecData, citation: Citation): string {
  return safeHref(
    citation.kind === 'spec' ? `${spec.spec.url}#${citation.anchor}` : tapUrl(spec, citation.tap),
  )
}

const ENTITIES: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', '#39': "'" }

// Spec excerpts are copied from the Bikeshed markdown source, so they carry inline markup.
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
