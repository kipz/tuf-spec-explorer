import type {
  Attacker,
  AttackPath,
  Effect,
  Invariant,
  ReviewStatus,
  Threat,
  ThreatModel,
} from './types'

type Entity = Attacker | Threat | AttackPath | Invariant | Effect

const INVARIANT_ID = /^INV-([A-Z0-9]+)-\d+$/

function invariantArea(id: string): string | undefined {
  return INVARIANT_ID.exec(id)?.[1]
}

function allEntities(model: ThreatModel): Entity[] {
  return [
    ...model.attackers,
    ...model.threats,
    ...model.attackPaths,
    ...model.invariants,
    ...model.effects,
  ]
}

function threatAreas(model: ThreatModel): Map<string, Set<string>> {
  const areas = new Map<string, Set<string>>(model.threats.map(t => [t.id, new Set<string>()]))
  const add = (threatId: string, invariantId: string) => {
    const area = invariantArea(invariantId)
    if (area) areas.get(threatId)?.add(area)
  }
  for (const inv of model.invariants) for (const t of inv.threats) add(t, inv.id)
  for (const p of model.attackPaths)
    for (const s of p.steps) for (const b of s.blockedBy) add(p.threat, b)
  return areas
}

// Areas an entity belongs to, derived from the invariants that cite or block it.
function entityAreas(model: ThreatModel): Map<string, Set<string>> {
  const byThreat = threatAreas(model)
  const areas = new Map<string, Set<string>>()
  for (const inv of model.invariants) {
    const area = invariantArea(inv.id)
    areas.set(inv.id, new Set(area ? [area] : []))
  }
  for (const [id, set] of byThreat) areas.set(id, set)
  for (const p of model.attackPaths) areas.set(p.id, new Set(byThreat.get(p.threat) ?? []))
  for (const e of model.effects) {
    areas.set(
      e.id,
      e.kind === 'invariant'
        ? new Set(areas.get(e.target) ?? [])
        : new Set(byThreat.get(e.target) ?? []),
    )
  }
  for (const a of model.attackers) {
    const set = new Set<string>()
    for (const t of model.threats)
      if (t.attackers.includes(a.id)) byThreat.get(t.id)?.forEach(x => set.add(x))
    for (const p of model.attackPaths)
      if (p.attacker === a.id) byThreat.get(p.threat)?.forEach(x => set.add(x))
    areas.set(a.id, set)
  }
  return areas
}

const settled = (r: ReviewStatus) => r.state !== 'unreviewed'

export function applyAreaReview(
  model: ThreatModel,
  area: string,
  by: string,
  date: string,
): ThreatModel {
  const out = structuredClone(model)
  const review: ReviewStatus = { state: 'reviewed', by, date }
  const mark = (e: Entity) => {
    if (e.review.state === 'unreviewed') e.review = { ...review }
  }

  const areas = entityAreas(out)
  const reviewedAreas = new Set<string>()
  for (const inv of out.invariants) if (invariantArea(inv.id) === area) mark(inv)
  const open = new Set(out.invariants.filter(i => !settled(i.review)).map(i => invariantArea(i.id)))
  for (const inv of out.invariants) {
    const a = invariantArea(inv.id)
    if (a && !open.has(a)) reviewedAreas.add(a)
  }

  for (const e of allEntities(out)) {
    if (e.id.startsWith('INV-')) continue
    const set = areas.get(e.id) ?? new Set<string>()
    if (!set.has(area)) continue
    if ([...set].every(a => reviewedAreas.has(a))) mark(e)
  }
  return out
}

export function disputeEntity(model: ThreatModel, id: string, note: string): ThreatModel {
  const out = structuredClone(model)
  const entity = allEntities(out).find(e => e.id === id)
  if (!entity) throw new Error(`No entity with id ${id}`)
  entity.review = { state: 'disputed', note }
  return out
}

// Unreviewed entities that no area covers; a person has to review these by hand.
export function unassignedEntities(model: ThreatModel): string[] {
  const areas = entityAreas(model)
  return allEntities(model)
    .filter(e => e.review.state === 'unreviewed' && (areas.get(e.id)?.size ?? 0) === 0)
    .map(e => e.id)
}

export function reviewedEntityIds(model: ThreatModel): Set<string> {
  return new Set(
    allEntities(model)
      .filter(e => e.review.state === 'reviewed')
      .map(e => e.id),
  )
}

// Messages from the scraper look like "<ENTITY-ID>: <citation>: <problem>".
export function failingReviewedCitations(model: ThreatModel, messages: string[]): string[] {
  const ids = reviewedEntityIds(model)
  return messages.filter(m => ids.has(m.split(': ', 1)[0]))
}

export const THREAT_MODEL_GROUP = 'Threat model (threat-model/)'

export interface ScraperRun {
  status: number | null
  error?: Error
  stdout: string
  stderr: string
}

// The scraper always emits the group when it checked the catalogue, so its absence means no check.
export function hashCheckResult(
  model: ThreatModel,
  run: ScraperRun,
): { ok: boolean; lines: string[] } {
  const unchecked = (why: string) => ({
    ok: false,
    lines: [`Hash re-check could not run, so the review is unchecked: ${why}`],
  })
  if (run.error) return unchecked(run.error.message)
  if (run.status !== 0) return unchecked(run.stderr.trim() || `exit status ${run.status}`)
  let groups: Record<string, string[]>
  try {
    groups = JSON.parse(run.stdout)
  } catch {
    return unchecked('the scraper did not print a JSON report')
  }
  const messages = groups[THREAT_MODEL_GROUP]
  if (!Array.isArray(messages))
    return unchecked(
      'the scraper report has no threat model group, so it did not check the catalogue',
    )
  const failing = failingReviewedCitations(model, messages)
  if (failing.length > 0)
    return {
      ok: false,
      lines: [
        'Reviewed entries with a changed, missing or unhashed citation, or an excerpt not in its section:',
        ...failing.map(m => `  ${m}`),
      ],
    }
  return { ok: true, lines: ['Hash re-check: no reviewed entry has a changed citation.'] }
}
