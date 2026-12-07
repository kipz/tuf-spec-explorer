import { describe, it, expect } from 'vitest'
import {
  applyAreaReview,
  disputeEntity,
  unassignedEntities,
  reviewedEntityIds,
  failingReviewedCitations,
  hashCheckResult,
  THREAT_MODEL_GROUP,
} from './review-area'
import { invariant, invEffect, thrEffect, threat, path, model } from './fixtures'
import type { ReviewStatus } from './types'

const by = 'Tester'
const date = '2026-12-07'
const reviewed: ReviewStatus = { state: 'reviewed', by, date }

function base() {
  return model({
    attackers: [
      {
        id: 'ATK-A',
        name: 'A',
        capabilities: [],
        assumedNot: [],
        source: [],
        review: { state: 'unreviewed' },
      },
      {
        id: 'ATK-ORPHAN',
        name: 'O',
        capabilities: [],
        assumedNot: [],
        source: [],
        review: { state: 'unreviewed' },
      },
    ],
    invariants: [
      invariant('INV-ROOT-01', { threats: ['T-ONE', 'T-SHARED'] }),
      invariant('INV-ROOT-02'),
      invariant('INV-FRESH-01', { threats: ['T-SHARED'] }),
    ],
    threats: [threat('T-ONE', { attackers: ['ATK-A'] }), threat('T-SHARED'), threat('T-ORPHAN')],
    attackPaths: [
      { ...path('AP-ONE', 'T-ONE', ['INV-ROOT-02']), attacker: 'ATK-A' },
      { ...path('AP-SHARED', 'T-SHARED', []), attacker: 'ATK-A' },
    ],
    effects: [
      invEffect([1], 'added', {}, 'INV-ROOT-01'),
      invEffect([2], 'added', {}, 'INV-FRESH-01'),
      thrEffect([3], 'mitigates', 'T-ONE'),
      thrEffect([4], 'mitigates', 'T-SHARED'),
    ],
  })
}

const stateOf = (m: ReturnType<typeof base>, id: string) =>
  [...m.attackers, ...m.threats, ...m.attackPaths, ...m.invariants, ...m.effects].find(
    e => e.id === id,
  )!.review.state

describe('applyAreaReview', () => {
  it("marks only that area's invariants and effects", () => {
    const m = base()
    const out = applyAreaReview(m, 'ROOT', by, date)
    expect(stateOf(out, 'INV-ROOT-01')).toBe('reviewed')
    expect(stateOf(out, 'INV-ROOT-02')).toBe('reviewed')
    expect(stateOf(out, 'INV-FRESH-01')).toBe('unreviewed')
    expect(out.effects[0].review).toEqual(reviewed)
    expect(out.effects[1].review.state).toBe('unreviewed')
  })

  it('leaves disputed entries disputed', () => {
    const m = base()
    m.invariants[1].review = { state: 'disputed', note: 'wrong' }
    const out = applyAreaReview(m, 'ROOT', by, date)
    expect(out.invariants[1].review).toEqual({ state: 'disputed', note: 'wrong' })
    expect(stateOf(out, 'INV-ROOT-01')).toBe('reviewed')
  })

  it('marks a shared threat reviewed only when every area citing it is reviewed', () => {
    const afterRoot = applyAreaReview(base(), 'ROOT', by, date)
    expect(stateOf(afterRoot, 'T-ONE')).toBe('reviewed')
    expect(stateOf(afterRoot, 'T-SHARED')).toBe('unreviewed')
    expect(stateOf(afterRoot, 'AP-ONE')).toBe('reviewed')
    expect(stateOf(afterRoot, 'AP-SHARED')).toBe('unreviewed')
    expect(stateOf(afterRoot, 'ATK-A')).toBe('unreviewed')
    const afterBoth = applyAreaReview(afterRoot, 'FRESH', by, date)
    expect(stateOf(afterBoth, 'T-SHARED')).toBe('reviewed')
    expect(stateOf(afterBoth, 'AP-SHARED')).toBe('reviewed')
    expect(stateOf(afterBoth, 'ATK-A')).toBe('reviewed')
    expect(afterBoth.effects[3].review.state).toBe('reviewed')
  })

  it('counts a threat blocked-by area as citing it', () => {
    const m = base()
    m.threats[2] = threat('T-STEP')
    m.attackPaths.push({ ...path('AP-STEP', 'T-STEP', ['INV-FRESH-01']), attacker: 'ATK-A' })
    const out = applyAreaReview(m, 'FRESH', by, date)
    expect(stateOf(out, 'T-STEP')).toBe('reviewed')
  })

  it('follows the target threat for threat effects', () => {
    const out = applyAreaReview(base(), 'ROOT', by, date)
    const eff = out.effects.find(e => e.kind === 'threat' && e.target === 'T-ONE')!
    expect(eff.review.state).toBe('reviewed')
  })

  it('does not mutate its input and is idempotent', () => {
    const m = base()
    const snapshot = JSON.stringify(m)
    const once = applyAreaReview(m, 'ROOT', by, date)
    expect(JSON.stringify(m)).toBe(snapshot)
    expect(applyAreaReview(once, 'ROOT', 'Other', '2027-01-01')).toEqual(once)
  })

  it('leaves entities without an area unchanged', () => {
    const out = applyAreaReview(applyAreaReview(base(), 'ROOT', by, date), 'FRESH', by, date)
    expect(stateOf(out, 'T-ORPHAN')).toBe('unreviewed')
    expect(stateOf(out, 'ATK-ORPHAN')).toBe('unreviewed')
    expect(unassignedEntities(out).sort()).toEqual(['ATK-ORPHAN', 'T-ORPHAN'])
  })
})

describe('disputeEntity', () => {
  it('disputes exactly one entity', () => {
    const out = disputeEntity(base(), 'T-ONE', 'bad quote')
    expect(out.threats[0].review).toEqual({ state: 'disputed', note: 'bad quote' })
    expect(out.threats[1].review.state).toBe('unreviewed')
  })

  it('throws on an unknown id', () => {
    expect(() => disputeEntity(base(), 'T-NOPE', 'x')).toThrow(/T-NOPE/)
  })
})

describe('hash re-check', () => {
  it('lists reviewed entities with problem messages only', () => {
    const m = applyAreaReview(base(), 'ROOT', by, date)
    expect([...reviewedEntityIds(m)].sort()).toContain('INV-ROOT-01')
    const messages = [
      "INV-ROOT-01: spec 'x': not yet hashed",
      "INV-FRESH-01: spec 'x': not yet hashed",
    ]
    expect(failingReviewedCitations(m, messages)).toEqual([messages[0]])
  })
})

describe('hashCheckResult', () => {
  const reviewedModel = () => applyAreaReview(base(), 'ROOT', by, date)
  const ok = (groups: Record<string, string[]>) => ({
    status: 0,
    stdout: JSON.stringify(groups),
    stderr: '',
  })

  it('passes when the threat model group is present and has no reviewed failures', () => {
    const r = hashCheckResult(
      reviewedModel(),
      ok({ [THREAT_MODEL_GROUP]: ["INV-FRESH-01: spec 'x': not yet hashed"] }),
    )
    expect(r.ok).toBe(true)
  })

  it('lists reviewed entries whose citation failed', () => {
    const msg = "INV-ROOT-01: spec 'x': cited text changed since it was hashed"
    const r = hashCheckResult(reviewedModel(), ok({ [THREAT_MODEL_GROUP]: [msg] }))
    expect(r.ok).toBe(false)
    expect(r.lines.join('\n')).toContain(msg)
  })

  it('treats a missing threat model group as unchecked', () => {
    const r = hashCheckResult(reviewedModel(), ok({ spec: ['something'] }))
    expect(r.ok).toBe(false)
    expect(r.lines.join('\n')).toMatch(/unchecked/)
  })

  it('reports a spawn error such as a missing python3', () => {
    const error = Object.assign(new Error('spawnSync python3 ENOENT'), { code: 'ENOENT' })
    const r = hashCheckResult(reviewedModel(), { status: null, error, stdout: '', stderr: '' })
    expect(r.ok).toBe(false)
    expect(r.lines.join('\n')).toContain('spawnSync python3 ENOENT')
    expect(r.lines.join('\n')).not.toContain('exit status null')
  })

  it('reports stderr when the scraper exits non-zero', () => {
    const r = hashCheckResult(reviewedModel(), {
      status: 1,
      stdout: '',
      stderr: 'error: --offline but no cached clone\n',
    })
    expect(r.ok).toBe(false)
    expect(r.lines.join('\n')).toContain('no cached clone')
  })

  it('reports output that is not JSON', () => {
    const r = hashCheckResult(reviewedModel(), { status: 0, stdout: 'nope', stderr: '' })
    expect(r.ok).toBe(false)
    expect(r.lines.join('\n')).toMatch(/unchecked/)
  })
})
