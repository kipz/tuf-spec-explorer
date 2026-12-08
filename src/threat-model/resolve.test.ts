import { describe, it, expect } from 'vitest'
import {
  resolveEffects,
  resolveInvariants,
  computeThreatDelta,
  threatNeighbourhood,
  invariantCounts,
} from './resolve'
import { invEffect, thrEffect, invariant, threat, path, model } from './fixtures'
import { threatModel } from './index'

describe('resolveEffects', () => {
  it('no applicable effect gives null winner', () => {
    const r = resolveEffects([invEffect([8], 'relaxed')], new Set([16]))
    expect(r).toEqual({ winner: null, conflict: [] })
  })

  it('single applicable effect wins', () => {
    const e = invEffect([8], 'relaxed')
    const r = resolveEffects([e, invEffect([16], 'removed')], new Set([8]))
    expect(r.winner).toBe(e)
    expect(r.conflict).toEqual([])
  })

  it('largest fully selected tap set wins', () => {
    const combo = invEffect([8, 16], 'relaxed', { statement: 'S' })
    const r = resolveEffects(
      [invEffect([8], 'relaxed'), invEffect([16], 'removed'), combo],
      new Set([8, 16]),
    )
    expect(r.winner).toBe(combo)
    expect(r.conflict).toEqual([])
  })

  it('equal-size differing effects are a conflict', () => {
    const a = invEffect([8], 'relaxed')
    const b = invEffect([16], 'removed')
    const r = resolveEffects([a, b], new Set([8, 16]))
    expect(r.winner).toBeNull()
    expect(r.conflict).toEqual([a, b])
  })

  it('equal-size identical outcomes are not a conflict', () => {
    const a = invEffect([8], 'relaxed', { statement: 'S' })
    const b = invEffect([16], 'relaxed', { statement: 'S' })
    const r = resolveEffects([a, b], new Set([8, 16]))
    expect(r.winner).toBe(a)
    expect(r.conflict).toEqual([])
  })

  it('differing statements are a conflict', () => {
    const r = resolveEffects(
      [
        invEffect([8], 'relaxed', { statement: 'S1' }),
        invEffect([16], 'relaxed', { statement: 'S2' }),
      ],
      new Set([8, 16]),
    )
    expect(r.winner).toBeNull()
    expect(r.conflict).toHaveLength(2)
  })
})

describe('resolveInvariants', () => {
  it('excludes introducedBy invariants until their added effect applies', () => {
    const m = model({
      invariants: [invariant('INV-A'), invariant('INV-N', { introducedBy: [8] })],
      effects: [invEffect([8], 'added', {}, 'INV-N')],
    })
    expect(resolveInvariants(m, new Set()).map(r => r.invariant.id)).toEqual(['INV-A'])
    const rows = resolveInvariants(m, new Set([8]))
    expect(rows.map(r => [r.invariant.id, r.status])).toEqual([
      ['INV-A', 'base'],
      ['INV-N', 'added'],
    ])
    expect(rows[1].statement).toBe('statement of INV-N')
  })

  it('uses effect.statement for relaxed', () => {
    const m = model({
      invariants: [invariant('INV-A')],
      effects: [invEffect([8], 'relaxed', { statement: 'looser' }, 'INV-A')],
    })
    const [row] = resolveInvariants(m, new Set([8]))
    expect(row.status).toBe('relaxed')
    expect(row.statement).toBe('looser')
  })

  it("uses the replacing invariant's statement for replaced", () => {
    const m = model({
      invariants: [invariant('INV-A'), invariant('INV-B')],
      effects: [invEffect([8], 'replaced', { replacedBy: 'INV-B' }, 'INV-A')],
    })
    const row = resolveInvariants(m, new Set([8]))[0]
    expect(row.status).toBe('replaced')
    expect(row.statement).toBe('statement of INV-B')
  })

  it('keeps removed invariants in the output with their own statement', () => {
    const m = model({
      invariants: [invariant('INV-A')],
      effects: [invEffect([8], 'removed', {}, 'INV-A')],
    })
    const [row] = resolveInvariants(m, new Set([8]))
    expect(row.status).toBe('removed')
    expect(row.statement).toBe('statement of INV-A')
  })

  it('records every effect that agrees on the winning outcome', () => {
    const a = invEffect([8], 'removed', {}, 'INV-A')
    const b = invEffect([16], 'removed', {}, 'INV-A')
    const [row] = resolveInvariants(
      model({ invariants: [invariant('INV-A')], effects: [a, b] }),
      new Set([8, 16]),
    )
    expect(row.status).toBe('removed')
    expect(row.effects).toEqual([a, b])
  })

  it('surfaces conflict status instead of picking one', () => {
    const a = invEffect([8], 'relaxed', {}, 'INV-A')
    const b = invEffect([16], 'removed', {}, 'INV-A')
    const [row] = resolveInvariants(
      model({ invariants: [invariant('INV-A')], effects: [a, b] }),
      new Set([8, 16]),
    )
    expect(row.status).toBe('conflict')
    expect(row.effect).toBeNull()
    expect(row.conflict).toEqual([a, b])
    expect(row.statement).toBe('statement of INV-A')
  })
})

describe('invariantCounts', () => {
  it('counts each status and leaves conflict rows out', () => {
    const m = model({
      invariants: [invariant('INV-A'), invariant('INV-B'), invariant('INV-C'), invariant('INV-D')],
      effects: [
        invEffect([8], 'removed', {}, 'INV-B'),
        invEffect([8], 'relaxed', {}, 'INV-C'),
        invEffect([8], 'relaxed', {}, 'INV-D'),
        invEffect([16], 'removed', {}, 'INV-D'),
      ],
    })
    expect(invariantCounts(resolveInvariants(m, new Set([8, 16])))).toEqual({
      base: 1,
      added: 0,
      relaxed: 1,
      replaced: 0,
      removed: 1,
    })
  })
})

describe('computeThreatDelta', () => {
  const base = model({
    threats: [threat('THR-A'), threat('THR-N', { introducedBy: [21] })],
    effects: [
      thrEffect([8], 'mitigates'),
      thrEffect([16], 'weakens'),
      thrEffect([21], 'creates', 'THR-N'),
      thrEffect([8, 16], 'mitigates'),
    ],
  })

  it('with no taps lists base threats only, all unchanged', () => {
    const rows = computeThreatDelta(base, new Set())
    expect(rows.map(r => [r.threat.id, r.status])).toEqual([['THR-A', 'unchanged']])
  })

  it('status is the worst applicable effect', () => {
    const [row] = computeThreatDelta(base, new Set([8, 16]))
    expect(row.status).toBe('weakened')
    expect(row.effects).toHaveLength(3)
  })

  it('ranks created above weakened whatever the effect order', () => {
    for (const effects of [
      [thrEffect([8], 'weakens'), thrEffect([16], 'creates')],
      [thrEffect([16], 'creates'), thrEffect([8], 'weakens')],
    ]) {
      const m = model({ threats: [threat('THR-A')], effects })
      expect(computeThreatDelta(m, new Set([8, 16]))[0].status).toBe('created')
    }
  })

  it('created threats appear only when their creating tap set is selected', () => {
    expect(computeThreatDelta(base, new Set([8])).map(r => r.threat.id)).toEqual(['THR-A'])
    const rows = computeThreatDelta(base, new Set([21]))
    expect(rows.find(r => r.threat.id === 'THR-N')?.status).toBe('created')
  })

  it('combination effects apply only when every tap in the set is selected', () => {
    const m = model({ threats: [threat('THR-A')], effects: [thrEffect([8, 16], 'mitigates')] })
    expect(computeThreatDelta(m, new Set([8]))[0].status).toBe('unchanged')
    expect(computeThreatDelta(m, new Set([8, 16]))[0].status).toBe('mitigated')
  })

  it('defended is false when no path step has a blockedBy invariant in force', () => {
    const m = model({
      threats: [threat('THR-A'), threat('THR-B')],
      invariants: [invariant('INV-A')],
      attackPaths: [path('PATH-A', 'THR-A', ['INV-A'])],
      effects: [invEffect([8], 'removed', {}, 'INV-A')],
    })
    const none = computeThreatDelta(m, new Set())
    expect(none.map(r => [r.threat.id, r.defended])).toEqual([
      ['THR-A', true],
      ['THR-B', false],
    ])
    const rows = computeThreatDelta(m, new Set([8]))
    expect(rows).toHaveLength(2)
    expect(rows[0].defended).toBe(false)
  })

  it('a replaced invariant no longer defends a path', () => {
    const m = model({
      threats: [threat('THR-A')],
      invariants: [invariant('INV-A'), invariant('INV-B', { introducedBy: [8] })],
      attackPaths: [path('PATH-A', 'THR-A', ['INV-A'])],
      effects: [
        invEffect([8], 'replaced', { replacedBy: 'INV-B' }, 'INV-A'),
        invEffect([8], 'added', {}, 'INV-B'),
      ],
    })
    expect(computeThreatDelta(m, new Set())[0].defended).toBe(true)
    expect(computeThreatDelta(m, new Set([8]))[0].defended).toBe(false)
  })
})

describe('threatNeighbourhood', () => {
  const m = model({
    attackers: [
      {
        id: 'ATT-A',
        name: 'a',
        capabilities: [],
        assumedNot: [],
        source: [],
        review: { state: 'unreviewed' },
      },
    ],
    threats: [threat('THR-A', { attackers: ['ATT-A'] })],
    invariants: [
      invariant('INV-A'),
      invariant('INV-B', { threats: ['THR-A'] }),
      invariant('INV-C'),
    ],
    attackPaths: [path('PATH-A', 'THR-A', ['INV-A'])],
    effects: [
      thrEffect([8], 'mitigates'),
      thrEffect([8], 'weakens'),
      thrEffect([8, 16], 'mitigates'),
    ],
  })

  it('returns null for an unknown id', () => {
    expect(threatNeighbourhood(m, 'THR-X')).toBeNull()
  })

  it('groups effects by tap set key', () => {
    const n = threatNeighbourhood(m, 'THR-A')!
    expect([...n.effectsByTap.keys()]).toEqual(['8', '8+16'])
    expect(n.effectsByTap.get('8')).toHaveLength(2)
    expect(n.attackers.map(a => a.id)).toEqual(['ATT-A'])
    expect(n.paths.map(p => p.id)).toEqual(['PATH-A'])
    expect(n.invariants.map(i => i.id)).toEqual(['INV-A', 'INV-B'])
  })

  it('includes invariant effects on the threat\'s own invariants under their tap set', () => {
    const withInv = model({
      threats: [threat('THR-A')],
      invariants: [invariant('INV-A'), invariant('INV-B', { threats: ['THR-A'] }), invariant('INV-C')],
      attackPaths: [path('PATH-A', 'THR-A', ['INV-A'])],
      effects: [
        invEffect([13], 'removed', {}, 'INV-A'),
        invEffect([8], 'relaxed', { statement: 's' }, 'INV-B'),
        invEffect([16], 'removed', {}, 'INV-C'),
      ],
    })
    const n = threatNeighbourhood(withInv, 'THR-A')!
    expect([...n.effectsByTap.keys()].sort()).toEqual(['13', '8'])
    expect(n.effectsByTap.get('13')!.map(e => e.target)).toEqual(['INV-A'])
  })

  it('groups the same tap set together whatever its order', () => {
    const unordered = model({
      threats: [threat('THR-A')],
      effects: [thrEffect([16, 8], 'mitigates'), thrEffect([8, 16], 'weakens')],
    })
    const n = threatNeighbourhood(unordered, 'THR-A')!
    expect([...n.effectsByTap.keys()]).toEqual(['8+16'])
    expect(n.effectsByTap.get('8+16')).toHaveLength(2)
  })
})

describe('real catalogue', () => {
  it.each([[[]], [[8, 16]]])('resolves TAPs %j without conflicts', taps => {
    const active = new Set<number>(taps)
    expect(resolveInvariants(threatModel, active).filter(r => r.status === 'conflict')).toEqual([])
    const delta = computeThreatDelta(threatModel, active)
    expect(delta.filter(r => (r.status as string) === 'conflict')).toEqual([])
    if (taps.length === 0) expect(delta.filter(r => r.status === 'created')).toEqual([])
  })
})
