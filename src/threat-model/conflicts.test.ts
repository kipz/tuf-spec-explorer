import { describe, it, expect } from 'vitest'
import { findUnresolvedConflicts, validateThreatModel, crossCheckThreatModel } from './validate'
import { invEffect } from './fixtures'
import type { ThreatModel, InvariantEffect } from './types'

const cite = { kind: 'spec', anchor: 'root', excerpt: 'Root is trusted.' }
const unreviewed = { state: 'unreviewed' }

function modelWith(effects: InvariantEffect[], invariantCount = 1): ThreatModel {
  const invariants = Array.from({ length: invariantCount }, (_, i) => ({
    id: `INV-ROOT-${String(i + 1).padStart(2, '0')}`,
    statement: 'Root version never decreases.',
    scope: ['client'],
    rationale: 'Prevents rollback.',
    threats: ['T-ROLLBACK'],
    source: [cite],
    constraints: [],
    checkGuidance: { violation: 'v', evidence: 'e' },
    review: unreviewed,
  }))
  return validateThreatModel({
    formatVersion: 1,
    specVersion: '1.0.37',
    tapsCommit: 'a'.repeat(40),
    specCommit: 'b'.repeat(40),
    attackers: [{ id: 'ATK-NETWORK', name: 'N', capabilities: [], assumedNot: [], source: [cite], review: unreviewed }],
    threats: [{ id: 'T-ROLLBACK', title: 'R', description: 'd', attackers: ['ATK-NETWORK'], source: [cite], review: unreviewed }],
    attackPaths: [],
    invariants,
    effects,
    noEffectTaps: [],
  })
}

describe('findUnresolvedConflicts', () => {
  it('reports the pair with no combination effect', () => {
    const m = modelWith([invEffect([8], 'relaxed'), invEffect([16], 'removed')])
    expect(findUnresolvedConflicts(m)).toEqual([{ invariant: 'INV-ROOT-01', taps: [8, 16] }])
  })

  it('reports a single tap with two differing effects', () => {
    const m = modelWith([invEffect([8], 'relaxed'), invEffect([8], 'removed')])
    expect(findUnresolvedConflicts(m)).toEqual([{ invariant: 'INV-ROOT-01', taps: [8] }])
  })

  it('reports a single-tap conflict that a larger combination masks', () => {
    const m = modelWith([
      invEffect([8], 'relaxed'),
      invEffect([8], 'removed'),
      invEffect([16], 'removed'),
      invEffect([8, 16], 'relaxed', { statement: 'X' }),
    ])
    expect(findUnresolvedConflicts(m)).toEqual([{ invariant: 'INV-ROOT-01', taps: [8] }])
  })

  it('accepts the pair when a combination effect exists', () => {
    const m = modelWith([invEffect([8], 'relaxed'), invEffect([16], 'removed'), invEffect([8, 16], 'relaxed', { statement: 'S' })])
    expect(findUnresolvedConflicts(m)).toEqual([])
  })

  it('does not report taps that agree', () => {
    const m = modelWith([invEffect([8], 'relaxed', { statement: 'S' }), invEffect([16], 'relaxed', { statement: 'S' })])
    expect(findUnresolvedConflicts(m)).toEqual([])
  })

  it('three taps: pairwise combinations do not resolve the triple', () => {
    const m = modelWith([
      invEffect([3], 'relaxed', { statement: 'A' }),
      invEffect([8], 'relaxed', { statement: 'B' }),
      invEffect([16], 'removed'),
      invEffect([3, 8], 'relaxed', { statement: 'C' }),
      invEffect([3, 16], 'relaxed', { statement: 'D' }),
      invEffect([8, 16], 'relaxed', { statement: 'E' }),
    ])
    expect(findUnresolvedConflicts(m)).toEqual([{ invariant: 'INV-ROOT-01', taps: [3, 8, 16] }])
  })

  it('checks each invariant separately', () => {
    const m = modelWith(
      [invEffect([8], 'relaxed', {}, 'INV-ROOT-01'), invEffect([16], 'removed', {}, 'INV-ROOT-02')],
      2,
    )
    expect(findUnresolvedConflicts(m)).toEqual([])
  })

  it('throws when more than 12 taps touch one invariant', () => {
    const effects = Array.from({ length: 13 }, (_, i) => invEffect([i + 1], 'removed'))
    expect(() => findUnresolvedConflicts(modelWith(effects))).toThrow(/12/)
  })

  it('is reported by crossCheckThreatModel', () => {
    const m = modelWith([invEffect([8], 'relaxed'), invEffect([16], 'removed')])
    expect(crossCheckThreatModel(m).join('\n')).toMatch(/INV-ROOT-01.*8.*16/)
  })
})
