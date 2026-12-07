import { describe, it, expect } from 'vitest'
import { validateThreatModel, crossCheckThreatModel } from './validate'
import { ValidationError } from '../data/validate'
import type { ThreatModel } from './types'

const cite = { kind: 'spec', anchor: 'root', excerpt: 'Root is trusted.' }
const unreviewed = { state: 'unreviewed' }

function minimalModel(): Record<string, unknown> {
  return {
    formatVersion: 1,
    specVersion: '1.0.37',
    tapsCommit: 'a'.repeat(40),
    specCommit: 'b'.repeat(40),
    attackers: [
      { id: 'ATK-1', name: 'Network', capabilities: ['modify traffic'], assumedNot: ['holds keys'], source: [cite], review: unreviewed },
    ],
    threats: [
      { id: 'THR-1', title: 'Rollback', description: 'Old metadata is served.', attackers: ['ATK-1'], source: [cite], review: unreviewed },
    ],
    attackPaths: [
      {
        id: 'AP-1',
        threat: 'THR-1',
        attacker: 'ATK-1',
        preconditions: ['client is online'],
        steps: [{ text: 'Serve old root', blockedBy: ['INV-ROOT-1'] }],
        review: unreviewed,
      },
    ],
    invariants: [
      {
        id: 'INV-ROOT-1',
        statement: 'Root version never decreases.',
        scope: ['client'],
        rationale: 'Prevents rollback.',
        threats: ['THR-1'],
        source: [cite],
        constraints: [],
        checkGuidance: { violation: 'Accepts lower version', evidence: 'Version comparison' },
        review: unreviewed,
      },
    ],
    effects: [],
    noEffectTaps: [],
  }
}

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T
}

function typed(m: Record<string, unknown>): ThreatModel {
  return validateThreatModel(m)
}

describe('validateThreatModel', () => {
  it('accepts the minimal model', () => {
    const model = typed(minimalModel())
    expect(model.invariants).toHaveLength(1)
    expect(crossCheckThreatModel(model)).toEqual([])
  })

  it('rejects an invariant with empty source', () => {
    const m = minimalModel()
    ;(m.invariants as Array<Record<string, unknown>>)[0].source = []
    expect(() => validateThreatModel(m)).toThrow(ValidationError)
    expect(() => validateThreatModel(m)).toThrow(/source/)
  })

  it('rejects an unknown review state', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].review = { state: 'approved' }
    expect(() => validateThreatModel(m)).toThrow(/review\.state/)
  })

  it('rejects a malformed hash', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].source = [{ ...cite, hash: 'xyz' }]
    expect(() => validateThreatModel(m)).toThrow(/hash/)
  })

  it('rejects relaxed and replaced effects without statement or replacedBy', () => {
    const base = {
      id: 'EF-1',
      kind: 'invariant',
      target: 'INV-ROOT-1',
      taps: [1],
      description: 'd',
      source: [cite],
      review: unreviewed,
    }
    for (const [type, field] of [
      ['relaxed', 'statement'],
      ['replaced', 'replacedBy'],
    ]) {
      const m = minimalModel()
      m.effects = [{ ...base, type }]
      expect(() => validateThreatModel(m)).toThrow(new RegExp(field))
      m.effects = [{ ...base, type, [field]: 'x' }]
      expect(() => validateThreatModel(m)).not.toThrow()
    }
  })

  it('rejects effects with empty taps', () => {
    const m = minimalModel()
    m.effects = [
      { id: 'EF-1', kind: 'threat', type: 'mitigates', target: 'THR-1', taps: [], description: 'd', source: [cite], review: unreviewed },
    ]
    expect(() => validateThreatModel(m)).toThrow(/taps/)
  })
})

describe('crossCheckThreatModel', () => {
  it('reports a path whose blockedBy names a missing invariant', () => {
    const m = minimalModel()
    ;(m.attackPaths as Array<{ id: string; steps: Array<{ blockedBy: string[] }> }>)[0].id = 'AP-X'
    ;(m.attackPaths as Array<{ steps: Array<{ blockedBy: string[] }> }>)[0].steps[0].blockedBy = ['INV-ROOT-99']
    const msgs = crossCheckThreatModel(typed(m))
    expect(msgs.join('\n')).toContain('AP-X')
    expect(msgs.join('\n')).toContain('INV-ROOT-99')
  })

  it('reports an introducedBy invariant with no matching added effect', () => {
    const m = minimalModel()
    ;(m.invariants as Array<Record<string, unknown>>)[0].introducedBy = [9]
    const msgs = crossCheckThreatModel(typed(m))
    expect(msgs.join('\n')).toContain('INV-ROOT-1')
    expect(msgs.join('\n')).toContain('TAP 9')
  })

  it('reports an added effect whose invariant does not list the TAP in introducedBy', () => {
    const m = minimalModel()
    m.effects = [
      { id: 'EF-1', kind: 'invariant', type: 'added', target: 'INV-ROOT-1', taps: [9], description: 'd', source: [cite], review: unreviewed },
    ]
    const msgs = crossCheckThreatModel(typed(m))
    expect(msgs.join('\n')).toContain('EF-1')
    expect(msgs.join('\n')).toContain('introducedBy')
  })

  it('accepts a matching introducedBy and added effect', () => {
    const m = minimalModel()
    ;(m.invariants as Array<Record<string, unknown>>)[0].introducedBy = [9]
    m.effects = [
      { id: 'EF-1', kind: 'invariant', type: 'added', target: 'INV-ROOT-1', taps: [9], description: 'd', source: [cite], review: unreviewed },
    ]
    expect(crossCheckThreatModel(typed(m))).toEqual([])
  })

  it('reports duplicate ids across entity types', () => {
    const m = clone(minimalModel())
    ;(m.threats as Array<Record<string, unknown>>)[0].id = 'ATK-1'
    const msgs = crossCheckThreatModel(typed(m))
    expect(msgs.join('\n')).toContain('duplicate id "ATK-1"')
  })

  it('reports references to missing threats, attackers and effect targets', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].attackers = ['ATK-9']
    ;(m.invariants as Array<Record<string, unknown>>)[0].threats = ['THR-9']
    ;(m.attackPaths as Array<Record<string, unknown>>)[0].attacker = 'ATK-8'
    m.effects = [
      { id: 'EF-1', kind: 'threat', type: 'creates', target: 'THR-7', taps: [1], description: 'd', source: [cite], review: unreviewed },
    ]
    const out = crossCheckThreatModel(typed(m)).join('\n')
    for (const id of ['ATK-9', 'THR-9', 'ATK-8', 'THR-7']) expect(out).toContain(id)
  })
})
