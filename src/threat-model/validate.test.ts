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
      { id: 'ATK-NETWORK', name: 'Network', capabilities: ['modify traffic'], assumedNot: ['holds keys'], source: [cite], review: unreviewed },
    ],
    threats: [
      { id: 'T-ROLLBACK', title: 'Rollback', description: 'Old metadata is served.', attackers: ['ATK-NETWORK'], source: [cite], review: unreviewed },
    ],
    attackPaths: [
      {
        id: 'AP-ROLLBACK-MIRROR',
        threat: 'T-ROLLBACK',
        attacker: 'ATK-NETWORK',
        preconditions: ['client is online'],
        steps: [{ text: 'Serve old root', blockedBy: ['INV-ROOT-01'] }],
        review: unreviewed,
      },
    ],
    invariants: [
      {
        id: 'INV-ROOT-01',
        statement: 'Root version never decreases.',
        scope: ['client'],
        rationale: 'Prevents rollback.',
        threats: ['T-ROLLBACK'],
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
      id: 'EFF-01',
      kind: 'invariant',
      target: 'INV-ROOT-01',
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
      { id: 'EFF-01', kind: 'threat', type: 'mitigates', target: 'T-ROLLBACK', taps: [], description: 'd', source: [cite], review: unreviewed },
    ]
    expect(() => validateThreatModel(m)).toThrow(/taps/)
  })
})

describe('id formats', () => {
  it('rejects a wrongly prefixed threat id', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].id = 'THR-1'
    expect(() => validateThreatModel(m)).toThrow(/threats\[0\]\.id.*THR-1/)
  })

  it('rejects an invariant with an unknown area', () => {
    const m = minimalModel()
    ;(m.invariants as Array<Record<string, unknown>>)[0].id = 'INV-CORE-01'
    expect(() => validateThreatModel(m)).toThrow(/INV-CORE-01/)
  })

  it('rejects an effect id with one digit', () => {
    const m = minimalModel()
    m.effects = [
      { id: 'EFF-1', kind: 'threat', type: 'mitigates', target: 'T-ROLLBACK', taps: [1], description: 'd', source: [cite], review: unreviewed },
    ]
    expect(() => validateThreatModel(m)).toThrow(/EFF-1/)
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
    expect(msgs.join('\n')).toContain('INV-ROOT-01')
    expect(msgs.join('\n')).toContain('TAP 9')
  })

  it('reports an added effect whose invariant does not list the TAP in introducedBy', () => {
    const m = minimalModel()
    m.effects = [
      { id: 'EFF-01', kind: 'invariant', type: 'added', target: 'INV-ROOT-01', taps: [9], description: 'd', source: [cite], review: unreviewed },
    ]
    const msgs = crossCheckThreatModel(typed(m))
    expect(msgs.join('\n')).toContain('EFF-01')
    expect(msgs.join('\n')).toContain('introducedBy')
  })

  it('accepts a matching introducedBy and added effect', () => {
    const m = minimalModel()
    ;(m.invariants as Array<Record<string, unknown>>)[0].introducedBy = [9]
    m.effects = [
      { id: 'EFF-01', kind: 'invariant', type: 'added', target: 'INV-ROOT-01', taps: [9], description: 'd', source: [cite], review: unreviewed },
    ]
    expect(crossCheckThreatModel(typed(m))).toEqual([])
  })

  it('reports duplicate ids across entity types', () => {
    const model = clone(typed(minimalModel()))
    model.threats[0].id = 'ATK-NETWORK'
    const msgs = crossCheckThreatModel(model)
    expect(msgs.join('\n')).toContain('duplicate id "ATK-NETWORK"')
  })

  it('reports references to missing threats, attackers and effect targets', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].attackers = ['ATK-MISSING']
    ;(m.invariants as Array<Record<string, unknown>>)[0].threats = ['T-MISSING']
    ;(m.attackPaths as Array<Record<string, unknown>>)[0].attacker = 'ATK-GONE'
    m.effects = [
      { id: 'EFF-01', kind: 'threat', type: 'creates', target: 'T-GONE', taps: [1], description: 'd', source: [cite], review: unreviewed },
    ]
    const out = crossCheckThreatModel(typed(m)).join('\n')
    for (const id of ['ATK-MISSING', 'T-MISSING', 'ATK-GONE', 'T-GONE']) expect(out).toContain(id)
  })
})
