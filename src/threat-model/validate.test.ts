import { describe, it, expect } from 'vitest'
import { readFileSync } from 'fs'
import { validateThreatModel, crossCheckThreatModel, crossCheckAgainstSpec, checkCompleteness, ID_PATTERNS } from './validate'
import type { SpecData } from '../types'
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

  it('rejects effects that repeat a tap', () => {
    const m = minimalModel()
    m.effects = [
      { id: 'EFF-01', kind: 'threat', type: 'mitigates', target: 'T-ROLLBACK', taps: [8, 8], description: 'd', source: [cite], review: unreviewed },
    ]
    expect(() => validateThreatModel(m)).toThrow(/effects\[0\]\.taps.*duplicate/)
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

  it('reports an introducedBy threat with no matching creates effect', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].introducedBy = [9]
    const msgs = crossCheckThreatModel(typed(m)).join('\n')
    expect(msgs).toContain('T-ROLLBACK')
    expect(msgs).toContain('TAP 9')
  })

  it('reports a creates effect whose TAPs the threat introducedBy does not list', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].introducedBy = [9]
    m.effects = [
      { id: 'EFF-01', kind: 'threat', type: 'creates', target: 'T-ROLLBACK', taps: [9, 16], description: 'd', source: [cite], review: unreviewed },
    ]
    const msgs = crossCheckThreatModel(typed(m)).join('\n')
    expect(msgs).toContain('EFF-01')
    expect(msgs).toContain('TAP 16')
  })

  it('reports a creates effect on a threat with no introducedBy', () => {
    const m = minimalModel()
    m.effects = [
      { id: 'EFF-01', kind: 'threat', type: 'creates', target: 'T-ROLLBACK', taps: [9], description: 'd', source: [cite], review: unreviewed },
    ]
    expect(crossCheckThreatModel(typed(m)).join('\n')).toContain('EFF-01')
  })

  it('accepts a matching threat introducedBy and creates effect', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].introducedBy = [9]
    m.effects = [
      { id: 'EFF-01', kind: 'threat', type: 'creates', target: 'T-ROLLBACK', taps: [9], description: 'd', source: [cite], review: unreviewed },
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

function minimalSpec(): SpecData {
  const tap = (n: number, ids: string[] = []) => ({
    tap: n,
    title: `TAP ${n}`,
    status: 'Accepted',
    url: '',
    summary: '',
    dependencies: [],
    requiresMajorBump: false,
    constraintChanges: ids.map(constraintId => ({ type: 'added', constraintId, detail: '' })),
    securityImpact: { mitigates: [], description: '' },
  })
  return {
    spec: {
      version: '1.0.37',
      lastModified: '',
      url: '',
      editors: [],
      roles: {},
      attacks: ['Rollback'],
      constraints: { root: { id: 'C-ROOT', description: '', specSection: 'root-section', status: 'active' } },
    },
    incorporatedTaps: [{ tap: 9, title: 'Incorporated', status: 'Final', summary: '' }],
    taps: [tap(8, ['C-NEW']), tap(16)],
    tapInteractions: [],
    processTaps: [],
    implementations: [],
  } as unknown as SpecData
}

function coveredModel(): Record<string, unknown> {
  const m = minimalModel()
  ;(m.threats as Array<Record<string, unknown>>)[0].specAttack = 'Rollback'
  m.noEffectTaps = [{ tap: 8, reason: 'none' }, { tap: 16, reason: 'none' }]
  return m
}

const anchors = new Set(['root'])

describe('crossCheckAgainstSpec', () => {
  it('accepts a model that covers the spec data', () => {
    expect(crossCheckAgainstSpec(typed(coveredModel()), minimalSpec(), anchors)).toEqual([])
  })

  it('effect taps must be toggleable taps', () => {
    const m = coveredModel()
    m.noEffectTaps = [{ tap: 16, reason: 'none' }]
    m.effects = [
      { id: 'EFF-01', kind: 'invariant', type: 'removed', target: 'INV-ROOT-01', taps: [9], description: 'd', source: [cite], review: unreviewed },
      { id: 'EFF-02', kind: 'invariant', type: 'removed', target: 'INV-ROOT-01', taps: [8], description: 'd', source: [cite], review: unreviewed },
    ]
    const msgs = crossCheckAgainstSpec(typed(m), minimalSpec(), anchors)
    expect(msgs).toHaveLength(1)
    expect(msgs[0]).toMatch(/EFF-01.*TAP 9/)
  })

  it('invariant.constraints must be spec constraint ids or TAP-introduced ids', () => {
    const m = coveredModel()
    ;(m.invariants as Array<Record<string, unknown>>)[0].constraints = ['C-ROOT', 'C-NEW', 'C-BOGUS']
    const msgs = crossCheckAgainstSpec(typed(m), minimalSpec(), anchors)
    expect(msgs).toHaveLength(1)
    expect(msgs[0]).toMatch(/INV-ROOT-01.*C-BOGUS/)
  })

  it('every spec.attacks string maps to exactly one threat.specAttack', () => {
    const m = coveredModel()
    delete (m.threats as Array<Record<string, unknown>>)[0].specAttack
    expect(crossCheckAgainstSpec(typed(m), minimalSpec(), anchors).join('\n')).toMatch(/Rollback/)

    const dup = coveredModel()
    ;(dup.threats as Array<Record<string, unknown>>).push({
      ...(dup.threats as Array<Record<string, unknown>>)[0],
      id: 'T-OTHER',
    })
    expect(crossCheckAgainstSpec(typed(dup), minimalSpec(), anchors).join('\n')).toMatch(/Rollback.*2 threats/)
  })

  it('a threat specAttack that is not a spec attack is reported', () => {
    const m = coveredModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].specAttack = 'Teleport'
    expect(crossCheckAgainstSpec(typed(m), minimalSpec(), anchors).join('\n')).toMatch(/Teleport/)
  })

  it('noEffectTaps may name incorporated TAPs but not unknown ones', () => {
    const m = coveredModel()
    m.noEffectTaps = [...(m.noEffectTaps as unknown[]), { tap: 9, reason: 'r' }, { tap: 99, reason: 'r' }]
    const msgs = crossCheckAgainstSpec(typed(m), minimalSpec(), anchors)
    expect(msgs).toEqual([expect.stringMatching(/noEffectTaps.*TAP 99.*not a TAP/)])
  })

  it('noEffectTaps rejects duplicates and TAPs that have effects', () => {
    const m = coveredModel()
    m.effects = [
      { id: 'EFF-01', kind: 'invariant', type: 'removed', target: 'INV-ROOT-01', taps: [8], description: 'd', source: [cite], review: unreviewed },
    ]
    m.noEffectTaps = [...(m.noEffectTaps as unknown[]), { tap: 9, reason: 'r' }, { tap: 9, reason: 'again' }]
    const msgs = crossCheckAgainstSpec(typed(m), minimalSpec(), anchors).join('\n')
    expect(msgs).toMatch(/noEffectTaps.*TAP 9.*more than once/)
    expect(msgs).toMatch(/noEffectTaps.*TAP 8.*has effects/)
  })

  it('every toggleable tap has an effect or a noEffectTaps entry', () => {
    const m = coveredModel()
    m.noEffectTaps = [{ tap: 8, reason: 'none' }]
    const msgs = crossCheckAgainstSpec(typed(m), minimalSpec(), anchors)
    expect(msgs).toHaveLength(1)
    expect(msgs[0]).toMatch(/TAP 16/)
  })

  it('spec citations anchor must be a spec constraint section or a known anchor', () => {
    const m = coveredModel()
    ;(m.invariants as Array<Record<string, unknown>>)[0].source = [
      { kind: 'spec', anchor: 'root-section', excerpt: 'x' },
      { kind: 'spec', anchor: 'nowhere', excerpt: 'x' },
    ]
    const msgs = crossCheckAgainstSpec(typed(m), minimalSpec(), anchors)
    expect(msgs).toHaveLength(1)
    expect(msgs[0]).toMatch(/INV-ROOT-01.*nowhere/)
  })

  it('skips the anchor check when no anchors are supplied', () => {
    expect(crossCheckAgainstSpec(typed(coveredModel()), minimalSpec(), null)).toEqual([])
  })

  it('completeness is a warning only for an empty catalogue', () => {
    const empty = typed({ ...minimalModel(), attackers: [], threats: [], attackPaths: [], invariants: [] })
    expect(crossCheckAgainstSpec(empty, minimalSpec(), null)).toEqual([])
    expect(checkCompleteness(empty, minimalSpec()).join('\n')).toMatch(/Rollback.*TAP 8/s)

    const populated = typed({ ...minimalModel(), noEffectTaps: [] })
    expect(crossCheckAgainstSpec(populated, minimalSpec(), anchors).join('\n')).toMatch(/Rollback/)
  })
})

describe('integer TAP numbers', () => {
  it('rejects a fractional TAP in a citation', () => {
    const m = minimalModel()
    ;(m.threats as Array<Record<string, unknown>>)[0].source = [
      { kind: 'tap', tap: 8.5, section: 'Motivation', excerpt: 'e' },
    ]
    expect(() => validateThreatModel(m)).toThrow(/threats\[0\]\.source\[0\]\.tap.*integer/)
  })

  it('rejects a fractional TAP in noEffectTaps', () => {
    const m = minimalModel()
    m.noEffectTaps = [{ tap: 1.5, reason: 'r' }]
    expect(() => validateThreatModel(m)).toThrow(/noEffectTaps\[0\]\.tap.*integer/)
  })
})

describe('schema.json', () => {
  type Def = { properties?: { id?: { pattern?: string } }; oneOf?: Def[] }
  const schema = JSON.parse(
    readFileSync(new URL('../../threat-model/schema.json', import.meta.url), 'utf8'),
  ) as { $defs: Record<string, Def> }
  const idPatterns = (d: Def): Array<string | undefined> =>
    d.oneOf ? d.oneOf.flatMap(idPatterns) : [d.properties?.id?.pattern]

  it.each(Object.entries(ID_PATTERNS))('%s id pattern matches the validator', (def, re) => {
    const patterns = idPatterns(schema.$defs[def])
    expect(patterns.length).toBeGreaterThan(0)
    for (const p of patterns) expect(p).toBe(re.source)
  })
})

describe('unknown properties', () => {
  it.each([
    ['top level', (m: Record<string, unknown>) => (m.extra = 1), /^extra|\.extra/],
    ['threat', (m: Record<string, unknown>) => ((m.threats as Array<Record<string, unknown>>)[0].titel = 'x'), /threats\[0\]\.titel/],
    ['citation', (m: Record<string, unknown>) => ((m.threats as Array<Record<string, unknown>>)[0].source = [{ ...cite, tap: 8 }]), /threats\[0\]\.source\[0\]\.tap/],
    ['attack path step', (m: Record<string, unknown>) => (((m.attackPaths as Array<Record<string, unknown>>)[0].steps as Array<Record<string, unknown>>)[0].blockBy = []), /steps\[0\]\.blockBy/],
    ['review', (m: Record<string, unknown>) => ((m.invariants as Array<Record<string, unknown>>)[0].review = { state: 'unreviewed', by: 'x' }), /invariants\[0\]\.review\.by/],
    ['checkGuidance', (m: Record<string, unknown>) => (((m.invariants as Array<Record<string, unknown>>)[0].checkGuidance as Record<string, unknown>).hint = 'x'), /checkGuidance\.hint/],
  ])('rejects an unknown property on %s', (_name, mutate, where) => {
    const m = minimalModel()
    mutate(m)
    expect(() => validateThreatModel(m)).toThrow(where)
    expect(() => validateThreatModel(m)).toThrow(/unknown property/)
  })
})

describe('schema.json invariant effect fields', () => {
  type Cond = { if: { properties: { type: { const?: string; enum?: string[] } } }; then: { required?: string[]; not?: { anyOf: Array<{ required: string[] }> } } }
  const schema = JSON.parse(
    readFileSync(new URL('../../threat-model/schema.json', import.meta.url), 'utf8'),
  ) as { $defs: { effect: { oneOf: Array<{ properties: { kind: { const: string } }; allOf?: Cond[] }> } } }
  const branch = schema.$defs.effect.oneOf.find(b => b.properties.kind.const === 'invariant')!
  const rules = (type: string) => {
    const conds = (branch.allOf ?? []).filter(c => {
      const t = c.if.properties.type
      return t.const === type || (t.enum ?? []).includes(type)
    })
    return {
      required: conds.flatMap(c => c.then.required ?? []).sort(),
      forbidden: conds.flatMap(c => (c.then.not?.anyOf ?? []).flatMap(a => a.required)).sort(),
    }
  }

  it.each([
    ['relaxed', ['statement'], ['replacedBy']],
    ['replaced', ['replacedBy'], ['statement']],
    ['added', [], ['replacedBy', 'statement']],
    ['removed', [], ['replacedBy', 'statement']],
  ])('%s requires %j and forbids %j, as the validator does', (type, required, forbidden) => {
    expect(rules(type)).toEqual({ required, forbidden })
  })

  it.each(['added', 'removed', 'replaced'])('the validator rejects statement on a %s effect', type => {
    const m = minimalModel()
    m.effects = [
      { id: 'EFF-01', kind: 'invariant', type, target: 'INV-ROOT-01', taps: [8], description: 'd', statement: 's', ...(type === 'replaced' ? { replacedBy: 'INV-ROOT-01' } : {}), source: [cite], review: unreviewed },
    ]
    expect(() => validateThreatModel(m)).toThrow(/statement.*unknown property/)
  })
})
