import type {
  AttackPath,
  Invariant,
  InvariantEffect,
  Threat,
  ThreatEffect,
  ThreatModel,
} from './types'

const unreviewed = { state: 'unreviewed' } as const
const cite = { kind: 'spec', anchor: 'root', excerpt: 'Root is trusted.' } as const

let counter = 0

export function invEffect(
  taps: number[],
  type: InvariantEffect['type'],
  extra: Partial<InvariantEffect> = {},
  target = 'INV-ROOT-01',
): InvariantEffect {
  counter += 1
  const e: InvariantEffect = {
    id: `EFF-${String(counter).padStart(2, '0')}`,
    kind: 'invariant',
    type,
    target,
    taps,
    description: 'd',
    source: [cite],
    review: unreviewed,
    ...extra,
  }
  if (type === 'relaxed' && e.statement === undefined) e.statement = 'relaxed statement'
  if (type === 'replaced' && e.replacedBy === undefined) e.replacedBy = 'INV-ROOT-02'
  return e
}

export function thrEffect(
  taps: number[],
  type: ThreatEffect['type'],
  target = 'THR-A',
): ThreatEffect {
  counter += 1
  return {
    id: `EFF-${String(counter).padStart(2, '0')}`,
    kind: 'threat',
    type,
    target,
    taps,
    description: 'd',
    source: [cite],
    review: unreviewed,
  }
}

export function invariant(id: string, extra: Partial<Invariant> = {}): Invariant {
  return {
    id,
    statement: `statement of ${id}`,
    scope: ['client'],
    rationale: 'r',
    threats: [],
    source: [cite],
    constraints: [],
    checkGuidance: { violation: 'v', evidence: 'e' },
    review: unreviewed,
    ...extra,
  }
}

export function threat(id: string, extra: Partial<Threat> = {}): Threat {
  return {
    id,
    title: id,
    description: 'd',
    attackers: [],
    source: [cite],
    review: unreviewed,
    ...extra,
  }
}

export function path(id: string, threatId: string, blockedBy: string[]): AttackPath {
  return {
    id,
    threat: threatId,
    attacker: 'ATT-A',
    preconditions: [],
    steps: [{ text: 's', blockedBy }],
    review: unreviewed,
  }
}

export function model(parts: Partial<ThreatModel>): ThreatModel {
  return {
    formatVersion: 1,
    specVersion: '1.0.37',
    tapsCommit: 'x',
    specCommit: 'x',
    attackers: [],
    threats: [],
    attackPaths: [],
    invariants: [],
    effects: [],
    noEffectTaps: [],
    ...parts,
  }
}
