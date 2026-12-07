import type { InvariantEffect } from './types'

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
