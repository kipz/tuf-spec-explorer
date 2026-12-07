import { describe, it, expect } from 'vitest'
import { parseThreatParams } from './useThreatParam'

const known = new Set(['T1', 'T2'])

describe('parseThreatParams', () => {
  it('defaults to delta and no threat', () => {
    expect(parseThreatParams('', known)).toEqual({ view: 'delta', threat: null })
  })
  it('reads view=browse', () => {
    expect(parseThreatParams('?view=browse', known).view).toBe('browse')
  })
  it('ignores an unknown view value', () => {
    expect(parseThreatParams('?view=other', known).view).toBe('delta')
  })
  it('ignores an unknown threat id', () => {
    expect(parseThreatParams('?threat=nope', known).threat).toBeNull()
  })
  it('accepts a known threat id', () => {
    expect(parseThreatParams('?threat=T2&taps=4', known).threat).toBe('T2')
  })
})
