import { describe, it, expect } from 'vitest'
import { resolveEffects } from './resolve'
import { invEffect } from './fixtures'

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
    const r = resolveEffects([invEffect([8], 'relaxed'), invEffect([16], 'removed'), combo], new Set([8, 16]))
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
      [invEffect([8], 'relaxed', { statement: 'S1' }), invEffect([16], 'relaxed', { statement: 'S2' })],
      new Set([8, 16]),
    )
    expect(r.winner).toBeNull()
    expect(r.conflict).toHaveLength(2)
  })
})
