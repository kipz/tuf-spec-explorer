import { describe, expect, it, vi } from 'vitest'
import { specData } from '../../data'
import type { SpecData, TapInteraction } from '../../types'
import type { ThreatDeltaRow } from '../../threat-model/resolve'
import type { Threat, ThreatEffect, ThreatModel } from '../../threat-model/types'
import {
  citationHref,
  creatingTapSets,
  excerptText,
  formatInvariantFooter,
  interactionAnchorId,
  matchingInteractions,
  responsibleTapSets,
  sortDeltaRows,
  tapSetLabel,
  tapUrl,
  withViewTransition,
} from './threat-view'

const interaction = (taps: number[], type: TapInteraction['type'] = 'synergy'): TapInteraction => ({
  taps,
  type,
  severity: 'info',
  title: '',
  description: '',
})

const effect = (
  id: string,
  taps: number[],
  type: ThreatEffect['type'] = 'creates',
): ThreatEffect => ({
  id,
  kind: 'threat',
  type,
  target: 'T-A',
  taps,
  description: '',
  source: [],
  review: { state: 'unreviewed' },
})

const spec = {
  spec: { url: 'https://spec.example/latest/' },
  taps: [{ tap: 4, url: 'https://taps.example/tap4.md' }],
  incorporatedTaps: [{ tap: 9 }],
} as unknown as SpecData

describe('matchingInteractions', () => {
  it('matches interaction taps to effect taps as sets, ignoring order', () => {
    const a = interaction([18, 8])
    const b = interaction([8, 18, 3])
    const c = interaction([8])
    expect(matchingInteractions([a, b, c], [8, 18])).toEqual([a])
  })

  it('returns every interaction on the same set', () => {
    const a = interaction([3, 4], 'synergy')
    const b = interaction([4, 3], 'tension')
    expect(matchingInteractions([a, b], [3, 4])).toEqual([a, b])
  })

  it('does not treat a repeated TAP as a different set size', () => {
    expect(matchingInteractions([interaction([8, 8])], [8, 18])).toEqual([])
  })
})

describe('interactionAnchorId', () => {
  it('is independent of TAP order', () => {
    expect(interactionAnchorId(interaction([18, 8], 'tension'))).toBe('interaction-tension-8-18')
    expect(interactionAnchorId(interaction([8, 18], 'tension'))).toBe('interaction-tension-8-18')
  })

  it('is unique across the shipped interactions', () => {
    const ids = specData.tapInteractions.map(interactionAnchorId)
    expect(new Set(ids).size).toBe(ids.length)
  })
})

describe('responsibleTapSets', () => {
  it('returns each distinct TAP set once, sorted within the set', () => {
    expect(
      responsibleTapSets([effect('E1', [16]), effect('E2', [18, 8]), effect('E3', [16])]),
    ).toEqual([[16], [8, 18]])
  })
})

describe('tapSetLabel', () => {
  it('joins TAPs with a plus', () => {
    expect(tapSetLabel([18, 8])).toBe('TAP 8 + TAP 18')
    expect(tapSetLabel([4])).toBe('TAP 4')
  })
})

describe('creatingTapSets', () => {
  it('lists the TAP sets whose effects create the threat', () => {
    const model = {
      effects: [
        effect('E1', [16], 'creates'),
        effect('E2', [4], 'mitigates'),
        effect('E3', [8, 18], 'creates'),
        { ...effect('E4', [5], 'creates'), target: 'T-OTHER' },
      ],
    } as unknown as ThreatModel
    expect(creatingTapSets(model, { id: 'T-A', introducedBy: [16] } as Threat)).toEqual([
      [16],
      [8, 18],
    ])
  })

  it('falls back to introducedBy when no creating effect is recorded', () => {
    const model = { effects: [] } as unknown as ThreatModel
    expect(creatingTapSets(model, { id: 'T-A', introducedBy: [13] } as Threat)).toEqual([[13]])
  })

  it('returns nothing for a base threat', () => {
    const model = { effects: [] } as unknown as ThreatModel
    expect(creatingTapSets(model, { id: 'T-A' } as Threat)).toEqual([])
  })
})

describe('formatInvariantFooter', () => {
  it('uses the fixed wording', () => {
    expect(formatInvariantFooter({ base: 31, added: 3, relaxed: 1, replaced: 0, removed: 2 })).toBe(
      'Invariants in force: 31 base, +3 added, 1 relaxed, 0 replaced, 2 removed',
    )
  })
})

describe('sortDeltaRows', () => {
  it('orders created, weakened, mitigated, unchanged and keeps catalogue order within a status', () => {
    const row = (id: string, status: ThreatDeltaRow['status']) =>
      ({ threat: { id }, status, effects: [], defended: true }) as unknown as ThreatDeltaRow
    const rows = [
      row('a', 'unchanged'),
      row('b', 'mitigated'),
      row('c', 'created'),
      row('d', 'weakened'),
      row('e', 'created'),
    ]
    expect(sortDeltaRows(rows).map(r => r.threat.id)).toEqual(['c', 'e', 'd', 'b', 'a'])
  })
})

describe('tapUrl', () => {
  it('uses the spec data URL for a toggleable TAP', () => {
    expect(tapUrl(spec, 4)).toBe('https://taps.example/tap4.md')
  })

  it('links an incorporated or unknown TAP to the TAP repository', () => {
    expect(tapUrl(spec, 9)).toBe('https://github.com/theupdateframework/taps/blob/master/tap9.md')
  })
})

describe('citationHref', () => {
  it('appends the anchor to the spec URL', () => {
    expect(citationHref(spec, { kind: 'spec', anchor: 'update-root', excerpt: '' })).toBe(
      'https://spec.example/latest/#update-root',
    )
  })

  it('links a TAP citation to the TAP URL', () => {
    expect(citationHref(spec, { kind: 'tap', tap: 4, section: 'Rationale', excerpt: '' })).toBe(
      'https://taps.example/tap4.md',
    )
  })

  it('passes the result through safeHref', () => {
    const bad = { ...spec, spec: { url: 'javascript:alert(1)//' } } as unknown as SpecData
    expect(citationHref(bad, { kind: 'spec', anchor: 'x', excerpt: '' })).toBe('#')
  })
})

describe('excerptText', () => {
  it('drops markup and decodes entities', () => {
    expect(excerptText('a <a for="root">KEYID</a> &lt;b&gt; &amp; &quot;c&quot; &#39;d&#39;')).toBe(
      'a KEYID <b> & "c" \'d\'',
    )
  })

  it('collapses whitespace', () => {
    expect(excerptText('  one\n   two ')).toBe('one two')
  })
})

describe('withViewTransition', () => {
  const reduced = (matches: boolean) => () => ({ matches })

  it('runs the update inside a view transition when supported', () => {
    const update = vi.fn()
    const startViewTransition = vi.fn((cb: () => void) => cb())
    withViewTransition(update, { startViewTransition, matchMedia: reduced(false) })
    expect(startViewTransition).toHaveBeenCalledOnce()
    expect(update).toHaveBeenCalledOnce()
  })

  it('runs the update directly under reduced motion', () => {
    const update = vi.fn()
    const startViewTransition = vi.fn()
    withViewTransition(update, { startViewTransition, matchMedia: reduced(true) })
    expect(startViewTransition).not.toHaveBeenCalled()
    expect(update).toHaveBeenCalledOnce()
  })

  it('runs the update directly when view transitions are missing', () => {
    const update = vi.fn()
    withViewTransition(update, { matchMedia: reduced(false) })
    expect(update).toHaveBeenCalledOnce()
  })
})
