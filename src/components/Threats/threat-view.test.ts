import { describe, expect, it, vi } from 'vitest'
import { specData } from '../../data'
import type { SpecData, TapInteraction } from '../../types'
import { invEffect, invariant, model as fixtureModel } from '../../threat-model/fixtures'
import { resolveInvariants, type ThreatDeltaRow } from '../../threat-model/resolve'
import type { Threat, ThreatEffect, ThreatModel } from '../../threat-model/types'
import {
  changedInvariantViews,
  citationAriaLabels,
  citationHref,
  citationLabel,
  creatingTapSets,
  excerptText,
  formatInvariantFooter,
  interactionAnchorId,
  introducedLabel,
  invariantViews,
  matchingInteractions,
  responsibleTapSets,
  sortDeltaRows,
  tapSetLabel,
  tapSetLinks,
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

describe('invariantViews', () => {
  const m = fixtureModel({
    invariants: [
      invariant('INV-A'),
      invariant('INV-B'),
      invariant('INV-N', { introducedBy: [13] }),
      invariant('INV-C'),
    ],
    effects: [
      invEffect([8, 16], 'relaxed', { statement: 'looser' }, 'INV-A'),
      invEffect([13], 'added', {}, 'INV-N'),
      invEffect([8], 'removed', {}, 'INV-C'),
      invEffect([16], 'removed', {}, 'INV-C'),
    ],
  })

  it('shows the in-force statement, status and responsible TAP set for a selection', () => {
    const [a, b] = invariantViews(m, [m.invariants[0], m.invariants[1]], new Set([8, 16]))
    expect([a.status, a.statement, a.tapSets]).toEqual(['relaxed', 'looser', [[8, 16]]])
    expect(a.effect?.statement).toBe('looser')
    expect([b.status, b.statement, b.tapSets]).toEqual(['base', 'statement of INV-B', []])
  })

  it('marks an introducedBy invariant as not in force until its TAP is selected', () => {
    const [off] = invariantViews(m, [m.invariants[2]], new Set())
    expect([off.status, off.statement, off.introducedBy]).toEqual([
      'not-selected',
      'statement of INV-N',
      [13],
    ])
    const [on] = invariantViews(m, [m.invariants[2]], new Set([13]))
    expect([on.status, on.tapSets]).toEqual(['added', [[13]]])
  })

  it('lists every TAP set behind a removal agreed by single-TAP effects', () => {
    const [c] = invariantViews(m, [m.invariants[3]], new Set([8, 16]))
    expect([c.status, c.tapSets]).toEqual(['removed', [[8], [16]]])
  })
})

describe('changedInvariantViews', () => {
  it('drops base rows and orders added, relaxed, replaced, removed, conflict', () => {
    const m = fixtureModel({
      invariants: [
        invariant('INV-R'),
        invariant('INV-BASE'),
        invariant('INV-X'),
        invariant('INV-N', { introducedBy: [4] }),
      ],
      effects: [
        invEffect([8], 'removed', {}, 'INV-R'),
        invEffect([8], 'relaxed', {}, 'INV-X'),
        invEffect([4], 'added', {}, 'INV-N'),
      ],
    })
    const views = changedInvariantViews(resolveInvariants(m, new Set([4, 8])))
    expect(views.map(v => [v.invariant.id, v.status])).toEqual([
      ['INV-N', 'added'],
      ['INV-X', 'relaxed'],
      ['INV-R', 'removed'],
    ])
  })
})

describe('introducedLabel', () => {
  it('names the introducing TAPs', () => {
    expect(introducedLabel([13])).toBe('Introduced by TAP 13')
    expect(introducedLabel([13, 4])).toBe('Introduced by TAP 4, TAP 13')
  })
})

describe('tapSetLinks', () => {
  it('links one entry per matching interaction card', () => {
    const a = interaction([3, 4], 'synergy')
    const b = interaction([4, 3], 'tension')
    expect(tapSetLinks([a, b], [4, 3])).toEqual([
      { text: 'TAP 3 + TAP 4 (synergy)', href: '#interaction-synergy-3-4' },
      { text: 'TAP 3 + TAP 4 (tension)', href: '#interaction-tension-3-4' },
    ])
  })

  it('uses the plain label for a single match', () => {
    expect(tapSetLinks([interaction([3, 4])], [3, 4])).toEqual([
      { text: 'TAP 3 + TAP 4', href: '#interaction-synergy-3-4' },
    ])
  })

  it('does not link a single TAP or a set with no interaction', () => {
    expect(tapSetLinks([interaction([3, 4])], [3])).toEqual([])
    expect(tapSetLinks([interaction([3, 4])], [3, 5])).toEqual([])
  })
})

describe('citation labels', () => {
  const tap = { kind: 'tap', tap: 4, section: 'Rationale', excerpt: '' } as const
  const specCite = { kind: 'spec', anchor: 'update-root', excerpt: '' } as const

  it('shows the source as the visible label', () => {
    expect(citationLabel(tap)).toBe('TAP 4: Rationale')
    expect(citationLabel(specCite)).toBe('Spec: update-root')
  })

  it('starts the accessible name with the visible label and adds the owner', () => {
    expect(citationAriaLabels([tap, specCite], 'INV-ROOT-01')).toEqual([
      'TAP 4: Rationale, cited by INV-ROOT-01',
      'Spec: update-root, cited by INV-ROOT-01',
    ])
  })

  it('gives the same citation on two entities different accessible names', () => {
    expect(citationAriaLabels([specCite], 'T-A')).not.toEqual(
      citationAriaLabels([specCite], 'INV-A'),
    )
  })

  it('numbers repeated sections within one entity', () => {
    expect(citationAriaLabels([tap, specCite, tap], 'EFF-01')).toEqual([
      'TAP 4: Rationale, cited by EFF-01, excerpt 1 of 2',
      'Spec: update-root, cited by EFF-01',
      'TAP 4: Rationale, cited by EFF-01, excerpt 2 of 2',
    ])
  })
})
