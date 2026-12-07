import { useCallback, useMemo } from 'react'
import { flushSync } from 'react-dom'
import { useThreatParam, type ThreatView } from '../../hooks/useThreatParam'
import {
  computeThreatDelta,
  invariantCounts,
  resolveInvariants,
  threatNeighbourhood,
} from '../../threat-model/resolve'
import type { ThreatModel } from '../../threat-model/types'
import type { SpecData } from '../../types'
import { ThreatDeltaList } from './ThreatDeltaList'
import { ThreatDialog } from './ThreatDialog'
import { ThreatIndex } from './ThreatIndex'
import { sortDeltaRows, withViewTransition } from './threat-view'

interface Props {
  model: ThreatModel
  spec: SpecData
  activeTaps: Set<number>
  onToggleTap(n: number): void
}

function transition(update: () => void): void {
  withViewTransition(() => flushSync(update), {
    startViewTransition: document.startViewTransition?.bind(document),
    matchMedia: window.matchMedia?.bind(window),
  })
}

const VIEWS: Array<{ view: ThreatView; label: string }> = [
  { view: 'delta', label: 'From TAPs' },
  { view: 'browse', label: 'Browse threats' },
]

export function ThreatPanel({ model, spec, activeTaps, onToggleTap }: Props) {
  const knownIds = useMemo(() => new Set(model.threats.map(t => t.id)), [model])
  const { view, threat, setView, openThreat } = useThreatParam(knownIds)

  const rows = useMemo(
    () => sortDeltaRows(computeThreatDelta(model, activeTaps)),
    [model, activeTaps],
  )
  const counts = useMemo(
    () => invariantCounts(resolveInvariants(model, activeTaps)),
    [model, activeTaps],
  )
  const neighbourhood = useMemo(
    () => (threat === null ? null : threatNeighbourhood(model, threat)),
    [model, threat],
  )

  const open = useCallback((id: string | null) => transition(() => openThreat(id)), [openThreat])

  return (
    <section className="section threat-panel" aria-labelledby="threat-panel-title">
      <div className="threat-panel-header">
        <h2 id="threat-panel-title">Threat model</h2>
        <div className="threat-mode" role="group" aria-label="Threat view">
          {VIEWS.map(v => (
            <button
              key={v.view}
              type="button"
              className="threat-mode-btn"
              aria-pressed={view === v.view}
              onClick={() => transition(() => setView(v.view))}
            >
              {v.label}
            </button>
          ))}
        </div>
      </div>
      <p className="threat-note">
        Spec {model.specVersion}. Machine-generated and under review: entries marked Unreviewed have
        not been checked by a person.
      </p>
      {view === 'delta' ? (
        <ThreatDeltaList
          rows={rows}
          counts={counts}
          spec={spec}
          activeTaps={activeTaps}
          onOpen={open}
        />
      ) : (
        <ThreatIndex model={model} onOpen={open} />
      )}
      <ThreatDialog
        model={model}
        spec={spec}
        neighbourhood={neighbourhood}
        activeTaps={activeTaps}
        onToggleTap={onToggleTap}
        onClose={() => open(null)}
      />
    </section>
  )
}
