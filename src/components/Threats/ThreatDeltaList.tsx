import {
  invariantCounts,
  type ResolvedInvariant,
  type ThreatDeltaRow,
} from '../../threat-model/resolve'
import type { SpecData } from '../../types'
import { InvariantStatus } from './InvariantStatus'
import { ReviewBadge } from './ReviewBadge'
import { TapSets } from './TapSet'
import { changedInvariantViews, formatInvariantFooter, responsibleTapSets } from './threat-view'

interface Props {
  rows: ThreatDeltaRow[]
  invariants: ResolvedInvariant[]
  spec: SpecData
  activeTaps: Set<number>
  onOpen: (threatId: string) => void
}

export function ThreatDeltaList({ rows, invariants, spec, activeTaps, onOpen }: Props) {
  const selected = [...activeTaps].sort((a, b) => a - b)
  const changed = changedInvariantViews(invariants)
  return (
    <>
      <p className="threat-selected">
        {selected.length === 0
          ? 'No TAPs selected: showing the base threat model.'
          : `Selected: ${selected.map(t => `TAP ${t}`).join(', ')}`}
      </p>
      <ul className="threat-delta">
        {rows.map(row => (
          <li key={row.threat.id} className="threat-row">
            <span className={`chip chip-${row.status}`}>{row.status}</span>
            <div className="threat-row-body">
              <button type="button" className="threat-link" onClick={() => onOpen(row.threat.id)}>
                {row.threat.title}
              </button>
              <div className="threat-row-meta">
                <span className="threat-id">{row.threat.id}</span>
                <TapSets sets={responsibleTapSets(row.effects)} spec={spec} />
                {!row.defended && <span className="no-defence">No defence recorded</span>}
                <ReviewBadge review={row.threat.review} />
              </div>
            </div>
          </li>
        ))}
      </ul>
      <details className="threat-footer">
        <summary>{formatInvariantFooter(invariantCounts(invariants))}</summary>
        {changed.length === 0 ? (
          <p>No selected TAP changes an invariant.</p>
        ) : (
          <ul className="invariant-changes">
            {changed.map(view => (
              <li key={view.invariant.id}>
                <div className="threat-row-meta">
                  <span className="threat-id">{view.invariant.id}</span>
                  <InvariantStatus view={view} spec={spec} />
                  <ReviewBadge review={view.invariant.review} />
                </div>
                <p>{view.statement}</p>
              </li>
            ))}
          </ul>
        )}
      </details>
    </>
  )
}
