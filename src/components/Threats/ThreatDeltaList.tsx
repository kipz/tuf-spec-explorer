import type { invariantCounts, ThreatDeltaRow } from '../../threat-model/resolve'
import type { SpecData } from '../../types'
import { ReviewBadge } from './ReviewBadge'
import {
  formatInvariantFooter,
  interactionAnchorId,
  matchingInteractions,
  responsibleTapSets,
  tapSetLabel,
} from './threat-view'

interface Props {
  rows: ThreatDeltaRow[]
  counts: ReturnType<typeof invariantCounts>
  spec: SpecData
  activeTaps: Set<number>
  onOpen: (threatId: string) => void
}

function TapSet({ taps, spec }: { taps: number[]; spec: SpecData }) {
  const label = tapSetLabel(taps)
  const [interaction] = taps.length > 1 ? matchingInteractions(spec.tapInteractions, taps) : []
  return interaction ? (
    <a className="tap-set" href={`#${interactionAnchorId(interaction)}`}>
      {label}
    </a>
  ) : (
    <span className="tap-set">{label}</span>
  )
}

export function ThreatDeltaList({ rows, counts, spec, activeTaps, onOpen }: Props) {
  const selected = [...activeTaps].sort((a, b) => a - b)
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
                {responsibleTapSets(row.effects).map(taps => (
                  <TapSet key={taps.join('+')} taps={taps} spec={spec} />
                ))}
                {!row.defended && <span className="no-defence">No defence recorded</span>}
                <ReviewBadge review={row.threat.review} />
              </div>
            </div>
          </li>
        ))}
      </ul>
      <p className="threat-footer">{formatInvariantFooter(counts)}</p>
    </>
  )
}
