import type { Threat, ThreatModel } from '../../threat-model/types'
import { ReviewBadge } from './ReviewBadge'
import { creatingTapSets, tapSetLabel } from './threat-view'

interface Props {
  model: ThreatModel
  onOpen: (threatId: string) => void
}

function IndexList({ threats, model, onOpen }: { threats: Threat[] } & Props) {
  return (
    <ul className="threat-index">
      {threats.map(t => {
        const creators = creatingTapSets(model, t)
        return (
          <li key={t.id} className="threat-index-item">
            <button type="button" className="threat-link" onClick={() => onOpen(t.id)}>
              {t.title}
            </button>
            <div className="threat-row-meta">
              <span className="threat-id">{t.id}</span>
              {creators.length > 0 && (
                <span className="tap-set">Created by {creators.map(tapSetLabel).join(', ')}</span>
              )}
              <ReviewBadge review={t.review} />
            </div>
          </li>
        )
      })}
    </ul>
  )
}

export function ThreatIndex({ model, onOpen }: Props) {
  const base = model.threats.filter(t => !t.introducedBy)
  const introduced = model.threats.filter(t => t.introducedBy)
  return (
    <>
      <h3 className="threat-subhead">Base threats ({base.length})</h3>
      <IndexList threats={base} model={model} onOpen={onOpen} />
      <h3 className="threat-subhead">Threats introduced by TAPs ({introduced.length})</h3>
      <IndexList threats={introduced} model={model} onOpen={onOpen} />
    </>
  )
}
