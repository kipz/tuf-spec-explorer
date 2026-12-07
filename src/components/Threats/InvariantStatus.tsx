import type { SpecData } from '../../types'
import { TapSets } from './TapSet'
import { introducedLabel, invariantStatusLabel, type InvariantView } from './threat-view'

export function InvariantStatus({ view, spec }: { view: InvariantView; spec: SpecData }) {
  return (
    <>
      <span className={`chip inv-${view.status}`}>{invariantStatusLabel(view.status)}</span>
      <TapSets sets={view.tapSets} spec={spec} />
      {view.introducedBy.length > 0 && (
        <span className="introduced">{introducedLabel(view.introducedBy)}</span>
      )}
    </>
  )
}
