import type { SpecData } from '../../types'
import { tapSetLabel, tapSetLinks } from './threat-view'

export function TapSet({ taps, spec }: { taps: number[]; spec: SpecData }) {
  const links = tapSetLinks(spec.tapInteractions, taps)
  if (links.length === 0) return <span className="tap-set">{tapSetLabel(taps)}</span>
  return (
    <>
      {links.map(l => (
        <a key={l.href} className="tap-set" href={l.href}>
          {l.text}
        </a>
      ))}
    </>
  )
}

export function TapSets({ sets, spec }: { sets: number[][]; spec: SpecData }) {
  return (
    <>
      {sets.map(taps => (
        <TapSet key={taps.join('+')} taps={taps} spec={spec} />
      ))}
    </>
  )
}
