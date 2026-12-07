import { useId, type CSSProperties, type ReactNode } from 'react'
import type { Citation } from '../../threat-model/types'
import type { SpecData } from '../../types'
import { citationHref, excerptText } from './threat-view'

export function PreviewPopover({ label, children }: { label: string; children: ReactNode }) {
  // useId output contains characters that are not valid in a CSS dashed ident.
  const id = `pop-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`
  const anchor = { '--pop-anchor': `--${id}` } as CSSProperties
  return (
    <>
      <button type="button" className="cite-btn" popoverTarget={id} style={anchor}>
        {label}
      </button>
      <div id={id} popover="auto" className="cite-popover" style={anchor}>
        {children}
      </div>
    </>
  )
}

export function CitationPopover({ citation, spec }: { citation: Citation; spec: SpecData }) {
  const label =
    citation.kind === 'spec'
      ? `Spec: ${citation.anchor}`
      : `TAP ${citation.tap}: ${citation.section}`
  return (
    <PreviewPopover label={label}>
      <blockquote>{excerptText(citation.excerpt)}</blockquote>
      <a href={citationHref(spec, citation)} target="_blank" rel="noopener noreferrer">
        {citation.kind === 'spec' ? 'Open in the specification' : `Open TAP ${citation.tap}`}
      </a>
    </PreviewPopover>
  )
}

export function CitationList({ citations, spec }: { citations: Citation[]; spec: SpecData }) {
  if (citations.length === 0) return null
  return (
    <div className="cite-list">
      {citations.map((c, i) => (
        <CitationPopover key={i} citation={c} spec={spec} />
      ))}
    </div>
  )
}
