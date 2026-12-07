import { useId, type CSSProperties, type ReactNode } from 'react'
import type { Citation } from '../../threat-model/types'
import type { SpecData } from '../../types'
import { citationAriaLabels, citationHref, citationLabel, excerptText } from './threat-view'

export function PreviewPopover({
  label,
  ariaLabel,
  children,
}: {
  label: string
  ariaLabel?: string
  children: ReactNode
}) {
  // useId output contains characters that are not valid in a CSS dashed ident.
  const id = `pop-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`
  const anchor = { '--pop-anchor': `--${id}` } as CSSProperties
  return (
    <>
      <button
        type="button"
        className="cite-btn"
        popoverTarget={id}
        aria-label={ariaLabel}
        style={anchor}
      >
        {label}
      </button>
      <div id={id} popover="auto" className="cite-popover" style={anchor}>
        {children}
      </div>
    </>
  )
}

export function CitationPopover({
  citation,
  ariaLabel,
  spec,
}: {
  citation: Citation
  ariaLabel: string
  spec: SpecData
}) {
  return (
    <PreviewPopover label={citationLabel(citation)} ariaLabel={ariaLabel}>
      <blockquote>{excerptText(citation.excerpt)}</blockquote>
      <a href={citationHref(spec, citation)} target="_blank" rel="noopener noreferrer">
        {citation.kind === 'spec' ? 'Open in the specification' : `Open TAP ${citation.tap}`}
      </a>
    </PreviewPopover>
  )
}

export function CitationList({
  citations,
  owner,
  spec,
}: {
  citations: Citation[]
  owner: string
  spec: SpecData
}) {
  if (citations.length === 0) return null
  const labels = citationAriaLabels(citations, owner)
  return (
    <div className="cite-list">
      {citations.map((c, i) => (
        <CitationPopover key={i} citation={c} ariaLabel={labels[i]} spec={spec} />
      ))}
    </div>
  )
}
