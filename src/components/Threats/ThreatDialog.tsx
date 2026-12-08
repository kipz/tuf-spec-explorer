import { useEffect, useMemo, useRef } from 'react'
import type { ThreatNeighbourhood } from '../../threat-model/resolve'
import type { ThreatModel } from '../../threat-model/types'
import type { SpecData } from '../../types'
import { CitationList, PreviewPopover } from './CitationPopover'
import { InvariantStatus } from './InvariantStatus'
import { ReviewBadge } from './ReviewBadge'
import { invariantStatusLabel, invariantViews, tapSetLabel } from './threat-view'

interface Props {
  model: ThreatModel
  spec: SpecData
  neighbourhood: ThreatNeighbourhood | null
  activeTaps: Set<number>
  onToggleTap: (n: number) => void
  onClose: () => void
}

export function ThreatDialog({
  model,
  spec,
  neighbourhood,
  activeTaps,
  onToggleTap,
  onClose,
}: Props) {
  const ref = useRef<HTMLDialogElement>(null)
  const open = neighbourhood !== null

  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    if (open && !dialog.open) dialog.showModal()
    else if (!open && dialog.open) dialog.close()
  }, [open])

  const views = useMemo(
    () =>
      new Map(
        invariantViews(model, neighbourhood?.invariants ?? [], activeTaps).map(v => [
          v.invariant.id,
          v,
        ]),
      ),
    [model, neighbourhood, activeTaps],
  )
  const attackersById = new Map(model.attackers.map(a => [a.id, a]))

  return (
    <dialog
      ref={ref}
      className="threat-dialog"
      aria-labelledby="threat-dialog-title"
      onClose={onClose}
    >
      {neighbourhood && (
        <div className="threat-dialog-body">
          <div className="threat-dialog-header">
            <div>
              <h2 id="threat-dialog-title">{neighbourhood.threat.title}</h2>
              <div className="threat-row-meta">
                <span className="threat-id">{neighbourhood.threat.id}</span>
                {neighbourhood.threat.specAttack && (
                  <span className="tap-set">Spec attack: {neighbourhood.threat.specAttack}</span>
                )}
                <ReviewBadge review={neighbourhood.threat.review} />
              </div>
            </div>
            <button type="button" className="dialog-close" onClick={() => ref.current?.close()}>
              Close
            </button>
          </div>
          <p>{neighbourhood.threat.description}</p>
          <CitationList
            citations={neighbourhood.threat.source}
            owner={neighbourhood.threat.id}
            spec={spec}
          />

          <h3>Attackers</h3>
          <ul className="dialog-list">
            {neighbourhood.attackers.map(a => (
              <li key={a.id}>
                <strong>{a.name}</strong> <span className="threat-id">{a.id}</span>{' '}
                <ReviewBadge review={a.review} />
                <ul className="dialog-sublist">
                  {a.capabilities.map((c, i) => (
                    <li key={i}>{c}</li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>

          <h3>Attack paths</h3>
          {neighbourhood.paths.length === 0 && <p>No attack paths recorded.</p>}
          <ul className="dialog-list">
            {neighbourhood.paths.map(p => (
              <li key={p.id}>
                <div className="threat-row-meta">
                  <span className="threat-id">{p.id}</span>
                  <span>by {attackersById.get(p.attacker)?.name ?? p.attacker}</span>
                  <ReviewBadge review={p.review} />
                </div>
                {p.preconditions.length > 0 && (
                  <p className="path-pre">Preconditions: {p.preconditions.join('; ')}</p>
                )}
                <ol className="path-steps">
                  {p.steps.map((s, i) => (
                    <li key={i}>
                      <span>{s.text}</span>
                      {s.blockedBy.length > 0 ? (
                        <div className="cite-list">
                          <span className="blocked-label">Blocked by</span>
                          {s.blockedBy.map(id => {
                            const view = views.get(id)
                            return (
                              <PreviewPopover
                                key={id}
                                label={id}
                                ariaLabel={`${id}, ${view ? invariantStatusLabel(view.status) : 'unknown'}, blocks step ${i + 1} of ${p.id}`}
                              >
                                {view ? (
                                  <>
                                    <div className="threat-row-meta">
                                      <InvariantStatus view={view} spec={spec} />
                                      <ReviewBadge review={view.invariant.review} />
                                    </div>
                                    <p>{view.statement}</p>
                                  </>
                                ) : (
                                  <p>{id}</p>
                                )}
                              </PreviewPopover>
                            )
                          })}
                        </div>
                      ) : (
                        <div className="no-defence">No blocking invariant recorded</div>
                      )}
                    </li>
                  ))}
                </ol>
              </li>
            ))}
          </ul>

          <h3>Invariants</h3>
          <p className="threat-note">
            {activeTaps.size === 0
              ? 'Wording in force for the base specification.'
              : `Wording in force with ${[...activeTaps]
                  .sort((a, b) => a - b)
                  .map(t => `TAP ${t}`)
                  .join(', ')}.`}
          </p>
          <ul className="dialog-list">
            {neighbourhood.invariants.map(inv => {
              const view = views.get(inv.id)
              if (!view) return null
              return (
                <li key={inv.id} className="invariant-item">
                  <div className="threat-row-meta">
                    <span className="threat-id">{inv.id}</span>
                    <InvariantStatus view={view} spec={spec} />
                    <ReviewBadge review={inv.review} />
                  </div>
                  <p>{view.statement}</p>
                  {view.statement !== inv.statement && (
                    <details className="base-wording">
                      <summary>Base wording</summary>
                      <p>{inv.statement}</p>
                    </details>
                  )}
                  <CitationList citations={inv.source} owner={inv.id} spec={spec} />
                  {view.effect && (
                    <CitationList
                      citations={view.effect.source}
                      owner={view.effect.id}
                      spec={spec}
                    />
                  )}
                </li>
              )
            })}
          </ul>

          <h3>TAP effects</h3>
          {neighbourhood.effectsByTap.size === 0 && <p>No TAP changes this threat.</p>}
          {[...neighbourhood.effectsByTap.entries()].map(([key, effects]) => {
            const taps = effects[0].taps
            return (
              <section key={key} className="effect-group">
                <div className="effect-group-header">
                  <h4>{tapSetLabel(taps)}</h4>
                  {taps
                    .filter(t => spec.taps.some(st => st.tap === t))
                    .map(t => (
                      <button
                        key={t}
                        type="button"
                        className="tap-toggle-btn"
                        aria-pressed={activeTaps.has(t)}
                        onClick={() => onToggleTap(t)}
                      >
                        {activeTaps.has(t) ? `Turn off TAP ${t}` : `Turn on TAP ${t}`}
                      </button>
                    ))}
                </div>
                <ul className="dialog-list">
                  {effects.map(e => (
                    <li key={e.id}>
                      <div className="threat-row-meta">
                        <span className={`chip ${e.kind === 'invariant' ? 'inv' : 'effect'}-${e.type}`}>{e.type}</span>
                        <span className="threat-id">{e.id}</span>
                        {e.kind === 'invariant' && <span className="threat-id">on {e.target}</span>}
                        <ReviewBadge review={e.review} />
                      </div>
                      <p>{e.description}</p>
                      <CitationList citations={e.source} owner={e.id} spec={spec} />
                    </li>
                  ))}
                </ul>
              </section>
            )
          })}
        </div>
      )}
    </dialog>
  )
}
