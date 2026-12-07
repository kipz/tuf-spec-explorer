import { useCallback, useEffect, useState } from 'react'

export type ThreatView = 'delta' | 'browse'
export interface ThreatParams {
  view: ThreatView
  threat: string | null
}

const VIEW = 'view'
const THREAT = 'threat'

export function resolveThreat(raw: string | null, knownIds: Set<string>): string | null {
  return raw !== null && knownIds.has(raw) ? raw : null
}

function parseRaw(search: string): { view: ThreatView; raw: string | null } {
  const params = new URLSearchParams(search)
  return { view: params.get(VIEW) === 'browse' ? 'browse' : 'delta', raw: params.get(THREAT) }
}

export function parseThreatParams(search: string, knownIds: Set<string>): ThreatParams {
  const { view, raw } = parseRaw(search)
  return { view, threat: resolveThreat(raw, knownIds) }
}

function writeToUrl(view: ThreatView, threat: string | null): void {
  const url = new URL(window.location.href)
  if (view === 'delta') url.searchParams.delete(VIEW)
  else url.searchParams.set(VIEW, view)
  if (threat === null) url.searchParams.delete(THREAT)
  else url.searchParams.set(THREAT, threat)
  window.history.replaceState(null, '', url.toString())
}

export function useThreatParam(knownIds: Set<string>): ThreatParams & {
  setView: (v: ThreatView) => void
  openThreat: (id: string | null) => void
} {
  const [state, setState] = useState<{ view: ThreatView; raw: string | null }>(() =>
    typeof window === 'undefined' ? { view: 'delta', raw: null } : parseRaw(window.location.search),
  )

  // An empty catalogue means it has not loaded yet, so keep the raw id in the URL.
  useEffect(() => {
    writeToUrl(state.view, knownIds.size === 0 ? state.raw : resolveThreat(state.raw, knownIds))
  }, [state, knownIds])

  useEffect(() => {
    const onPopState = () => setState(parseRaw(window.location.search))
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const setView = useCallback((view: ThreatView) => setState(prev => ({ ...prev, view })), [])
  const openThreat = useCallback(
    (id: string | null) => {
      if (id !== null && !knownIds.has(id)) return
      setState(prev => ({ ...prev, raw: id }))
    },
    [knownIds],
  )

  return { view: state.view, threat: resolveThreat(state.raw, knownIds), setView, openThreat }
}
