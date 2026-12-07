import { useCallback, useEffect, useState } from 'react'

export type ThreatView = 'delta' | 'browse'
export interface ThreatParams {
  view: ThreatView
  threat: string | null
}

const VIEW = 'view'
const THREAT = 'threat'

export function parseThreatParams(search: string, knownIds: Set<string>): ThreatParams {
  const params = new URLSearchParams(search)
  const view = params.get(VIEW) === 'browse' ? 'browse' : 'delta'
  const id = params.get(THREAT)
  return { view, threat: id !== null && knownIds.has(id) ? id : null }
}

function writeToUrl({ view, threat }: ThreatParams): void {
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
  const [state, setState] = useState<ThreatParams>(() =>
    typeof window === 'undefined'
      ? { view: 'delta', threat: null }
      : parseThreatParams(window.location.search, knownIds),
  )

  useEffect(() => {
    writeToUrl(state)
  }, [state])

  useEffect(() => {
    const onPopState = () => setState(parseThreatParams(window.location.search, knownIds))
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [knownIds])

  const setView = useCallback((view: ThreatView) => setState(prev => ({ ...prev, view })), [])
  const openThreat = useCallback((threat: string | null) => setState(prev => ({ ...prev, threat })), [])

  return { ...state, setView, openThreat }
}
