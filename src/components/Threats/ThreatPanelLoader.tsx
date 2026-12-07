import { Component, lazy, Suspense, useState, type ReactNode } from 'react'
import type { SpecData } from '../../types'

interface Props {
  spec: SpecData
  activeTaps: Set<number>
  onToggleTap(n: number): void
}

// The catalogue is about 90 KB gzip, so it loads in its own chunk after first paint.
const loadPanel = () =>
  lazy(async () => {
    const [{ threatModel }, { ThreatPanel }] = await Promise.all([
      import('../../threat-model'),
      import('./ThreatPanel'),
    ])
    return { default: (props: Props) => <ThreatPanel model={threatModel} {...props} /> }
  })

class LoadBoundary extends Component<
  { onRetry: () => void; children: ReactNode },
  { failed: boolean }
> {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    if (!this.state.failed) return this.props.children
    return (
      <p className="section threat-loading" role="alert">
        Threat model failed to load.{' '}
        <button
          type="button"
          className="cite-btn"
          onClick={() => {
            this.props.onRetry()
            this.setState({ failed: false })
          }}
        >
          Retry
        </button>
      </p>
    )
  }
}

export function ThreatPanelLoader(props: Props) {
  // React caches a rejected lazy component, so a retry needs a new one.
  const [Panel, setPanel] = useState(() => loadPanel())
  return (
    <LoadBoundary onRetry={() => setPanel(() => loadPanel())}>
      <Suspense fallback={<p className="section threat-loading">Loading threat model…</p>}>
        <Panel {...props} />
      </Suspense>
    </LoadBoundary>
  )
}
