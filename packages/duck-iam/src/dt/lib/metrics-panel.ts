import React from 'react'
import type { IamMetrics } from '../../observability/metrics'
import { isDevtoolsAllowed } from './guard'
import type { IamIDevtoolsEngine, IamIDevtoolsMetrics } from './types'

/** The cache counters a blocked panel starts from, so it reads nothing to fill its first render. */
const NO_STATS: ReturnType<IamIDevtoolsEngine['stats']['get']> = Object.freeze({})

/**
 * Shared poll loop behind the Telemetry panel (v1 and v2): re-reads the engine's cache stats and the
 * optional metrics aggregator every `pollMs`, and exposes a `reset` that clears both and re-reads immediately.
 * PERF: polls instead of hooking each decision, so devtools rendering stays off the authorization hot path.
 */
export function useIamMetricsPanel(
  engine: IamIDevtoolsEngine,
  metrics: IamIDevtoolsMetrics | undefined,
  pollMs: number,
) {
  const allowed = isDevtoolsAllowed(engine)
  // SECURITY: a blocked panel reads nothing, so the guard comes before the first read too, not only before the poll.
  const [stats, setStats] = React.useState(() => (allowed ? engine.stats.get() : NO_STATS))
  const [snapshot, setSnapshot] = React.useState<IamMetrics.ISnapshot | null>(() =>
    allowed ? (metrics?.snapshot() ?? null) : null,
  )

  React.useEffect(() => {
    if (!allowed) return
    const id = setInterval(() => {
      setStats(engine.stats.get())
      if (metrics) setSnapshot(metrics.snapshot())
    }, pollMs)
    return () => clearInterval(id)
  }, [allowed, engine, metrics, pollMs])

  const reset = () => {
    engine.stats.reset()
    metrics?.reset()
    setStats(engine.stats.get())
    setSnapshot(metrics?.snapshot() ?? null)
  }

  const allowRate = snapshot && snapshot.total > 0 ? Math.round((snapshot.allow / snapshot.total) * 100) : 0

  return { allowRate, reset, snapshot, stats }
}
