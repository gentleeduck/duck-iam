// @vitest-environment jsdom
import { act, cleanup, render } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine/engine'
import { iamCreateMetricsAggregator } from '../../observability/metrics'
import { IamMetricsPanel } from '../panels/metrics'
import { IamMetricsPanelV2 } from '../v2/panels/metrics'
import { press } from './dom'

const VERSIONS = [
  { name: 'v1', Panel: IamMetricsPanel, reset: 'reset' },
  { name: 'v2', Panel: IamMetricsPanelV2, reset: 'Reset counters' },
] as const

beforeEach(() => void vi.useFakeTimers())
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe.each(VERSIONS)('the Metrics panel, $name', ({ Panel, reset }) => {
  it('shows new numbers at the next poll, and zero after a reset', async () => {
    const metrics = iamCreateMetricsAggregator()
    const adapter = new IamMemoryAdapter<string, string, string>({
      assignments: { alice: ['reader'] },
      roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const engine = new IamEngine({ adapter, hooks: { onMetrics: metrics.record }, mode: 'development' })
    const { container } = render(<Panel engine={engine} metrics={metrics} pollMs={50} />)
    expect(container.textContent).toContain('0%')

    for (const action of ['read', 'read', 'read', 'delete']) {
      await engine.can('alice', action, { attributes: {}, type: 'post' })
    }
    expect(container.textContent).not.toContain('75%')
    act(() => void vi.advanceTimersByTime(50))
    expect(container.textContent).toContain('75%')
    expect(container.textContent).toMatch(/3 allow.*1 den/)
    expect(container.textContent).toMatch(/3 hits \/ 1 miss/)

    press(reset)
    expect(container.textContent).not.toContain('75%')
    expect(metrics.snapshot().total).toBe(0)
    expect(engine.stats.get().subjects).toMatchObject({ hits: 0, misses: 0 })
  })

  it('polls nothing while it is blocked', () => {
    const engine = new IamEngine({ adapter: new IamMemoryAdapter(), mode: 'production' })
    const { container } = render(<Panel engine={engine} />)
    expect(container.innerHTML).toBe('')
    expect(vi.getTimerCount()).toBe(0)
  })

  // The first render used to fill the counters from the engine and the aggregator before the panel checked the guard.
  it('reads nothing from the engine or the aggregator while it is blocked, not even to fill the first render', () => {
    const metrics = iamCreateMetricsAggregator()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter(), mode: 'production' })
    const reads = [vi.spyOn(engine.stats, 'get'), vi.spyOn(metrics, 'snapshot')]
    const { container } = render(<Panel engine={engine} metrics={metrics} pollMs={50} />)
    act(() => void vi.advanceTimersByTime(200))
    expect(container.innerHTML).toBe('')
    for (const read of reads) expect(read).not.toHaveBeenCalled()
  })
})
