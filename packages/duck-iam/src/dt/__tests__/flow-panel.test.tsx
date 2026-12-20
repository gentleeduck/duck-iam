// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { type IamIFlowRecorder, iamCreateFlowRecorder } from '../lib/flow'
import { IamFlowPanel } from '../panels/flow'
import { IamFlowPanelV2 } from '../v2/panels/flow'
import { press, type } from './dom'

const VERSIONS = [
  {
    clear: 'clear',
    filter: 'Filter by subject, action, resource',
    name: 'v1',
    Panel: IamFlowPanel,
    row: /^read\s*on\s*post/,
    toggle: (verdict: string) => screen.getByRole('button', { name: new RegExp(`^${verdict} \\d`) }),
  },
  {
    clear: 'Clear recorded decisions',
    filter: 'Filter by subject, action or resource',
    name: 'v2',
    Panel: IamFlowPanelV2,
    row: /^allow: read on post/,
    toggle: (verdict: string) => screen.getByRole('switch', { name: new RegExp(`^${verdict}`) }),
  },
] as const

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

/** A recorder holding one allowed read and one denied delete. */
function recorded(): IamIFlowRecorder {
  const flow = iamCreateFlowRecorder()
  flow.record({
    action: 'read',
    allowed: true,
    decidingPolicy: 'own-posts',
    decidingRule: 'owner',
    durationMs: 1.25,
    environment: { day: 'sat' },
    reason: 'Allowed by rule "owner"',
    resource: 'post',
    resourceId: 'p1',
    scope: 'org-1',
    subjectId: 'alice',
  })
  flow.record({ action: 'delete', allowed: false, resource: 'invoice', subjectId: 'bob' })
  return flow
}

describe.each(VERSIONS)('the Flow panel, $name', ({ clear, filter, Panel, row, toggle }) => {
  it('shows a decision the moment it is recorded, and forgets them on clear', () => {
    const flow = iamCreateFlowRecorder()
    const { container } = render(<Panel flow={flow} />)
    expect(container.textContent).not.toContain('alice')
    act(() => void flow.record({ action: 'read', allowed: true, resource: 'post', subjectId: 'alice' }))
    expect(container.textContent).toContain('alice')
    press(clear)
    expect(container.textContent).not.toContain('alice')
    expect(flow.list()).toEqual([])
  })

  it('filters by verdict and by text', () => {
    const { container } = render(<Panel flow={recorded()} />)
    fireEvent.click(toggle('allow'))
    expect(container.textContent).not.toContain('alice')
    expect(container.textContent).toContain('bob')
    fireEvent.click(toggle('allow'))
    fireEvent.click(toggle('deny'))
    expect(container.textContent).toContain('alice')
    expect(container.textContent).not.toContain('bob')
    fireEvent.click(toggle('deny'))
    for (const query of ['ALICE', 'read', 'post', 'p1']) {
      type(filter, query)
      expect(container.textContent, query).toContain('alice')
      expect(container.textContent, query).not.toContain('bob')
    }
    type(filter, 'nobody')
    expect(screen.getByText(/^No matches\.?$/)).toBeTruthy()
  })

  it('shows who decided the entry you pick, and why', () => {
    const { container } = render(<Panel flow={recorded()} />)
    press(row)
    expect(screen.getByText('Allowed by rule "owner"')).toBeTruthy()
    for (const text of ['own-posts', 'owner', 'org-1', '1.25ms']) expect(container.textContent, text).toContain(text)
    press('Environment')
    expect(screen.getByText('"sat"')).toBeTruthy()
  })

  it('copies the entry as JSON', async () => {
    const writeText = vi.fn(async (_text: string) => {})
    vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText } }))
    const flow = recorded()
    render(<Panel flow={flow} />)
    press(row)
    press('copy entry')
    await screen.findByText('copied')
    expect(writeText.mock.calls.map(([text]) => JSON.parse(text))).toEqual([
      JSON.parse(JSON.stringify(flow.list().find((entry) => entry.allowed))),
    ])
  })

  it('leaves the page alone where there is no clipboard, as over plain http', () => {
    const thrown = vi.fn((event: ErrorEvent) => event.preventDefault())
    window.addEventListener('error', thrown)
    render(<Panel flow={recorded()} />)
    press(row)
    press('copy entry')
    window.removeEventListener('error', thrown)
    expect(thrown).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'copy entry' })).toBeTruthy()
  })
})
