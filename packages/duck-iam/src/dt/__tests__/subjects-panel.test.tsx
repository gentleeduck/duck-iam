// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine/engine'
import type { IamIDevtoolsEngine } from '../lib/types'
import { IamSubjectsPanel } from '../panels/subjects'
import { IamSubjectsPanelV2 } from '../v2/panels/subjects'
import { press, type } from './dom'

// The one panel that writes. Each test clicks through it and reads the result back from the adapter.
const VERSIONS = [
  { load: 'load', name: 'v1', Panel: IamSubjectsPanel, save: 'save' },
  { load: 'load subject', name: 'v2', Panel: IamSubjectsPanelV2, save: 'save attributes' },
] as const

const JSON_BOX = 'Subject attributes as JSON'

afterEach(cleanup)

function seeded(): { adapter: IamMemoryAdapter; engine: IamIDevtoolsEngine } {
  const adapter = new IamMemoryAdapter<string, string, string, string>({
    attributes: { alice: { admin: true, team: 'blue' } },
    roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] }],
  })
  return { adapter, engine: new IamEngine({ adapter, cacheTTL: 0, mode: 'development' }) }
}

describe.each(VERSIONS)('the Subjects panel, $name', ({ load, Panel, save }) => {
  it('shows the attributes of the subject it loaded', async () => {
    const { container } = render(<Panel engine={seeded().engine} />)
    type('subject id', 'alice')
    press(load)
    await screen.findByText('"blue"')
    expect(container.textContent).toContain('team:')
    expect(container.textContent).toContain('admin:')
  })

  it('shows what is stored after a save, not what you typed', async () => {
    const { adapter, engine } = seeded()
    const { container } = render(<Panel engine={engine} />)
    type('subject id', 'alice')
    press(load)
    await screen.findByText('"blue"')
    press('Edit attributes (JSON)')
    expect(JSON.parse((screen.getByLabelText(JSON_BOX) as HTMLTextAreaElement).value)).toEqual({
      admin: true,
      team: 'blue',
    })
    type(JSON_BOX, '{"team":"red"}')
    press(save)
    await screen.findByText('attributes saved')
    // Saving merges, so `admin` is still stored.
    expect(await adapter.getSubjectAttributes('alice')).toEqual({ admin: true, team: 'red' })
    expect(container.textContent).toContain('team:"red"')
    expect(container.textContent).toContain('admin:true')
  })

  // SECURITY: a save sent every key of the box, so a key the box still showed as loaded overwrote what another writer
  // stored since: a ban set after the load was lifted by a save that only meant to change the team.
  it('saves only the keys you changed, so what was stored since the load stays', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      attributes: { alice: { banned: false, team: 'blue' } },
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development' })
    const write = vi.spyOn(adapter, 'setSubjectAttributes')
    render(<Panel engine={engine} />)
    type('subject id', 'alice')
    press(load)
    await screen.findByText('"blue"')
    await adapter.setSubjectAttributes('alice', { banned: true })
    write.mockClear()
    press('Edit attributes (JSON)')
    type(JSON_BOX, '{"banned":false,"team":"red","since":2}')
    press(save)
    await screen.findByText('attributes saved')
    expect(write.mock.calls.map((c) => c[1])).toEqual([{ since: 2, team: 'red' }])
    expect(await adapter.getSubjectAttributes('alice')).toEqual({ banned: true, since: 2, team: 'red' })
  })

  it('writes nothing when no key changed', async () => {
    const { adapter, engine } = seeded()
    const write = vi.spyOn(adapter, 'setSubjectAttributes')
    render(<Panel engine={engine} />)
    type('subject id', 'alice')
    press(load)
    await screen.findByText('"blue"')
    press('Edit attributes (JSON)')
    press(save)
    await screen.findByText('no attribute changed')
    expect(write).not.toHaveBeenCalled()
  })

  it('control: a list is compared by its items', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      attributes: { alice: { teams: ['blue', 'red'] } },
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development' })
    const write = vi.spyOn(adapter, 'setSubjectAttributes')
    render(<Panel engine={engine} />)
    type('subject id', 'alice')
    press(load)
    await screen.findByText('loaded 1 attributes')
    press('Edit attributes (JSON)')
    type(JSON_BOX, '{"teams":["blue","red"]}')
    press(save)
    await screen.findByText('no attribute changed')
    type(JSON_BOX, '{"teams":["blue"]}')
    press(save)
    await screen.findByText('attributes saved')
    expect(write.mock.calls.map((c) => c[1])).toEqual([{ teams: ['blue'] }])
  })

  it.each([
    ['{', /^attributes JSON: /],
    ['["admin"]', /^attributes JSON: expected an object of scalar values$/],
  ])('does not save %s', async (json, message) => {
    const { adapter, engine } = seeded()
    render(<Panel engine={engine} />)
    type('subject id', 'alice')
    press('Edit attributes (JSON)')
    type(JSON_BOX, json)
    press(save)
    expect(screen.getByRole('alert').textContent).toMatch(message)
    expect(await adapter.getSubjectAttributes('alice')).toEqual({ admin: true, team: 'blue' })
  })

  it('forgets the first subject when you type another id, so a save cannot copy anything over', async () => {
    const { adapter, engine } = seeded()
    const { container } = render(<Panel engine={engine} />)
    type('subject id', 'alice')
    press('Edit attributes (JSON)')
    press(load)
    await screen.findByText('"blue"')

    type('subject id', 'bob')
    expect(container.textContent).not.toContain('blue')
    expect(container.textContent).not.toMatch(/loaded|attrs/)
    press(save)
    await screen.findByText('attributes saved')
    expect(await adapter.getSubjectAttributes('bob')).toEqual({})
  })

  it('keeps the id while a request is on its way, so the answer lands on the right subject', async () => {
    const { adapter, engine } = seeded()
    let answer = (_attributes: Record<string, string>): void => {}
    vi.spyOn(adapter, 'getSubjectAttributes').mockReturnValue(
      new Promise((resolve) => {
        answer = resolve
      }),
    )
    const { container } = render(<Panel engine={engine} />)
    type('subject id', 'alice')
    press(load)
    expect(screen.getByRole('button', { name: load })).toHaveProperty('disabled', true)
    type('subject id', 'bob')
    expect(screen.getByLabelText('subject id')).toHaveProperty('value', 'alice')
    answer({ team: 'green' })
    await screen.findByText('"green"')
    type('subject id', 'bob')
    expect(container.textContent).not.toContain('green')
  })

  it('assigns a role everywhere or in one scope, and revokes it the same way', async () => {
    const { adapter, engine } = seeded()
    render(<Panel engine={engine} />)
    type('subject id', 'bob')
    press('Role assignment')
    type('role id', 'editor')

    press('assign')
    await screen.findByText('assigned editor')
    expect(await adapter.getSubjectRoles('bob')).toEqual(['editor'])
    press('revoke')
    await screen.findByText('revoked editor')
    expect(await adapter.getSubjectRoles('bob')).toEqual([])

    type('scope (optional)', 'org-1')
    press('assign')
    await screen.findByText('assigned editor @ org-1')
    expect(await adapter.getSubjectRoles('bob')).toEqual([])
    expect(await adapter.getSubjectScopedRoles('bob')).toEqual([{ role: 'editor', scope: 'org-1' }])
    // Without its scope a revoke takes the role away everywhere, so hold it in a second one.
    await adapter.assignRole('bob', 'editor', 'org-2')
    press('revoke')
    await screen.findByText('revoked editor @ org-1')
    expect(await adapter.getSubjectScopedRoles('bob')).toEqual([{ role: 'editor', scope: 'org-2' }])
  })

  it('asks for the subject and the role before it does anything', () => {
    render(<Panel engine={seeded().engine} />)
    press(load)
    expect(screen.getByRole('alert').textContent).toBe('subject id required')
    type('subject id', 'bob')
    press('Role assignment')
    press('assign')
    expect(screen.getByRole('alert').textContent).toBe('role id required')
    press('revoke')
    expect(screen.getByRole('alert').textContent).toBe('role id required')
  })

  it('shows why the engine refused, and lets you try again', async () => {
    const { adapter, engine } = seeded()
    render(<Panel engine={engine} />)
    type('subject id', 'bob')
    press('Role assignment')
    type('role id', 'ghost')
    press('assign')
    expect((await screen.findByRole('alert')).textContent).toContain('IAM_')
    expect(await adapter.getSubjectRoles('bob')).toEqual([])
    type('role id', 'editor')
    press('assign')
    await screen.findByText('assigned editor')
    expect(screen.queryByRole('alert')).toBeNull()
  })
})
