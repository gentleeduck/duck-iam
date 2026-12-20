// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine/engine'
import type { AccessControl } from '../../core/types'
import type { IamIDevtoolsEngine } from '../lib/types'
import { IamPoliciesPanel } from '../panels/policies'
import { IamRolesPanel } from '../panels/roles'
import { IamPoliciesPanelV2 } from '../v2/panels/policies'
import { IamRolesPanelV2 } from '../v2/panels/roles'
import { press, type } from './dom'

const VERSIONS = [
  { name: 'v1', Policies: IamPoliciesPanel, reload: ['refresh', 'refresh'], Roles: IamRolesPanel },
  { name: 'v2', Policies: IamPoliciesPanelV2, reload: ['Reload policies', 'Reload roles'], Roles: IamRolesPanelV2 },
] as const

const roles: AccessControl.IRole[] = [
  { id: 'reader', name: 'Reader', permissions: [{ action: 'list', resource: 'page' }] },
  {
    description: 'Writes posts',
    id: 'editor',
    inherits: ['reader'],
    name: 'Content team',
    permissions: [
      { action: 'create', resource: 'post' },
      {
        action: 'update',
        conditions: { all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }] },
        resource: 'post',
        scope: 'org-1',
      },
      {
        action: 'update',
        conditions: { all: [{ field: 'resource.attributes.reviewerId', operator: 'eq', value: '$subject.id' }] },
        resource: 'post',
        scope: 'org-1',
      },
      { action: 'publish', resource: 'post', scope: 'org-2' },
    ],
  },
  {
    id: 'auditor',
    name: 'Auditor',
    permissions: [
      { action: 'list', resource: 'invoice' },
      {
        action: 'read',
        conditions: { all: [{ field: 'subject.attributes.team', operator: 'eq', value: 'finance' }] },
        resource: 'invoice',
      },
    ],
  },
]

const policies: AccessControl.IPolicy[] = [
  { algorithm: 'deny-overrides', id: 'empty', name: 'Nothing yet', rules: [] },
  {
    algorithm: 'first-match',
    description: 'Closed on weekends',
    id: 'office-hours',
    name: 'Office hours',
    rules: [
      {
        actions: ['update', 'delete'],
        conditions: { any: [{ field: 'environment.day', operator: 'in', value: ['sat', 'sun'] }] },
        description: 'No changes on a weekend',
        effect: 'deny',
        id: 'weekend',
        priority: 5,
        resources: ['post'],
      },
    ],
    version: 3,
  },
]

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

function seeded(mode: 'development' | 'production' = 'development'): {
  adapter: IamMemoryAdapter
  engine: IamIDevtoolsEngine
} {
  const adapter = new IamMemoryAdapter({ policies, roles })
  return { adapter, engine: new IamEngine({ adapter, cacheTTL: 0, mode }) }
}

/** The row of one entry, in either version: both put the id first. */
const row = (id: string): Promise<HTMLElement> => screen.findByText(id)

describe.each(VERSIONS)('the Roles panel, $name', ({ reload, Roles }) => {
  it('filters by id and by name', async () => {
    render(<Roles engine={seeded().engine} />)
    await row('reader')
    type('Filter roles', ' EDIT ')
    expect(screen.queryByText('reader')).toBeNull()
    expect(screen.getByText('editor')).toBeTruthy()
    type('Filter roles', 'content')
    expect(screen.queryByText('reader')).toBeNull()
    expect(screen.getByText('editor')).toBeTruthy()
    type('Filter roles', 'nobody')
    expect(screen.queryByText('editor')).toBeNull()
    expect(screen.getByText(/^No (roles\.|matches)$/)).toBeTruthy()
  })

  it('shows what the role inherits and grants, and a condition when you open it', async () => {
    const { container } = render(<Roles engine={seeded().engine} />)
    fireEvent.click(await row('editor'))
    await screen.findByText('Content team')
    expect(screen.getByText('Writes posts')).toBeTruthy()
    expect(screen.getByText('Inherits')).toBeTruthy()
    expect(screen.getByText('Permissions (4)')).toBeTruthy()
    expect(screen.getByText('create')).toBeTruthy()
    expect(container.textContent).not.toContain('resource.attributes.ownerId')
    // A scope is on the row already, so only a condition is worth opening.
    expect(screen.getByRole('button', { name: /^publish/ })).toHaveProperty('disabled', true)
    fireEvent.click(screen.getAllByRole('button', { name: /^update/ })[0] as HTMLElement)
    press(/^all:/)
    press(/^0:/)
    expect(screen.getByText('"resource.attributes.ownerId"')).toBeTruthy()
  })

  it('shows only what the role you picked last grants', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    render(<Roles engine={seeded().engine} />)
    fireEvent.click(await row('editor'))
    await waitFor(() => expect(screen.getAllByText('update')).toHaveLength(2))
    fireEvent.click(screen.getAllByText('reader')[0] as HTMLElement)
    await screen.findByText('Permissions (1)')
    expect(screen.getByText('list')).toBeTruthy()
    expect(screen.queryAllByText('update')).toEqual([])

    // A row you opened does not come back open under the next role.
    fireEvent.click(screen.getAllByText('editor')[0] as HTMLElement)
    await screen.findByText('Permissions (4)')
    fireEvent.click(screen.getAllByRole('button', { name: /^update/ })[0] as HTMLElement)
    expect(screen.getByRole('button', { name: /^all:/ })).toBeTruthy()
    fireEvent.click(screen.getByText('auditor'))
    await screen.findByText('Permissions (2)')
    expect(screen.queryByRole('button', { name: /^all:/ })).toBeNull()
    expect(error.mock.calls).toEqual([])
  })

  it('reads the list again on refresh, and says when that fails', async () => {
    const { adapter, engine } = seeded()
    render(<Roles engine={engine} />)
    await row('reader')
    await adapter.saveRole({ id: 'auditor', name: 'Auditor', permissions: [] })
    press(reload[1])
    await row('auditor')

    const listRoles = vi.spyOn(adapter, 'listRoles').mockRejectedValue(new Error('database is gone'))
    press(reload[1])
    expect((await screen.findByRole('alert')).textContent).toContain('database is gone')
    listRoles.mockRestore()
    press(reload[1])
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull())
  })
})

describe.each(VERSIONS)('the Policies panel, $name', ({ Policies, reload }) => {
  it('filters by id and by name', async () => {
    render(<Policies engine={seeded().engine} />)
    await row('empty')
    type('Filter policies', 'OFFICE-')
    expect(screen.queryByText('empty')).toBeNull()
    type('Filter policies', 'nothing yet')
    expect(screen.queryByText('office-hours')).toBeNull()
    expect(screen.getByText('empty')).toBeTruthy()
  })

  it('shows the rules of the policy, and a condition when you open it', async () => {
    const { container } = render(<Policies engine={seeded().engine} />)
    fireEvent.click(await row('office-hours'))
    await screen.findByText('Office hours')
    expect(screen.getByText('v3')).toBeTruthy()
    expect(screen.getByText('Closed on weekends')).toBeTruthy()
    expect(screen.getByText('Rules (1)')).toBeTruthy()
    expect(screen.getByText('update, delete')).toBeTruthy()
    expect(container.textContent).not.toContain('No changes on a weekend')
    press(/^weekend/)
    expect(screen.getByText('No changes on a weekend')).toBeTruthy()
    press(/^any:/)
    press(/^0:/)
    expect(screen.getByText('"environment.day"')).toBeTruthy()
  })

  it('reads the list again on refresh, and says when that fails', async () => {
    const { adapter, engine } = seeded()
    render(<Policies engine={engine} />)
    await row('empty')
    vi.spyOn(adapter, 'listPolicies').mockRejectedValue(new Error('database is gone'))
    press(reload[0])
    expect((await screen.findByRole('alert')).textContent).toContain('database is gone')
  })
})

describe.each(VERSIONS)('a list panel that is blocked, $name', ({ Policies, Roles }) => {
  it('does not read the model either', async () => {
    const { engine } = seeded('production')
    const reads = [vi.spyOn(engine.admin, 'listPolicies'), vi.spyOn(engine.admin, 'listRoles')]
    const { container } = render(
      <>
        <Policies engine={engine} />
        <Roles engine={engine} />
      </>,
    )
    await act(async () => {})
    expect(container.innerHTML).toBe('')
    for (const read of reads) expect(read).not.toHaveBeenCalled()
  })
})
