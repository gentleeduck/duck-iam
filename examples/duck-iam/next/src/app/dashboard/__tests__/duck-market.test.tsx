// @vitest-environment jsdom
import {
  type AppAction,
  type AppResource,
  type AppRole,
  type AppScope,
  access,
  allPolicies,
  allRoles,
} from '@examples/duck-iam-shared/iam'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AccessProvider } from '@/access'
import type { Company, Order, Product, UserRow } from '../api'
import { DuckMarket } from '../duck-market'

const COMPANY = 'company-acme'

/** The permission map GET /api/me/permissions answers: every action on every resource, in the caller's company. */
async function permissionsOf(subjectId: string, role: AppRole) {
  const adapter = new IamMemoryAdapter<AppAction, AppResource, AppRole, AppScope>({
    roles: allRoles,
    policies: allPolicies,
  })
  const engine = access.createEngine({ adapter })
  await engine.admin.assignRole(subjectId, role, COMPANY)
  const checks = access.resources.flatMap((resource) =>
    access.actions.map((action) => ({ action, resource, scope: COMPANY })),
  )
  return engine.permissions(subjectId, checks)
}

const company: Company = { id: COMPANY, name: 'Acme Co' }
const userRows: UserRow[] = [{ id: 'staff-1', email: 'staff@acme.test', name: 'Staff', companyId: COMPANY }]
const productRows: Product[] = [{ id: 'p-1', companyId: COMPANY, ownerId: 'staff-1', name: 'Widget', priceCents: 1000 }]
const orderRows: Order[] = [
  { id: 'o-1', companyId: COMPANY, ownerId: 'staff-1', productId: 'p-1', quantity: 1, status: 'pending' },
]

/** Answers the four reads the dashboard makes on mount. */
function serveTheCompany() {
  const bodies: Record<string, unknown> = {
    [`/api/companies/${COMPANY}`]: company,
    '/api/users': userRows,
    '/api/products': productRows,
    '/api/orders': orderRows,
  }
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) =>
      url in bodies ? Response.json(bodies[url]) : Response.json({ error: 'not found' }, { status: 404 }),
    ),
  )
}

async function renderDashboardAs(subjectId: string, role: AppRole) {
  serveTheCompany()
  render(
    <AccessProvider permissions={await permissionsOf(subjectId, role)}>
      <DuckMarket userId={subjectId} companyId={COMPANY} onSignOut={() => {}} />
    </AccessProvider>,
  )
  // Every gated control sits next to data the dashboard loads first.
  await screen.findByText('Acme Co')
  await screen.findAllByText('Widget')
  await screen.findByText('staff@acme.test')
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('the dashboard gates', () => {
  it("show an admin every control the company's permission map allows", async () => {
    await renderDashboardAs('admin-1', 'admin')
    expect(screen.queryByRole('button', { name: 'Rename' })).not.toBeNull()
    expect(screen.queryByRole('button', { name: 'Add product' })).not.toBeNull()
    expect(screen.queryByRole('button', { name: 'Delete Widget' })).not.toBeNull()
    expect(screen.queryByRole('button', { name: 'Place order' })).not.toBeNull()
    expect(screen.queryByRole('combobox', { name: 'Update status for order of Widget' })).not.toBeNull()
    expect(screen.queryByRole('combobox', { name: 'Assign role for staff@acme.test' })).not.toBeNull()
    expect(screen.queryByRole('button', { name: 'Delete staff@acme.test' })).not.toBeNull()
  })

  it('show a viewer none of them', async () => {
    await renderDashboardAs('viewer-1', 'viewer')
    expect(screen.queryByRole('button', { name: 'Rename' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Add product' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Delete Widget' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Place order' })).toBeNull()
    expect(screen.queryByRole('combobox', { name: 'Update status for order of Widget' })).toBeNull()
    expect(screen.queryByRole('combobox', { name: 'Assign role for staff@acme.test' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Delete staff@acme.test' })).toBeNull()
  })
})
