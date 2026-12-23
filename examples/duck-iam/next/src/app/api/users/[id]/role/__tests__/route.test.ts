import { randomUUID } from 'node:crypto'
import type { DatabaseSync, SQLInputValue } from 'node:sqlite'
import { type AppRole, access } from '@examples/duck-iam-shared/iam'
import { describe, expect, it, vi } from 'vitest'
import { getEngine } from '@/iam/iam'
import { POST } from '../route'

// Hoisted with the mocks below, which run before this file's own top-level code.
const fixture = vi.hoisted(() => ({
  company: 'company-acme',
  callerId: '',
  sqlite: undefined as DatabaseSync | undefined,
}))

// CSRF and the answer to a thrown error are duck-auth's, around the handler this file checks.
vi.mock('@/auth', () => ({ route: <T>(handler: T): T => handler }))

vi.mock('@/session', () => ({
  sessionOf: async () => ({ id: fixture.callerId, companyId: fixture.company }),
  sessionOfSync: () => ({ id: fixture.callerId, companyId: fixture.company }),
}))

// The example's roles and policies, as db:seed stores them, over an in-memory adapter.
vi.mock('@/iam/iam', async () => {
  const { access, allPolicies, allRoles } = await import('@examples/duck-iam-shared/iam')
  const { IamMemoryAdapter } = await import('@gentleduck/iam/adapters/memory')
  const engine = access.createEngine({ adapter: new IamMemoryAdapter({ roles: allRoles, policies: allPolicies }) })
  return { getEngine: () => engine }
})

// drizzle's node-postgres driver over an in-memory SQLite `users` table, so the route's own query
// runs. Its `$1` placeholders read `?1` there.
vi.mock('@/db', async () => {
  const { DatabaseSync } = await import('node:sqlite')
  const { drizzle } = await import('drizzle-orm/node-postgres')
  const schema = await import('@examples/duck-iam-shared/schema')
  const sqlite = new DatabaseSync(':memory:')
  sqlite.exec('create table users (id text primary key, company_id text not null)')
  fixture.sqlite = sqlite
  const client = {
    async query(config: string | { text: string; rowMode?: string }, params: SQLInputValue[] = []) {
      const text = typeof config === 'string' ? config : config.text
      const rows = sqlite.prepare(text.replace(/\$(\d+)/g, '?$1')).all(...params)
      const arrays = typeof config === 'object' && config.rowMode === 'array'
      return { rows: arrays ? rows.map((row) => Object.values(row)) : rows, rowCount: rows.length, fields: [] }
    },
  }
  return { db: drizzle({ client: client as never, schema }) }
})

/** A company with one user per role. */
async function company(): Promise<Record<AppRole, string>> {
  if (!fixture.sqlite) throw new Error('the @/db mock has not run')
  const ids = { viewer: randomUUID(), staff: randomUUID(), manager: randomUUID(), admin: randomUUID() }
  for (const role of access.roles) {
    fixture.sqlite.prepare('insert into users values (?, ?)').run(ids[role], fixture.company)
    await getEngine().admin.assignRole(ids[role], role, fixture.company)
  }
  return ids
}

/** POST /api/users/:id/role as `callerId`, a signed-in user of the company. */
function setRoleAs(callerId: string, targetId: string, roleId: AppRole): Promise<Response> {
  fixture.callerId = callerId
  const req = new Request(`http://localhost/api/users/${targetId}/role`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ roleId }),
  })
  return POST(req, { params: Promise.resolve({ id: targetId }) })
}

const rolesOf = async (subjectId: string) =>
  [...(await getEngine().getEffectiveRoles(subjectId, fixture.company))].sort()

const REFUSED = { error: 'you can only grant or take away roles ranked below your own' }

describe('POST /api/users/:id/role', () => {
  it('answers 403 and writes nothing when the role ceiling refuses the change', async () => {
    const ids = await company()
    const selfPromotion = await setRoleAs(ids.manager, ids.manager, 'admin')
    expect(selfPromotion.status).toBe(403)
    expect(await selfPromotion.json()).toEqual(REFUSED)
    const demotion = await setRoleAs(ids.manager, ids.admin, 'viewer')
    expect(demotion.status).toBe(403)
    expect(await demotion.json()).toEqual(REFUSED)
    expect(await rolesOf(ids.manager)).toEqual(['manager', 'staff', 'viewer'])
    expect(await rolesOf(ids.admin)).toEqual(['admin', 'manager', 'staff', 'viewer'])
  })

  it('changes a role ranked below the caller and answers with it', async () => {
    const ids = await company()
    const res = await setRoleAs(ids.manager, ids.staff, 'viewer')
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ ok: true, userId: ids.staff, roleId: 'viewer', scope: fixture.company })
    expect(await rolesOf(ids.staff)).toEqual(['viewer'])
  })
})
