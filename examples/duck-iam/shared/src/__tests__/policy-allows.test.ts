import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { describe, expect, it } from 'vitest'
import {
  type AppAction,
  type AppResource,
  type AppRole,
  type AppScope,
  access,
  allRoles,
  policiesFor,
  rolesGranting,
} from '../iam'

const COMPANY = 'company-acme'

type Role = (typeof allRoles)[number]

/** `allRoles` with `role` no longer granting `action` on `resource`, as an edit to iam.ts would leave them. */
function withoutGrant(role: AppRole, action: AppAction, resource: AppResource): Role[] {
  return allRoles.map((r) =>
    r.id === role
      ? { ...r, permissions: r.permissions.filter((p) => !(p.action === action && p.resource === resource)) }
      : r,
  )
}

/** One user per role and one with none, after db:seed stored `roles` and the policies iam.ts builds from them. */
async function seeded(roles: readonly Role[]) {
  const adapter = new IamMemoryAdapter<AppAction, AppResource, AppRole, AppScope>({
    roles: [...roles],
    policies: policiesFor(roles),
  })
  const engine = access.createEngine({ adapter })
  for (const role of access.roles) await engine.admin.assignRole(`${role}-1`, role, COMPANY)
  return engine
}

type Engine = Awaited<ReturnType<typeof seeded>>
const members = [...access.roles.map((role) => `${role}-1`), 'norole-1']

const deletes = (engine: Engine, actor: string, target: string) =>
  engine.can(actor, 'delete', { type: 'users', id: target, attributes: { id: target } }, undefined, COMPANY)
const managesRoles = (engine: Engine, actor: string, rank: number) =>
  engine.can(actor, 'manageRoles', { type: 'users', id: 'someone', attributes: { rank } }, undefined, COMPANY)

describe('the policies allow only what a role grants', () => {
  it('lets nobody delete a user once no role grants it', async () => {
    const engine = await seeded(withoutGrant('admin', 'delete', 'users'))
    for (const actor of members) {
      expect(await deletes(engine, actor, 'viewer-9'), `${actor} deletes another member`).toBe(false)
      expect(await deletes(engine, actor, 'admin-1'), `${actor} deletes the admin`).toBe(false)
    }
  })

  it('lets nobody change a role once no role grants manageRoles', async () => {
    const engine = await seeded(withoutGrant('manager', 'manageRoles', 'users'))
    for (const actor of members) {
      expect(await managesRoles(engine, actor, 0), `${actor} changes a viewer`).toBe(false)
      const coarse = await engine.can(actor, 'manageRoles', { type: 'users', attributes: {} }, undefined, COMPANY)
      expect(coarse, `${actor} reaches the role route`).toBe(false)
    }
  })

  it('still lets an admin delete another member, and nobody their own row', async () => {
    const engine = await seeded(allRoles)
    expect(await deletes(engine, 'admin-1', 'viewer-1')).toBe(true)
    expect(await deletes(engine, 'admin-1', 'admin-1')).toBe(false)
    for (const actor of ['viewer-1', 'staff-1', 'manager-1', 'norole-1']) {
      expect(await deletes(engine, actor, 'viewer-9'), `${actor} deletes another member`).toBe(false)
    }
  })

  it('names in each allow rule the roles that grant its pair, inherited grants included', () => {
    expect(rolesGranting(allRoles, 'delete', 'users')).toEqual(['admin'])
    expect(rolesGranting(allRoles, 'manageRoles', 'users')).toEqual(['manager', 'admin'])
    expect(rolesGranting(withoutGrant('admin', 'delete', 'users'), 'delete', 'users')).toEqual([])
  })
})
