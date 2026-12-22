import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { describe, expect, it } from 'vitest'
import {
  type AppAction,
  type AppResource,
  type AppRole,
  type AppScope,
  access,
  allPolicies,
  allRoles,
  denySelfAccountDeletePolicy,
  setRole,
} from '../iam'

const COMPANY = 'company-acme'

/** A role's place in `access.roles`, lowest first. */
const rank = (role: AppRole) => access.roles.indexOf(role)

/** What a user holding only `role` holds once `inherits` is followed, sorted. */
const inherited = (role: AppRole) => access.roles.slice(0, rank(role) + 1).sort()

/** The example's roles and policies over an in-memory adapter, with two users per role in one company. */
async function company() {
  const adapter = new IamMemoryAdapter<AppAction, AppResource, AppRole, AppScope>({
    roles: allRoles,
    policies: allPolicies,
  })
  const engine = access.createEngine({ adapter })
  for (const role of access.roles) {
    await engine.admin.assignRole(`${role}-1`, role, COMPANY)
    await engine.admin.assignRole(`${role}-2`, role, COMPANY)
  }
  return engine
}

type Engine = Awaited<ReturnType<typeof company>>

const rolesOf = async (engine: Engine, subjectId: string) =>
  [...(await engine.getEffectiveRoles(subjectId, COMPANY))].sort()

describe('the role-ceiling policy', () => {
  // `rank` is what setRole puts on the resource: the higher of the role it grants and the target's current role.
  const change = (touches: number) => ({ type: 'users' as const, id: 'someone', attributes: { rank: touches } })

  it('refuses a manager a change that touches their own rank or one above it', async () => {
    const engine = await company()
    expect(await engine.can('manager-1', 'manageRoles', change(rank('admin')), undefined, COMPANY)).toBe(false)
    expect(await engine.can('manager-1', 'manageRoles', change(rank('manager')), undefined, COMPANY)).toBe(false)
    expect(await engine.can('manager-1', 'manageRoles', change(rank('staff')), undefined, COMPANY)).toBe(true)
  })

  it('refuses even an admin a change that touches admin', async () => {
    const engine = await company()
    expect(await engine.can('admin-1', 'manageRoles', change(rank('admin')), undefined, COMPANY)).toBe(false)
    expect(await engine.can('admin-1', 'manageRoles', change(rank('manager')), undefined, COMPANY)).toBe(true)
  })

  it('leaves the checks without a rank alone, so a manager still reaches the role route', async () => {
    // The route guards and GET /me/permissions ask this way: may this user manage roles at all.
    const engine = await company()
    const coarse = { type: 'users' as const, attributes: {} }
    expect(await engine.can('manager-1', 'manageRoles', coarse, undefined, COMPANY)).toBe(true)
    expect(await engine.can('admin-1', 'manageRoles', coarse, undefined, COMPANY)).toBe(true)
    expect(await engine.can('staff-1', 'manageRoles', coarse, undefined, COMPANY)).toBe(false)
  })
})

describe('setRole', () => {
  it('refuses a manager who makes themselves admin, and writes nothing', async () => {
    const engine = await company()
    expect(await setRole(engine, 'manager-1', 'manager-1', 'admin', COMPANY)).toBe(false)
    expect(await rolesOf(engine, 'manager-1')).toEqual(['manager', 'staff', 'viewer'])
  })

  it('refuses a manager who demotes an admin', async () => {
    const engine = await company()
    expect(await setRole(engine, 'manager-1', 'admin-1', 'viewer', COMPANY)).toBe(false)
    expect(await rolesOf(engine, 'admin-1')).toContain('admin')
  })

  it('refuses a manager who promotes someone to manager', async () => {
    const engine = await company()
    expect(await setRole(engine, 'manager-1', 'staff-1', 'manager', COMPANY)).toBe(false)
    expect(await rolesOf(engine, 'staff-1')).toEqual(['staff', 'viewer'])
  })

  it('refuses an admin who makes someone admin or changes another admin', async () => {
    const engine = await company()
    expect(await setRole(engine, 'admin-1', 'manager-1', 'admin', COMPANY)).toBe(false)
    expect(await setRole(engine, 'admin-1', 'admin-2', 'viewer', COMPANY)).toBe(false)
    expect(await rolesOf(engine, 'admin-2')).toContain('admin')
  })

  it('refuses anyone who changes their own role, down as well as up', async () => {
    const engine = await company()
    expect(await setRole(engine, 'admin-1', 'admin-1', 'viewer', COMPANY)).toBe(false)
    expect(await setRole(engine, 'manager-1', 'manager-1', 'staff', COMPANY)).toBe(false)
    expect(await rolesOf(engine, 'admin-1')).toContain('admin')
  })

  it('lets a manager move users ranked below them, leaving one role in the company', async () => {
    const engine = await company()
    expect(await setRole(engine, 'manager-1', 'staff-1', 'viewer', COMPANY)).toBe(true)
    expect(await rolesOf(engine, 'staff-1')).toEqual(['viewer'])
    expect(await setRole(engine, 'manager-1', 'viewer-1', 'staff', COMPANY)).toBe(true)
    expect(await rolesOf(engine, 'viewer-1')).toEqual(['staff', 'viewer'])
  })

  it('lets an admin promote staff to manager', async () => {
    const engine = await company()
    expect(await setRole(engine, 'admin-1', 'staff-1', 'manager', COMPANY)).toBe(true)
    expect(await rolesOf(engine, 'staff-1')).toEqual(['manager', 'staff', 'viewer'])
  })

  it('decides every change the way the rule reads', async () => {
    // Only a manager or an admin may manage roles at all. They may grant or take away only roles ranked
    // below their own, so the target's current role must be below theirs too.
    for (const actor of access.roles) {
      for (const target of access.roles) {
        for (const role of access.roles) {
          const engine = await company()
          const allowed = rank(actor) >= rank('manager') && rank(role) < rank(actor) && rank(target) < rank(actor)
          const changed = await setRole(engine, `${actor}-1`, `${target}-2`, role, COMPANY)
          expect(changed, `${actor} sets a ${target} to ${role}`).toBe(allowed)
          expect(await rolesOf(engine, `${target}-2`)).toEqual(inherited(allowed ? role : target))
        }
      }
    }
  })

  it('decides on the roles stored now, not on what another process has cached', async () => {
    // Two engines over one store stand for two of the example's servers on one database.
    const adapter = new IamMemoryAdapter<AppAction, AppResource, AppRole, AppScope>({
      roles: allRoles,
      policies: allPolicies,
    })
    const here = access.createEngine({ adapter, cacheTTL: 30 })
    const there = access.createEngine({ adapter, cacheTTL: 30 })
    for (const role of access.roles) await here.admin.assignRole(`${role}-1`, role, COMPANY)
    await here.admin.assignRole('manager-2', 'manager', COMPANY)
    // Warm this server's cache, then change both users' roles through the other one.
    await here.getEffectiveRoles('staff-1', COMPANY)
    await here.getEffectiveRoles('manager-2', COMPANY)
    expect(await setRole(there, 'admin-1', 'staff-1', 'manager', COMPANY)).toBe(true)
    expect(await setRole(there, 'admin-1', 'manager-2', 'staff', COMPANY)).toBe(true)
    // staff-1 is a manager now, so manager-1 may not demote them; manager-2 no longer manages roles.
    expect(await setRole(here, 'manager-1', 'staff-1', 'viewer', COMPANY)).toBe(false)
    expect(await setRole(here, 'manager-2', 'viewer-1', 'staff', COMPANY)).toBe(false)
  })

  it('counts a role the example does not rank as above every rank', async () => {
    const engine = await company()
    await engine.admin.saveRole({ id: 'auditor' as AppRole, name: 'Auditor', permissions: [] })
    await engine.admin.assignRole('staff-2', 'auditor' as AppRole, COMPANY)
    expect(await setRole(engine, 'admin-1', 'staff-2', 'viewer', COMPANY)).toBe(false)
    expect(await rolesOf(engine, 'staff-2')).toEqual(['auditor', 'staff', 'viewer'])
  })
})

describe('setRole on a database seeded before the role ceiling', () => {
  /** What db:seed stored before the ceiling existed: the same roles, and deny-self-account-delete alone. */
  async function seededBeforeTheCeiling() {
    const adapter = new IamMemoryAdapter<AppAction, AppResource, AppRole, AppScope>({
      roles: allRoles,
      policies: [denySelfAccountDeletePolicy],
    })
    const engine = access.createEngine({ adapter, cacheTTL: 30 })
    for (const role of access.roles) await engine.admin.assignRole(`${role}-1`, role, COMPANY)
    return { adapter, engine }
  }

  it('refuses every change, and writes nothing, until db:seed loads the policy', async () => {
    // No stored policy would refuse a manager here, so setRole must not decide at all.
    const { engine } = await seededBeforeTheCeiling()
    await expect(setRole(engine, 'manager-1', 'manager-1', 'admin', COMPANY)).rejects.toThrow('bun run db:seed')
    await expect(setRole(engine, 'manager-1', 'admin-1', 'viewer', COMPANY)).rejects.toThrow('bun run db:seed')
    await expect(setRole(engine, 'admin-1', 'staff-1', 'viewer', COMPANY)).rejects.toThrow('bun run db:seed')
    for (const role of access.roles) expect(await rolesOf(engine, `${role}-1`)).toEqual(inherited(role))
  })

  it('applies the ceiling as soon as db:seed loads it, whatever the server has cached', async () => {
    const { adapter, engine: server } = await seededBeforeTheCeiling()
    // The running server reads the old policies and keeps them for its 30-second cache.
    const anyUser = { type: 'users' as const, attributes: {} }
    expect(await server.can('manager-1', 'manageRoles', anyUser, undefined, COMPANY)).toBe(true)
    // db:seed runs in a process of its own, with an engine of its own.
    const seed = access.createEngine({ adapter })
    await seed.admin.import(
      { exportedAt: new Date().toISOString(), policies: allPolicies, roles: allRoles, schemaVersion: 1 },
      { mode: 'replace' },
    )
    expect(await setRole(server, 'manager-1', 'manager-1', 'admin', COMPANY)).toBe(false)
    expect(await rolesOf(server, 'manager-1')).toEqual(inherited('manager'))
  })
})
