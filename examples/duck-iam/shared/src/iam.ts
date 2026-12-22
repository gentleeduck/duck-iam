import { createIam } from '@gentleduck/iam'
import { IamDrizzleAdapter } from '@gentleduck/iam/adapters/drizzle'
import { and, eq, isNull, or } from 'drizzle-orm'
import type { NodePgDatabase } from 'drizzle-orm/node-postgres'
import type * as schema from './schema'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from './schema'

export type AppDb = NodePgDatabase<typeof schema>

// DuckMarket's authorization schema: a fixed action vocabulary granted action-by-action, roles
// that inherit upward, scoped per company. Scope stays `string` because company ids are dynamic
// rows, not a fixed literal union.
export const access = createIam({
  actions: ['read', 'create', 'update', 'delete', 'manageRoles'] as const,
  resources: ['companies', 'users', 'products', 'orders'] as const,
  roles: ['viewer', 'staff', 'manager', 'admin'] as const,
})

export type AppAction = (typeof access.actions)[number]
export type AppResource = (typeof access.resources)[number]
export type AppRole = (typeof access.roles)[number]
/** A company id. Dynamic, so it stays `string` rather than a literal union. */
export type AppScope = string

export const roleViewer = access
  .defineRole('viewer')
  .name('Viewer')
  .grant('read', 'companies')
  .grant('read', 'users')
  .grant('read', 'products')
  .grant('read', 'orders')
  .build()

export const roleStaff = access
  .defineRole('staff')
  .name('Staff')
  .inherits('viewer')
  .grant('create', 'products')
  .grant('update', 'products')
  .grant('create', 'orders')
  .build()

export const roleManager = access
  .defineRole('manager')
  .name('Manager')
  .inherits('staff')
  .grant('delete', 'products')
  .grant('update', 'orders')
  .grant('delete', 'orders')
  .grant('manageRoles', 'users')
  .build()

export const roleAdmin = access
  .defineRole('admin')
  .name('Admin')
  .inherits('manager')
  .grant('update', 'companies')
  .grant('delete', 'companies')
  .grant('update', 'users')
  .grant('delete', 'users')
  .build()

export const allRoles = [roleViewer, roleStaff, roleManager, roleAdmin]

/** A role's rank: its place in `access.roles`, viewer lowest. A role this list lacks ranks above them all. */
export function rankOf(role: string): number {
  const rank = (access.roles as readonly string[]).indexOf(role)
  return rank === -1 ? access.roles.length : rank
}

// Role changes have a ceiling: you may grant or take away only roles ranked below your own, so
// nobody can promote themselves or change the role of someone ranked at or above them. setRole()
// puts `rank` on the resource, the higher of the role it grants and the target's current role.
// Each deny rule names the roles that outrank one rank, and nobody outranks admin. The route
// guards and GET /me/permissions check without a `rank`, so to them only the allow rule applies:
// may this user manage roles at all.
export const roleCeilingPolicy = access
  .definePolicy('role-ceiling')
  .name('Change only roles ranked below your own')
  .algorithm('deny-overrides')
  .rule('allow-manage-roles', (r) => r.allow().on('manageRoles').of('users'))
  .rule('viewer-needs-staff-or-above', (r) =>
    r
      .deny()
      .on('manageRoles')
      .of('users')
      .when((w) =>
        w.gte('resource.attributes.rank', rankOf('viewer')).not((n) => n.roles('staff', 'manager', 'admin')),
      ),
  )
  .rule('staff-needs-manager-or-above', (r) =>
    r
      .deny()
      .on('manageRoles')
      .of('users')
      .when((w) => w.gte('resource.attributes.rank', rankOf('staff')).not((n) => n.roles('manager', 'admin'))),
  )
  .rule('manager-needs-admin', (r) =>
    r
      .deny()
      .on('manageRoles')
      .of('users')
      .when((w) => w.gte('resource.attributes.rank', rankOf('manager')).not((n) => n.role('admin'))),
  )
  .rule('nobody-outranks-admin', (r) =>
    r
      .deny()
      .on('manageRoles')
      .of('users')
      .when((w) => w.gte('resource.attributes.rank', rankOf('admin'))),
  )
  .build()

// The engine's default `policyCombine: 'and'` requires every policy to independently allow, so
// this needs its own unconditional allow rule — a deny-only policy would reject every request,
// firing or not. `deny-overrides` then lets `deny-self-delete` win when both rules match.
export const denySelfAccountDeletePolicy = access
  .definePolicy('deny-self-account-delete')
  .name('Deny deleting your own user row')
  .algorithm('deny-overrides')
  .rule('allow-delete-others', (r) => r.allow().on('delete').of('users'))
  .rule('deny-self-delete', (r) =>
    r
      .deny()
      .on('delete')
      .of('users')
      .when((w) => w.isOwner('resource.attributes.id')),
  )
  .build()

export const allPolicies = [denySelfAccountDeletePolicy, roleCeilingPolicy]

// Fail-closed subject id for an unauthenticated caller — a real subject with zero grants, never `null`.
export const ANONYMOUS_SUBJECT_ID = 'anonymous'

export function buildEngine(db: AppDb) {
  const adapter = new IamDrizzleAdapter<AppAction, AppResource, AppRole, AppScope, AppDb, 'pg'>({
    db,
    tables: { policies: iamPolicies, roles: iamRoles, assignments: iamAssignments, attrs: iamSubjectAttrs },
    ops: { and, eq, isNull, or },
  })

  return access.createEngine({ adapter, cacheTTL: 30 })
}

export type AppEngine = ReturnType<typeof access.createEngine>

export function isAppRole(value: unknown): value is AppRole {
  return typeof value === 'string' && (access.roles as readonly string[]).includes(value)
}

// Structural, not `AppEngine`, so a caller whose own DI type widens the role generic to `string`
// (NestJS's guard type does) can still pass its engine in without a cast.
interface RoleAdmin {
  cache: { invalidatePolicies(): void; invalidateSubject(subjectId: string): void }
  can(
    subjectId: string,
    action: 'manageRoles',
    resource: { type: 'users'; id: string; attributes: { rank: number } },
    environment: undefined,
    scope: string,
  ): Promise<boolean>
  getEffectiveRoles(subjectId: string, scope: string): Promise<readonly string[]>
  admin: {
    getPolicy(id: string): Promise<unknown>
    assignRole(subjectId: string, roleId: string, scope: string): Promise<unknown>
    revokeRole(subjectId: string, roleId: string, scope: string): Promise<unknown>
  }
}

// Gives `targetId` the role `roleId` in `scope` on behalf of `actorId`. Returns false, having
// written nothing, when the role-ceiling policy refuses the change, and throws, having written
// nothing, when the database does not hold that policy. assignRole is additive RBAC (a subject can
// hold several roles per scope); DuckMarket's model is "one role per company", so the target's
// other roles in scope are revoked before the new one is assigned. One shared function so all four
// frameworks enforce that the same way.
export async function setRole(
  engine: RoleAdmin,
  actorId: string,
  targetId: string,
  roleId: AppRole,
  scope: AppScope,
): Promise<boolean> {
  // SECURITY: decide on the roles and policies stored now. Another server on this database may have
  // changed either user's roles within the engine's 30-second cache, and db:seed may have loaded
  // the ceiling since this server last read the policies.
  engine.cache.invalidatePolicies()
  engine.cache.invalidateSubject(actorId)
  engine.cache.invalidateSubject(targetId)
  // SECURITY: the manager role grants manageRoles on every user, and only the stored ceiling
  // narrows it. A database seeded before the ceiling existed lacks it, so refuse every change there
  // rather than decide without it.
  if (!(await engine.admin.getPolicy(roleCeilingPolicy.id))) {
    throw new Error(
      `No role can change: the database holds no '${roleCeilingPolicy.id}' policy. Run \`bun run db:seed\` to load it.`,
    )
  }
  // The target's roles in this company, global ones included. A role rankOf() does not know
  // counts above admin, so nobody can change that user's role here.
  const held = await engine.getEffectiveRoles(targetId, scope)
  const rank = Math.max(rankOf(roleId), ...held.map(rankOf))
  const change = { type: 'users' as const, id: targetId, attributes: { rank } }
  if (!(await engine.can(actorId, 'manageRoles', change, undefined, scope))) return false
  // WARN: `held` lists only the grants active now, so a grant that starts later stays in place, and
  // `rank` leaves it out. A global grant stays too: revokeRole in this company cannot remove it.
  // Nothing in this example writes either. An app that does must take them away as well, and count
  // a grant that starts later in `rank`.
  for (const role of held) {
    if (isAppRole(role) && role !== roleId) await engine.admin.revokeRole(targetId, role, scope)
  }
  await engine.admin.assignRole(targetId, roleId, scope)
  return true
}
