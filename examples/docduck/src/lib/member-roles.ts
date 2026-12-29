/**
 * The IAM side of DocDuck's member actions: whether a member's role may change, and the grants a change makes.
 *
 * Kept apart from `server/actions/workspace.ts`, which adds the session and the membership row, so a test can run it
 * over a memory store. The imports from `./access` are types only, so loading this module opens no database.
 */
import type { adapter as docAdapter, engine as docEngine } from './access'
import { rankOf, roleCeilingPolicy } from './access-model'

/** The engine the member actions decide and write with. */
export type MemberRolesEngine = typeof docEngine

/** The one store read the member actions make directly: every `(role, scope)` grant of a subject. */
export type MemberRolesStore = Pick<typeof docAdapter, 'getSubjectScopedRoles'>

export interface MemberRoles {
  /**
   * Whether `actorId` may give `userId` the role `role` in `workspaceId`, or take their role away when `role` is
   * undefined, under the stored `role-ceiling` policy.
   */
  mayChangeRole(actorId: string, workspaceId: string, userId: string, role?: string): Promise<boolean>
  /**
   * Makes `role` the only role `userId` holds in `workspaceId`. False, changing nothing, when the ceiling refuses.
   *
   * @throws when the member was given a role the caller may not change while this ran. That role stays.
   */
  setRole(actorId: string, workspaceId: string, userId: string, role: string): Promise<boolean>
  /**
   * Takes away every role `userId` holds in `workspaceId`. False, changing nothing, when the ceiling refuses.
   *
   * @throws when the member was given a role the caller may not change while this ran. That role stays, so the caller
   *   must keep the membership row.
   */
  removeRoles(actorId: string, workspaceId: string, userId: string): Promise<boolean>
}

/** How many times a change reads the member's roles again, for roles granted while it ran, before it gives up. */
const ROUNDS = 3

export function createMemberRoles(engine: MemberRolesEngine, store: MemberRolesStore): MemberRoles {
  /**
   * Every role `userId` is assigned in `workspaceId`, read from the store: the assignments themselves, not the roles
   * they inherit. The membership row names one role, but the devtools Subjects panel can assign more.
   */
  async function grantsIn(userId: string, workspaceId: string): Promise<string[]> {
    const scoped = await store.getSubjectScopedRoles(userId)
    return scoped.filter((grant) => grant.scope === workspaceId).map((grant) => grant.role)
  }

  /**
   * SECURITY: decide on the roles and policies stored now. Another server on this database may have changed either
   * user's roles within the engine's 30-second cache, and `db:seed` may have loaded the ceiling since this process
   * last read the policies. `manage member` is granted to every admin, and only the stored ceiling narrows it, so a
   * database seeded before the ceiling existed refuses every change rather than decide without it.
   */
  async function mayChangeRole(actorId: string, workspaceId: string, userId: string, role?: string): Promise<boolean> {
    engine.cache.invalidatePolicies()
    engine.cache.invalidateSubject(actorId)
    engine.cache.invalidateSubject(userId)
    if (!(await engine.admin.getPolicy(roleCeilingPolicy.id))) {
      throw new Error(
        `No role can change: the database holds no '${roleCeilingPolicy.id}' policy. Run \`bun run db:seed\` to load it.`,
      )
    }
    // The member's roles here, inherited ones included. A role rankOf() does not know ranks above owner, so nobody can
    // change that member's role.
    const held = await engine.getEffectiveRoles(userId, workspaceId)
    const rank = Math.max(role === undefined ? -1 : rankOf(role), ...held.map(rankOf))
    return engine.can(actorId, 'manage', { type: 'member', id: userId, attributes: { rank } }, undefined, workspaceId)
  }

  /**
   * Revokes `held` from `userId` in `workspaceId`, all but `keep`, then reads their roles again and revokes what was
   * granted meanwhile, until none is left.
   *
   * SECURITY: each round revokes only the roles it read before its ceiling check, never one read after it. Another
   * request can grant a role at any moment, such as the owner making this member an admin. A role read after the check
   * may be one the caller may not touch, and revoking it would take away a role at the caller's own rank. A role read
   * before the next check is ranked by that check. So a role granted while this runs is revoked if the caller may change
   * it, and otherwise stays and this throws, rather than leave a removed member a grant nobody sees or take away one
   * the caller may not.
   */
  async function revokeAllBut(
    actorId: string,
    workspaceId: string,
    userId: string,
    held: readonly string[],
    keep?: string,
  ): Promise<void> {
    let toRevoke = held.filter((role) => role !== keep)
    for (let round = 0; round < ROUNDS; round++) {
      for (const role of toRevoke) await engine.admin.revokeRole(userId, role, workspaceId)
      toRevoke = (await grantsIn(userId, workspaceId)).filter((role) => role !== keep)
      if (toRevoke.length === 0) return
      if (!(await mayChangeRole(actorId, workspaceId, userId, keep))) {
        throw new Error('The member was given a role you cannot change while this ran. Reload to see their roles.')
      }
    }
    throw new Error("The member's roles kept changing while this ran. Reload and try again.")
  }

  async function setRole(actorId: string, workspaceId: string, userId: string, role: string): Promise<boolean> {
    // Read the roles first, so the check ranks every role this then revokes.
    const held = await grantsIn(userId, workspaceId)
    if (!(await mayChangeRole(actorId, workspaceId, userId, role))) return false
    // Assign first, so a role the store refuses leaves the old one in place. Then revoke every other role the member
    // holds here, not only the one the row names: one role per member is DocDuck's model.
    if (!held.includes(role)) await engine.admin.assignRole(userId, role, workspaceId)
    await revokeAllBut(actorId, workspaceId, userId, held, role)
    return true
  }

  async function removeRoles(actorId: string, workspaceId: string, userId: string): Promise<boolean> {
    // Read the roles first, so the check ranks every role this then revokes.
    const held = await grantsIn(userId, workspaceId)
    if (!(await mayChangeRole(actorId, workspaceId, userId))) return false
    // SECURITY: take away every role the member holds here. The document actions and the Hocuspocus hook ask the
    // engine, not the membership row, so a grant left behind keeps a removed member editing.
    await revokeAllBut(actorId, workspaceId, userId, held)
    return true
  }

  return { mayChangeRole, setRole, removeRoles }
}
