'use server'

import { and, eq } from 'drizzle-orm'
import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import { adapter, engine, rankOf, roleCeilingPolicy } from '@/lib/access'
import { db } from '@/lib/db'
import { iamAssignments, workspaceMembers, workspaces } from '@/lib/db/schema'
import { createWorkspaceSchema, inviteMemberSchema, memberRoleSchema } from '@/lib/validations'
import { requireSession } from './auth'

export async function getWorkspaces() {
  const session = await requireSession()
  const memberships = await db
    .select({
      workspace: workspaces,
      role: workspaceMembers.role,
    })
    .from(workspaceMembers)
    .innerJoin(workspaces, eq(workspaces.id, workspaceMembers.workspaceId))
    .where(eq(workspaceMembers.userId, session.user.id))

  return memberships
}

export async function getWorkspaceBySlug(slug: string) {
  const [workspace] = await db.select().from(workspaces).where(eq(workspaces.slug, slug)).limit(1)
  return workspace ?? null
}

export async function getWorkspaceMembership(workspaceId: string, userId: string) {
  const [member] = await db
    .select()
    .from(workspaceMembers)
    .where(and(eq(workspaceMembers.workspaceId, workspaceId), eq(workspaceMembers.userId, userId)))
    .limit(1)
  return member ?? null
}

/**
 * The membership row `memberId` of `workspaceId`, or null when there is none.
 *
 * SECURITY: a member action is authorized in the workspace its caller names, so it must load the row inside that
 * workspace. Anyone can create a workspace and so hold `manage member` somewhere, and every member can read row ids,
 * so a row loaded by id alone lets them change any workspace's members.
 */
async function getMemberOf(workspaceId: string, memberId: string) {
  const [member] = await db
    .select()
    .from(workspaceMembers)
    .where(and(eq(workspaceMembers.id, memberId), eq(workspaceMembers.workspaceId, workspaceId)))
    .limit(1)
  return member ?? null
}

/**
 * Every role `userId` is assigned in `workspaceId`, read from the store: the assignments themselves, not the roles
 * they inherit. The membership row names one role, but the devtools Subjects panel can assign more.
 */
async function grantsIn(userId: string, workspaceId: string): Promise<string[]> {
  const scoped = await adapter.getSubjectScopedRoles(userId)
  return scoped.filter((grant) => grant.scope === workspaceId).map((grant) => grant.role)
}

/**
 * Whether `actorId` may give `userId` the role `role` in `workspaceId`, or take their role away when `role` is
 * undefined, under the stored `role-ceiling` policy.
 *
 * SECURITY: decide on the roles and policies stored now. Another server on this database may have changed either
 * user's roles within the engine's 30-second cache, and `db:seed` may have loaded the ceiling since this process last
 * read the policies. `manage member` is granted to every admin, and only the stored ceiling narrows it, so a database
 * seeded before the ceiling existed refuses every change rather than decide without it.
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

export async function getWorkspaceMembers(workspaceId: string) {
  const session = await requireSession()
  const allowed = await engine.can(session.user.id, 'read', { type: 'member', attributes: {} }, undefined, workspaceId)
  if (!allowed) throw new Error('Forbidden')

  const members = await db.query.workspaceMembers.findMany({
    where: eq(workspaceMembers.workspaceId, workspaceId),
  })

  // Get user details for each member
  const { users } = await import('@/lib/db/schema')
  const userRows = await db.select().from(users)
  const userMap = Object.fromEntries(userRows.map((u) => [u.id, u]))

  return members.map((m) => ({
    ...m,
    user: userMap[m.userId],
  }))
}

export async function createWorkspace(formData: FormData) {
  const session = await requireSession()
  const parsed = createWorkspaceSchema.safeParse({
    name: formData.get('name'),
    slug: formData.get('slug'),
  })
  if (!parsed.success) throw new Error(parsed.error.issues[0].message)

  const { name } = parsed.data
  const slug = parsed.data.slug.toLowerCase().replace(/[^a-z0-9-]/g, '-')

  const id = `ws-${crypto.randomUUID().slice(0, 8)}`

  await db.insert(workspaces).values({
    id,
    name,
    slug,
    ownerId: session.user.id,
  })

  // Add creator as owner member
  await db.insert(workspaceMembers).values({
    id: `wm-${crypto.randomUUID().slice(0, 8)}`,
    workspaceId: id,
    userId: session.user.id,
    role: 'owner',
  })

  // Assign IAM owner role scoped to this workspace
  await engine.admin.assignRole(session.user.id, 'owner', id)

  redirect(`/workspaces/${slug}`)
}

export async function inviteMember(workspaceId: string, email: string, role: string) {
  const session = await requireSession()

  const parsed = inviteMemberSchema.safeParse({ email, role })
  if (!parsed.success) throw new Error(parsed.error.issues[0].message)

  const allowed = await engine.can(
    session.user.id,
    'manage',
    { type: 'member', attributes: {} },
    undefined,
    workspaceId,
  )
  if (!allowed) throw new Error('Forbidden')

  // Find user by email
  const { users } = await import('@/lib/db/schema')
  const [user] = await db.select().from(users).where(eq(users.email, parsed.data.email)).limit(1)
  if (!user) throw new Error('User not found')

  // Check if already a member
  const existing = await getWorkspaceMembership(workspaceId, user.id)
  if (existing) throw new Error('User is already a member')

  if (!(await mayChangeRole(session.user.id, workspaceId, user.id, parsed.data.role))) throw new Error('Forbidden')

  await db.insert(workspaceMembers).values({
    id: `wm-${crypto.randomUUID().slice(0, 8)}`,
    workspaceId,
    userId: user.id,
    role: parsed.data.role,
  })

  await engine.admin.assignRole(user.id, parsed.data.role, workspaceId)

  revalidatePath(`/workspaces`)
}

export async function updateMemberRole(workspaceId: string, memberId: string, newRole: string) {
  const session = await requireSession()

  const parsed = memberRoleSchema.safeParse(newRole)
  if (!parsed.success) throw new Error(parsed.error.issues[0].message)
  const role = parsed.data

  const allowed = await engine.can(
    session.user.id,
    'manage',
    { type: 'member', attributes: {} },
    undefined,
    workspaceId,
  )
  if (!allowed) throw new Error('Forbidden')

  const member = await getMemberOf(workspaceId, memberId)
  if (!member) throw new Error('Member not found')

  // SECURITY: the ceiling refuses this too, since your own role is never ranked below itself. Said first, so the
  // answer is plain.
  if (member.userId === session.user.id) throw new Error('You cannot change your own role')
  if (!(await mayChangeRole(session.user.id, workspaceId, member.userId, role))) throw new Error('Forbidden')

  // Assign first, so a role the store refuses leaves the old one in place. Then revoke every other role the member
  // holds here, not only the one the row names: one role per member is DocDuck's model.
  const held = await grantsIn(member.userId, workspaceId)
  if (!held.includes(role)) await engine.admin.assignRole(member.userId, role, workspaceId)
  for (const other of held) {
    if (other !== role) await engine.admin.revokeRole(member.userId, other, workspaceId)
  }

  await db
    .update(workspaceMembers)
    .set({ role })
    .where(and(eq(workspaceMembers.id, memberId), eq(workspaceMembers.workspaceId, workspaceId)))

  revalidatePath(`/workspaces`)
}

export async function removeMember(workspaceId: string, memberId: string) {
  const session = await requireSession()

  const allowed = await engine.can(
    session.user.id,
    'manage',
    { type: 'member', attributes: {} },
    undefined,
    workspaceId,
  )
  if (!allowed) throw new Error('Forbidden')

  const member = await getMemberOf(workspaceId, memberId)
  if (!member) throw new Error('Member not found')
  if (member.userId === session.user.id) throw new Error('You cannot remove yourself')
  if (!(await mayChangeRole(session.user.id, workspaceId, member.userId))) throw new Error('Forbidden')

  // SECURITY: take away every role the member holds here. The document actions and the Hocuspocus hook ask the
  // engine, not the membership row, so a grant left behind keeps a removed member editing.
  for (const role of await grantsIn(member.userId, workspaceId)) {
    await engine.admin.revokeRole(member.userId, role, workspaceId)
  }
  await db
    .delete(workspaceMembers)
    .where(and(eq(workspaceMembers.id, memberId), eq(workspaceMembers.workspaceId, workspaceId)))

  revalidatePath(`/workspaces`)
}

export async function deleteWorkspace(workspaceId: string) {
  const session = await requireSession()

  const allowed = await engine.can(
    session.user.id,
    'delete',
    { type: 'workspace', id: workspaceId, attributes: {} },
    undefined,
    workspaceId,
  )
  if (!allowed) throw new Error('Forbidden')

  // Clean up IAM assignments for all members
  await db.delete(iamAssignments).where(eq(iamAssignments.scope, workspaceId))
  await db.delete(workspaces).where(eq(workspaces.id, workspaceId))

  redirect('/workspaces')
}
