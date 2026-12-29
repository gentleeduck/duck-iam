'use server'

import { and, eq } from 'drizzle-orm'
import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import { adapter, engine } from '@/lib/access'
import { db } from '@/lib/db'
import { iamAssignments, workspaceMembers, workspaces } from '@/lib/db/schema'
import { createMemberRoles } from '@/lib/member-roles'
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

/** Who may change a member's role, and the grants a change makes. */
const memberRoles = createMemberRoles(engine, adapter)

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
  // SECURITY: signing up does not prove an address. Whoever registers a colleague's email first holds that user row,
  // so an invite by email would add them. Only an address verified through the link `lib/auth.ts` sends is invited.
  if (!user.emailVerified) throw new Error('That user has not verified their email address yet')

  // Check if already a member
  const existing = await getWorkspaceMembership(workspaceId, user.id)
  if (existing) throw new Error('User is already a member')

  if (!(await memberRoles.mayChangeRole(session.user.id, workspaceId, user.id, parsed.data.role))) {
    throw new Error('Forbidden')
  }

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
  if (!(await memberRoles.setRole(session.user.id, workspaceId, member.userId, role))) throw new Error('Forbidden')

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
  // A role granted while this runs, that the caller may not change, makes removeRoles throw, so the row stays with the
  // grant it explains.
  if (!(await memberRoles.removeRoles(session.user.id, workspaceId, member.userId))) throw new Error('Forbidden')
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
