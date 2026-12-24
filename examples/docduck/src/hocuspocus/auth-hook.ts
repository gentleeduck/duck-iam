import type { onAuthenticatePayload } from '@hocuspocus/server'
import { and, eq } from 'drizzle-orm'
import { engine } from '../lib/access'
import { auth } from '../lib/auth'
import { db } from '../lib/db'
import { documents, workspaceMembers } from '../lib/db/schema'

/** The app's own origin. Only its pages may open a collaboration socket. */
const APP_ORIGIN = new URL(process.env.BETTER_AUTH_URL ?? 'http://localhost:3005').origin

/** What a connection carries once it is let in. */
export interface CollabContext {
  userId: string
  workspaceId: string
}

/**
 * Lets a connection open a document only for a signed-in member who may read it, and read-only unless they may
 * update it.
 *
 * SECURITY: nothing the client sends in its token is read. A token the browser builds names whoever the caller
 * likes, so the user comes from the better-auth session cookie the browser sends with the handshake, checked the way
 * every page checks it, and the workspace comes from the document's own row.
 */
export async function onAuthenticate(data: onAuthenticatePayload): Promise<CollabContext> {
  const { documentName, requestHeaders, connectionConfig } = data

  // SECURITY: a WebSocket handshake gets no CORS check, and a browser sends the session cookie with it from any page
  // that opens the socket. So refuse a handshake from another origin before the cookie is read.
  if (requestHeaders.get('origin') !== APP_ORIGIN) {
    throw new Error('Forbidden: unknown origin')
  }

  const session = await auth.api.getSession({ headers: requestHeaders })
  if (!session) {
    throw new Error('Unauthorized: no session')
  }
  const userId = session.user.id

  const [doc] = await db
    .select({ workspaceId: documents.workspaceId, ownerId: documents.ownerId, isPublic: documents.isPublic })
    .from(documents)
    .where(eq(documents.id, documentName))
    .limit(1)
  if (!doc) {
    throw new Error('Forbidden: no such document')
  }

  const [membership] = await db
    .select({ id: workspaceMembers.id })
    .from(workspaceMembers)
    .where(and(eq(workspaceMembers.workspaceId, doc.workspaceId), eq(workspaceMembers.userId, userId)))
    .limit(1)
  if (!membership) {
    throw new Error('Forbidden: not a member of the workspace')
  }

  const resource = {
    type: 'document' as const,
    id: documentName,
    attributes: { ownerId: doc.ownerId, isPublic: doc.isPublic },
  }
  if (!(await engine.can(userId, 'read', resource, undefined, doc.workspaceId))) {
    throw new Error('Forbidden: cannot read document')
  }
  const canEdit = await engine.can(userId, 'update', resource, undefined, doc.workspaceId)

  // SECURITY: Hocuspocus makes a connection read-only from `connectionConfig.readOnly` alone. A `readOnly` in the
  // returned context is only merged into the context, and the connection's edits would still be stored.
  connectionConfig.readOnly = !canEdit

  console.log(`[hocuspocus] Authorized: user=${userId} doc=${documentName} canEdit=${canEdit}`)

  return { userId, workspaceId: doc.workspaceId }
}
