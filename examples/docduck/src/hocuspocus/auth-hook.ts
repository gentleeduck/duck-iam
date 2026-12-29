import type { beforeHandleMessagePayload, onAuthenticatePayload } from '@hocuspocus/server'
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

/** What `userId` may do to the document `documentName` now. */
interface DocumentAccess {
  workspaceId: string
  canEdit: boolean
}

/**
 * Whether `userId` may open the document `documentName` now, read from the database: the document's row, the user's
 * membership of its workspace, and the engine's answer for read and update. Throws when they may not read it.
 */
async function documentAccess(userId: string, documentName: string): Promise<DocumentAccess> {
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
  return { workspaceId: doc.workspaceId, canEdit }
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
  const { workspaceId, canEdit } = await documentAccess(userId, documentName)

  // SECURITY: Hocuspocus makes a connection read-only from `connectionConfig.readOnly` alone. A `readOnly` in the
  // returned context is only merged into the context, and the connection's edits would still be stored.
  connectionConfig.readOnly = !canEdit

  console.log(`[hocuspocus] Authorized: user=${userId} doc=${documentName} canEdit=${canEdit}`)

  return { userId, workspaceId }
}

/**
 * Checks the connection's user again before Hocuspocus applies each message they send, and closes the connection of
 * a user who may no longer read the document or edit it.
 *
 * SECURITY: `onAuthenticate` runs once, when the socket opens. Without this, a member removed from the workspace, or
 * made a viewer, keeps editing through a tab left open, for as long as it stays open. Their roles change in the Next
 * app, another process, so this server's engine cache has not heard of it: the user's cached roles are dropped first,
 * so the check reads the store as it is now. Throwing makes Hocuspocus drop the message and close the connection, and
 * a demoted user's tab reconnects read-only. A tab that sends nothing is checked at its next awareness update, which
 * the editor sends every 15 seconds or so.
 * PERF: each message costs two row reads and the user's role reads. A busy deployment would check at most every few
 * seconds per connection, and accept that window.
 */
export async function beforeHandleMessage(data: beforeHandleMessagePayload<CollabContext>): Promise<void> {
  const { connection, context, documentName } = data
  engine.cache.invalidateSubject(context.userId)
  const { workspaceId, canEdit } = await documentAccess(context.userId, documentName)
  if (workspaceId !== context.workspaceId) {
    throw new Error('Forbidden: the document moved to another workspace')
  }
  if (!canEdit && !connection.readOnly) {
    connection.readOnly = true
    throw new Error('Forbidden: cannot edit document any more')
  }
}
