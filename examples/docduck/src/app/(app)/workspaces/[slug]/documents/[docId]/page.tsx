import { headers } from 'next/headers'
import { notFound, redirect } from 'next/navigation'
import { DocumentEditor } from '@/components/document/document-editor'
import { engine } from '@/lib/access'
import { auth } from '@/lib/auth'
import { getDocument } from '@/server/actions/document'
import { getWorkspaceBySlug, getWorkspaceMembership } from '@/server/actions/workspace'

interface Props {
  params: Promise<{ slug: string; docId: string }>
}

export default async function DocumentPage({ params }: Props) {
  const { slug, docId } = await params
  const session = await auth.api.getSession({ headers: await headers() })
  if (!session) redirect('/auth/login')

  const workspace = await getWorkspaceBySlug(slug)
  if (!workspace) notFound()

  // SECURITY: the [slug] layout's membership check guards nothing here. Next renders this page alongside the layout
  // and sends its output even when the layout redirects, and a client navigation skips the layout altogether. So the
  // page checks membership and read access itself before it loads the document, and a miss is not found.
  const membership = await getWorkspaceMembership(workspace.id, session.user.id)
  if (!membership) notFound()
  const canRead = await engine.can(
    session.user.id,
    'read',
    { type: 'document', attributes: {} },
    undefined,
    workspace.id,
  )
  if (!canRead) notFound()

  const doc = await getDocument(docId)
  if (!doc || doc.workspaceId !== workspace.id) notFound()

  // Check if user can update this document (determines edit vs. read-only)
  const canEdit = await engine.can(
    session.user.id,
    'update',
    { type: 'document', id: docId, attributes: { ownerId: doc.ownerId, isPublic: doc.isPublic } },
    undefined,
    workspace.id,
  )

  // Strip binary content and serialize dates for client component
  const serializedDoc = {
    id: doc.id,
    title: doc.title,
    workspaceId: doc.workspaceId,
    ownerId: doc.ownerId,
    isPublic: doc.isPublic,
  }

  return <DocumentEditor document={serializedDoc} workspace={workspace} user={session.user} canEdit={canEdit} />
}
