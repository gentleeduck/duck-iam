/**
 * The IAM vocabulary, roles and policies - everything that describes the
 * model rather than where it is stored.
 *
 * Split out of `./access` so it can be imported from the browser. That module
 * builds the Drizzle adapter and therefore pulls in `postgres`, which cannot
 * be bundled into a client component; the devtools panel needs the same
 * actions, resources and role definitions to build an engine over the HTTP
 * adapter instead. `./access` re-exports everything here, so server code that
 * already imports from it keeps working unchanged.
 */
import { createIam } from '@gentleduck/iam'

// ── Typed context for ABAC policies ────────────────────────────────

export interface DocDuckContext {
  subject: {
    id: string
    attributes: { workspaceRole: string }
  }
  resource: {
    type: string
    id?: string
    attributes: { ownerId: string; isPublic: boolean }
  }
  environment: Record<string, never>
}

// ── Config ─────────────────────────────────────────────────────────

export const access = createIam({
  actions: ['create', 'read', 'update', 'delete', 'share', 'manage'] as const,
  resources: ['document', 'workspace', 'member'] as const,
  context: {} as unknown as DocDuckContext,
})

export type AppAction = (typeof access.actions)[number]
export type AppResource = (typeof access.resources)[number]

// ── Roles (workspace-scoped via assignments) ───────────────────────

export const viewer = access
  .defineRole('viewer')
  .name('Viewer')
  .grant('read', 'document')
  .grant('read', 'workspace')
  .grant('read', 'member')
  .build()

export const editor = access
  .defineRole('editor')
  .name('Editor')
  .inherits('viewer')
  .grant('create', 'document')
  .grant('update', 'document')
  .build()

export const admin = access
  .defineRole('admin')
  .name('Admin')
  .inherits('editor')
  .grant('delete', 'document')
  .grant('share', 'document')
  .grant('manage', 'member')
  .grant('update', 'workspace')
  .build()

export const owner = access.defineRole('owner').name('Owner').inherits('admin').grant('delete', 'workspace').build()

export const allRoles = [viewer, editor, admin, owner]

// ── ABAC Policies ──────────────────────────────────────────────────

export const docOwnershipPolicy = access
  .definePolicy('doc-ownership')
  .name('Document Ownership')
  .desc('Editors can only update/delete their own documents; admins/owners bypass')
  .target({ actions: ['update', 'delete'], resources: ['document'] })
  .algorithm('deny-overrides')
  .rule('deny-non-owner-edit', (r) =>
    r
      .deny()
      .on('update', 'delete')
      .of('document')
      .when((w) => w.in('subject.attributes.workspaceRole', ['editor']).resourceAttr('ownerId', 'neq', '$subject.id')),
  )
  .build()

export const publicDocsPolicy = access
  .definePolicy('public-docs')
  .name('Public Documents')
  .desc('Public documents are readable by any workspace member')
  .target({ actions: ['read'], resources: ['document'] })
  .algorithm('allow-overrides')
  .rule('allow-public-read', (r) =>
    r
      .allow()
      .on('read')
      .of('document')
      .when((w) => w.resourceAttr('isPublic', 'eq', true)),
  )
  .build()

// NOTE: these policies are defined but NOT seeded to the DB, because they are
// stricter than they read. The engine AND-combines all policies, and one that
// covers a request without deciding it answers the default, deny. So
// `doc-ownership` refuses editors their own documents too, and `public-docs`
// refuses everyone the private ones. To use one, give it an allow rule without
// conditions for what it should let through. Requests outside its targets are
// not affected.
// For this example, RBAC roles provide all needed permissions.
export const allPolicies: (typeof docOwnershipPolicy)[] = []

// ── Permission checks for the frontend ─────────────────────────────

export const CHECKS = access.checks([
  { action: 'create', resource: 'document' },
  { action: 'read', resource: 'document' },
  { action: 'update', resource: 'document' },
  { action: 'delete', resource: 'document' },
  { action: 'share', resource: 'document' },
  { action: 'read', resource: 'workspace' },
  { action: 'update', resource: 'workspace' },
  { action: 'delete', resource: 'workspace' },
  { action: 'manage', resource: 'member' },
  { action: 'read', resource: 'member' },
])
