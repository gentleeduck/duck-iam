import { createIam } from '@gentleduck/iam'
import { IamDrizzleAdapter } from '@gentleduck/iam/adapters/drizzle'
import { and, eq, isNull, or } from 'drizzle-orm'
import { db, iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from './db'

// ── Config ──────────────────────────────────────────────────────

export const access = createIam({
  actions: ['create', 'read', 'update', 'delete'] as const,
  resources: ['post', 'user'] as const,
  scopes: ['org-1', 'org-2'] as const,
})

const _hi = access.defineRole('viewer')

export type AppAction = (typeof access.actions)[number]
export type AppResource = (typeof access.resources)[number]

// ── Roles ───────────────────────────────────────────────────────

export const viewer = access.defineRole('viewer').name('Viewer').grant('read', 'post').build()

export const editor = access
  .defineRole('editor')
  .name('Editor')
  .inherits('viewer')
  .grant('create', 'post')
  .grant('update', 'post')
  .build()

export const admin = access
  .defineRole('admin')
  .name('Admin')
  .inherits('editor')
  .grant('delete', 'post')
  .grant('create', 'user')
  .grant('read', 'user')
  .grant('update', 'user')
  .grant('delete', 'user')
  .build()

export const allRoles = [viewer, editor, admin]

// ── Adapter ─────────────────────────────────────────────────────

// `dialect: 'sqlite'` and `json: 'string'` say what the database is: SQLite, with the JSON columns stored as text.
// Without them the adapter writes as it would to Postgres, so saveRole and savePolicy throw and deleteRole stops half
// way.
const adapter = new IamDrizzleAdapter<AppAction, AppResource, string, never, typeof db, 'sqlite'>({
  db,
  dialect: 'sqlite',
  json: 'string',
  tables: {
    policies: iamPolicies,
    roles: iamRoles,
    assignments: iamAssignments,
    attrs: iamSubjectAttrs,
  },
  ops: { and, eq, isNull, or },
})

// ── Engine ──────────────────────────────────────────────────────

// SECURITY: no cache. BlogDuck's roles change from processes other than the API: the seed, a migration, an admin
// script. Their `engine.admin` and `engine.cache` calls clear only their own engine, so with a cache the API would
// keep honouring a revoked role until the entry lapsed. Reading SQLite on each check costs little here. An app that
// caches must change roles through the serving process, or wire an invalidator so every engine hears of the change.
export const engine = access.createEngine({
  adapter,
  cacheTTL: 0,
})

// ── Permission checks for the frontend ──────────────────────────

export const CHECKS = access.checks([
  { action: 'create', resource: 'post' },
  { action: 'read', resource: 'post' },
  { action: 'update', resource: 'post' },
  { action: 'delete', resource: 'post' },
  { action: 'read', resource: 'user' },
  { action: 'delete', resource: 'user' },
])
