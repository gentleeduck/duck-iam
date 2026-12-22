import { sql } from 'drizzle-orm'
import { check, foreignKey, index, integer, primaryKey, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core'
import type { AccessControl } from '../../../core/types'
import { iamUuidV7 as uuidv7 } from '../uuid-v7'

/**
 * SQLite schema for the drizzle adapter. Payload columns are TEXT, so the adapter must use `json: 'string'`.
 * NULL-scope rows are de-duplicated by a `COALESCE(scope, '')` expression unique index.
 */

/** Mirrors {@link AccessControl.CombiningAlgorithm}. */
export const IAM_COMBINE_ALGORITHMS = [
  'deny-overrides',
  'allow-overrides',
  'first-match',
  'highest-priority',
] as const satisfies readonly AccessControl.CombiningAlgorithm[]

/** Per-row epoch-millisecond timestamp. */
const nowMs = sql`(unixepoch() * 1000)`

/**
 * The `created_by`/`updated_by`/`created_at`/`updated_at` columns every table carries.
 * A factory, not a shared object: drizzle's column builders mutate in place when a table builds them
 * (e.g. caching a table-derived unique name), so the same builder instance can't back two tables.
 */
function auditColumns() {
  return {
    createdBy: text('created_by'),
    updatedBy: text('updated_by'),
    createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull().default(nowMs),
    updatedAt: integer('updated_at', { mode: 'timestamp_ms' })
      .notNull()
      .default(nowMs)
      .$onUpdate(() => new Date()),
  }
}

/** The `id`/`name`/`description` columns both `iam_policies` and `iam_roles` carry; a factory for the same reason as {@link auditColumns}. */
function identityColumns() {
  return {
    id: text('id').notNull(),
    name: text('name').notNull(),
    description: text('description'),
  }
}

/** Stored ABAC policies. JSON payloads are TEXT and parsed by the adapter. */
export const iamPolicies = sqliteTable(
  'iam_policies',
  {
    ...identityColumns(),
    version: integer('version').notNull().default(1),
    algorithm: text('algorithm').$type<AccessControl.CombiningAlgorithm>().notNull().default('deny-overrides'),
    rules: text('rules').$type<string>().notNull(),
    targets: text('targets').$type<string>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_policies', columns: [t.id] }),
    // NOTE: no unique index on `name`: policies resolve by `id`, and every adapter must accept a duplicate name.
    check(
      'ch_iam_policies_algorithm_valid',
      sql`${t.algorithm} IN ('deny-overrides','allow-overrides','first-match','highest-priority')`,
    ),
    check(
      'ch_iam_policies_name_not_blank',
      sql`trim(${t.name}, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''`,
    ),
    check('ch_iam_policies_version_positive', sql`${t.version} >= 1`),
  ],
)

/** Stored RBAC roles. `inherits` is JSON TEXT defaulting to `'[]'`. */
export const iamRoles = sqliteTable(
  'iam_roles',
  {
    ...identityColumns(),
    permissions: text('permissions').$type<string>().notNull(),
    inherits: text('inherits').$type<string>().notNull().default('[]'),
    scope: text('scope'),
    metadata: text('metadata').$type<string>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_roles', columns: [t.id] }),
    // NOTE: no unique index on (name, scope), for the same reason as `iam_policies`.
    index('idx_iam_roles_scope').on(t.scope).where(sql`${t.scope} IS NOT NULL`),
    check(
      'ch_iam_roles_name_not_blank',
      sql`trim(${t.name}, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''`,
    ),
    check(
      'ch_iam_roles_scope_not_blank',
      sql`${t.scope} IS NULL OR trim(${t.scope}, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''`,
    ),
  ],
)

/** Subject-to-role assignments. NULL `scope` is a global grant; NULL `starts_at`/`expires_at` is unbounded that way. */
export const iamAssignments = sqliteTable(
  'iam_assignments',
  {
    id: text('id')
      .notNull()
      .$defaultFn(() => uuidv7()),
    subjectId: text('subject_id').notNull(),
    roleId: text('role_id').notNull(),
    scope: text('scope'),
    startsAt: integer('starts_at', { mode: 'timestamp_ms' }),
    expiresAt: integer('expires_at', { mode: 'timestamp_ms' }),
    attributes: text('attributes').$type<string>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_assignments', columns: [t.id] }),
    foreignKey({
      name: 'fk_iam_assignments_role',
      columns: [t.roleId],
      foreignColumns: [iamRoles.id],
    }).onDelete('cascade'),
    // Two partial indexes rather than one over `coalesce(scope, '')`: drizzle-kit splits any comma-bearing
    // expression in `.on()` into separate index columns, which emits invalid DDL. Together these say what
    // `nullsNotDistinct()` says on pg - a subject holds a role at most once per scope, global scope included.
    uniqueIndex('uq_iam_assignments_subject_role_scope')
      .on(t.subjectId, t.roleId, t.scope)
      .where(sql`${t.scope} IS NOT NULL`),
    uniqueIndex('uq_iam_assignments_subject_role_global').on(t.subjectId, t.roleId).where(sql`${t.scope} IS NULL`),
    index('idx_iam_assignments_subject').on(t.subjectId),
    index('idx_iam_assignments_role').on(t.roleId),
    index('idx_iam_assignments_subject_scope').on(t.subjectId, t.scope).where(sql`${t.scope} IS NOT NULL`),
    index('idx_iam_assignments_expires_at').on(t.expiresAt).where(sql`${t.expiresAt} IS NOT NULL`),
    check(
      'ch_iam_assignments_subject_not_blank',
      sql`trim(${t.subjectId}, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''`,
    ),
    check(
      'ch_iam_assignments_scope_not_blank',
      sql`${t.scope} IS NULL OR trim(${t.scope}, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''`,
    ),
    check(
      'ch_iam_assignments_starts_before_expires',
      sql`${t.startsAt} IS NULL OR ${t.expiresAt} IS NULL OR ${t.startsAt} < ${t.expiresAt}`,
    ),
  ],
)

/** Per-subject attribute bags, one row per subject. JSON TEXT under `data`. */
export const iamSubjectAttrs = sqliteTable(
  'iam_subject_attrs',
  {
    subjectId: text('subject_id').notNull(),
    data: text('data').$type<string>().notNull(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_subject_attrs', columns: [t.subjectId] }),
    check(
      'ch_iam_subject_attrs_subject_not_blank',
      sql`trim(${t.subjectId}, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''`,
    ),
  ],
)
