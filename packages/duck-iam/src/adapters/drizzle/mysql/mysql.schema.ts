import { sql } from 'drizzle-orm'
import {
  check,
  customType,
  datetime,
  foreignKey,
  index,
  int,
  json,
  mysqlEnum,
  mysqlTable,
  primaryKey,
  uniqueIndex,
  varchar,
} from 'drizzle-orm/mysql-core'
import type { AccessControl, IamPrimitives } from '../../../core/types'
import { iamUuidV7 as uuidv7 } from '../uuid-v7'

/**
 * MySQL schema for the drizzle adapter. INFO: CHECK constraints are enforced from MySQL 8.0.16 and ignored below that;
 * the id and scope columns need 8.0.17 for their collation.
 * No partial indexes, so NULL-scope rows are de-duplicated by a `COALESCE(scope, '')` functional unique index.
 */

/** Mirrors {@link AccessControl.CombiningAlgorithm}. */
const IAM_COMBINE_ALGORITHMS = [
  'deny-overrides',
  'allow-overrides',
  'first-match',
  'highest-priority',
] as const satisfies readonly AccessControl.CombiningAlgorithm[]

/**
 * Per-row current time in UTC with millisecond precision, an expression default (MySQL 8.0.13+).
 * NOTE: drizzle writes and reads a `datetime` as UTC. `CURRENT_TIMESTAMP(3)` is the session's local time, so on a host
 * not on UTC a row's `created_at` was off by the zone, while the `updated_at` drizzle sets was not.
 */
const nowMs = sql`(UTC_TIMESTAMP(3))`

/**
 * A `varchar(191)` compared byte for byte, for every column that holds an id or a scope.
 * SECURITY: MySQL 8's default collation, `utf8mb4_0900_ai_ci`, folds case and accents, so `ALICE` read and overwrote
 * the rows of `alice`. `utf8mb4_0900_bin` (8.0.17+) is also NO PAD: `utf8mb4_bin` would take `alice ` for `alice`.
 * INFO: a custom type because drizzle's `varchar` takes no collation.
 */
const exactId = customType<{ data: string; driverData: string }>({
  dataType: () => 'varchar(191) character set utf8mb4 collate utf8mb4_0900_bin',
})

/**
 * The `created_by`/`updated_by`/`created_at`/`updated_at` columns every table carries.
 * A factory, not a shared object: drizzle's column builders mutate in place when a table builds them
 * (e.g. caching a table-derived unique name), so the same builder instance can't back two tables.
 */
function auditColumns() {
  return {
    createdBy: varchar('created_by', { length: 191 }),
    updatedBy: varchar('updated_by', { length: 191 }),
    createdAt: datetime('created_at', { fsp: 3 }).notNull().default(nowMs),
    updatedAt: datetime('updated_at', { fsp: 3 })
      .notNull()
      .default(nowMs)
      .$onUpdate(() => new Date()),
  }
}

/** The `id`/`name`/`description` columns both `iam_policies` and `iam_roles` carry; a factory for the same reason as {@link auditColumns}. */
function identityColumns() {
  return {
    id: exactId('id').notNull(),
    name: varchar('name', { length: 191 }).notNull(),
    description: varchar('description', { length: 1024 }),
  }
}

/** Stored ABAC policies. */
export const iamPolicies = mysqlTable(
  'iam_policies',
  {
    ...identityColumns(),
    version: int('version').notNull().default(1),
    algorithm: mysqlEnum('algorithm', IAM_COMBINE_ALGORITHMS).notNull().default('deny-overrides'),
    rules: json('rules').$type<AccessControl.IRule[]>().notNull(),
    targets: json('targets').$type<NonNullable<AccessControl.IPolicy['targets']>>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_policies', columns: [t.id] }),
    // NOTE: no unique index on `name`: policies resolve by `id`, and every adapter must accept a duplicate name.
    check('ch_iam_policies_name_not_blank', sql`${t.name} REGEXP '[^[:space:]]'`),
    check('ch_iam_policies_version_positive', sql`${t.version} >= 1`),
  ],
)

/** Stored RBAC roles. `inherits` is a JSON array of parent role IDs. */
export const iamRoles = mysqlTable(
  'iam_roles',
  {
    ...identityColumns(),
    permissions: json('permissions').$type<AccessControl.IPermission[]>().notNull(),
    // INFO: an expression default is the only form MySQL accepts on a JSON column (8.0.13+).
    inherits: json('inherits').$type<string[]>().notNull().default(sql`('[]')`),
    scope: exactId('scope'),
    metadata: json('metadata').$type<IamPrimitives.Attributes>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_roles', columns: [t.id] }),
    // NOTE: no unique index on (name, scope), for the same reason as `iam_policies`.
    index('idx_iam_roles_scope').on(t.scope),
    check('ch_iam_roles_name_not_blank', sql`${t.name} REGEXP '[^[:space:]]'`),
    check('ch_iam_roles_scope_not_blank', sql`${t.scope} IS NULL OR ${t.scope} REGEXP '[^[:space:]]'`),
  ],
)

/** Subject-to-role assignments. NULL `scope` is a global grant; NULL `starts_at`/`expires_at` is unbounded that way. */
export const iamAssignments = mysqlTable(
  'iam_assignments',
  {
    id: exactId('id')
      .notNull()
      .$defaultFn(() => uuidv7()),
    subjectId: exactId('subject_id').notNull(),
    roleId: exactId('role_id').notNull(),
    scope: exactId('scope'),
    startsAt: datetime('starts_at', { fsp: 3 }),
    expiresAt: datetime('expires_at', { fsp: 3 }),
    attributes: json('attributes').$type<IamPrimitives.Attributes>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_assignments', columns: [t.id] }),
    foreignKey({
      name: 'fk_iam_assignments_role',
      columns: [t.roleId],
      foreignColumns: [iamRoles.id],
    }).onDelete('cascade'),
    // NOTE: the expression is given in two pieces, split at its comma. drizzle-kit 0.31 writes a MySQL unique index
    // as a constraint and splits its parts at every comma, so one piece came out quoted as two column names, which
    // MySQL refuses (ERROR 1064). Split here, the pieces are written as they are and joined at that comma again,
    // into `(coalesce(scope, ''))`: one key part, the index 6.0.0 meant. drizzle-kit compares an index by its parts
    // joined at commas, so a migration generated over a 6.0.0 snapshot leaves this index alone.
    uniqueIndex('uq_iam_assignments_subject_role_scope').on(
      t.subjectId,
      t.roleId,
      sql`(coalesce(${t.scope}`,
      sql` ''))`,
    ),
    index('idx_iam_assignments_subject').on(t.subjectId),
    index('idx_iam_assignments_role').on(t.roleId),
    // INFO: MySQL has no partial indexes, so this and the expiry index are unfiltered (pg/sqlite filter `IS NOT NULL`).
    index('idx_iam_assignments_subject_scope').on(t.subjectId, t.scope),
    index('idx_iam_assignments_expires_at').on(t.expiresAt),
    check('ch_iam_assignments_subject_not_blank', sql`${t.subjectId} REGEXP '[^[:space:]]'`),
    check('ch_iam_assignments_scope_not_blank', sql`${t.scope} IS NULL OR ${t.scope} REGEXP '[^[:space:]]'`),
    check(
      'ch_iam_assignments_starts_before_expires',
      sql`${t.startsAt} IS NULL OR ${t.expiresAt} IS NULL OR ${t.startsAt} < ${t.expiresAt}`,
    ),
  ],
)

/** Per-subject attribute bags, one row per subject. */
export const iamSubjectAttrs = mysqlTable(
  'iam_subject_attrs',
  {
    subjectId: exactId('subject_id').notNull(),
    data: json('data').$type<IamPrimitives.Attributes>().notNull(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_subject_attrs', columns: [t.subjectId] }),
    check('ch_iam_subject_attrs_subject_not_blank', sql`${t.subjectId} REGEXP '[^[:space:]]'`),
  ],
)
