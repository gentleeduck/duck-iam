import { sql } from 'drizzle-orm'
import {
  check,
  customType,
  foreignKey,
  index,
  integer,
  jsonb,
  pgEnum,
  pgTable,
  primaryKey,
  text,
  timestamp,
  unique,
} from 'drizzle-orm/pg-core'
import { throwIamError } from '../../../core/errors'
import type { AccessControl, IamPrimitives } from '../../../core/types'
import { iamUuidV7 as uuidv7 } from '../uuid-v7'

/**
 * PostgreSQL schema for the drizzle adapter; run `drizzle-kit generate` against it to emit migrations.
 * `created_by`/`updated_by` come from the caller's actor (NULL when none). Deletes are hard deletes.
 * Constraint prefixes: pk_ fk_ uq_ idx_ ch_.
 */

/** Mirrors {@link AccessControl.CombiningAlgorithm}; `satisfies` catches drift at compile time. */
export const combineAlgorithm = pgEnum('iam_combine_algorithm', [
  'deny-overrides',
  'allow-overrides',
  'first-match',
  'highest-priority',
] as const satisfies readonly AccessControl.CombiningAlgorithm[])

/**
 * The `created_by`/`updated_by`/`created_at`/`updated_at` columns every table carries.
 * A factory, not a shared object: drizzle's column builders mutate in place when a table builds them
 * (e.g. caching a table-derived unique name), so the same builder instance can't back two tables.
 */
function auditColumns() {
  return {
    createdBy: text('created_by'),
    updatedBy: text('updated_by'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true })
      .notNull()
      .defaultNow()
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

/** Stored ABAC policies. `rules`/`targets` are `jsonb`. */
export const iamPolicies = pgTable(
  'iam_policies',
  {
    ...identityColumns(),
    version: integer('version').notNull().default(1),
    algorithm: combineAlgorithm('algorithm').notNull().default('deny-overrides'),
    rules: jsonb('rules').$type<AccessControl.IRule[]>().notNull(),
    targets: jsonb('targets').$type<NonNullable<AccessControl.IPolicy['targets']>>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_policies', columns: [t.id] }),
    // NOTE: no unique index on `name`: policies resolve by `id`, and every adapter must accept a duplicate name.
    // Containment search over rules, e.g. `rules @> '[{"actions":["read"]}]'`.
    index('idx_iam_policies_rules_gin').using('gin', t.rules),
    check('ch_iam_policies_name_not_blank', sql`${t.name} ~ '[^[:space:]]'`),
    check('ch_iam_policies_version_positive', sql`${t.version} >= 1`),
  ],
)

/** Stored RBAC roles. `permissions`/`metadata`/`inherits` are `jsonb`. */
export const iamRoles = pgTable(
  'iam_roles',
  {
    ...identityColumns(),
    permissions: jsonb('permissions').$type<AccessControl.IPermission[]>().notNull(),
    inherits: jsonb('inherits').$type<string[]>().notNull().default(sql`'[]'::jsonb`),
    scope: text('scope'),
    metadata: jsonb('metadata').$type<IamPrimitives.Attributes>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_roles', columns: [t.id] }),
    // NOTE: no unique index on (name, scope), for the same reason as `iam_policies`.
    index('idx_iam_roles_scope').on(t.scope).where(sql`${t.scope} IS NOT NULL`),
    // Containment search over permissions, e.g. `permissions @> '[{"resource":"post"}]'`.
    index('idx_iam_roles_permissions_gin').using('gin', t.permissions),
    check('ch_iam_roles_name_not_blank', sql`${t.name} ~ '[^[:space:]]'`),
    check('ch_iam_roles_scope_not_blank', sql`${t.scope} IS NULL OR ${t.scope} ~ '[^[:space:]]'`),
  ],
)

/** `HH:MM:SS` and up to six digits of a second, as Postgres prints the time of a `timestamptz` in every DateStyle. */
const TIME = String.raw`(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?`

/** An offset as Postgres prints one: `+08`, `-03:30`, `+08:05:43`, or `+0545` as a zone's own abbreviation. */
const OFFSET = String.raw`[+-]\d{2}(?::?\d{2}(?::?\d{2})?)?`

/** DateStyle `ISO`, the default: `2027-01-05 00:00:00.123+00`, then ` BC` before year 1. */
const ISO_TEXT = new RegExp(String.raw`^(\d{4,})-(\d{2})-(\d{2}) ${TIME}(${OFFSET})( BC)?$`)

/** DateStyle `German`, always day first: `05.01.2027 00:00:00 UTC`. */
const GERMAN_TEXT = new RegExp(String.raw`^(\d{2})\.(\d{2})\.(\d{4,}) ${TIME} ?(UTC|GMT|${OFFSET})( BC)?$`)

/** DateStyle `Postgres`, `Tue 05 Jan 00:00:00 2027 UTC` under DMY and `Tue Jan 05 ...` under MDY. */
const POSTGRES_TEXT = new RegExp(
  String.raw`^[A-Z][a-z]{2} (?:(\d{2}) ([A-Z][a-z]{2})|([A-Z][a-z]{2}) (\d{2})) ${TIME} (\d{4,}) (UTC|GMT|${OFFSET})( BC)?$`,
)

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

/** Milliseconds east of UTC that `zone` names: `UTC` and `GMT` are none, an offset is its own. */
function offsetMs(zone: string): number {
  if (zone === 'UTC' || zone === 'GMT') return 0
  const digits = zone.slice(1).replaceAll(':', '')
  const seconds =
    Number(digits.slice(0, 2)) * 3600 + Number(digits.slice(2, 4) || 0) * 60 + Number(digits.slice(4, 6) || 0)
  return (zone.startsWith('-') ? -seconds : seconds) * 1000
}

/**
 * Epoch ms of a calendar date and time at `zone`, or `undefined` for one that does not exist, such as February 30.
 * NOTE: `setUTCFullYear`, not `Date.UTC`, which reads a year from 0 to 99 as one from 1900 to 1999.
 */
function instantAt(
  fields: readonly [year: string, month: number, day: string, hour: string, minute: string, second: string],
  fraction: string | undefined,
  zone: string,
  bc: string | undefined,
): number | undefined {
  const [yearText, month, dayText, hourText, minuteText, secondText] = fields
  const year = bc === undefined ? Number(yearText) : 1 - Number(yearText)
  const day = Number(dayText)
  const hour = Number(hourText)
  const minute = Number(minuteText)
  const second = Number(secondText)
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return undefined
  const at = new Date(0)
  at.setUTCFullYear(year, month - 1, day)
  if (at.getUTCFullYear() !== year || at.getUTCMonth() !== month - 1 || at.getUTCDate() !== day) return undefined
  // The milliseconds of the fraction, as node-postgres keeps them: `.12` is 120, `.123456` is 123.
  at.setUTCHours(hour, minute, second, Number((fraction ?? '').padEnd(3, '0').slice(0, 3)))
  return at.getTime() - offsetMs(zone)
}

/**
 * Epoch ms of the one instant a `timestamptz` text names, or `undefined` for text that does not name one.
 * SECURITY: `new Date` read DateStyle `German`, and `SQL` under DMY, with the day and the month swapped, a China or
 * Taiwan `CST` as US Central, 14 hours late, and a year from 1 to 99 as one from 1900 to 2099, so a grant that had
 * ended read as live. Every field is read here instead. `SQL` style is refused: under DMY it prints the 5th of January
 * as it prints the 1st of May under MDY. So is a zone named by any abbreviation but UTC and GMT, since one such as
 * `CST` names several zones.
 */
function instantOfText(text: string): number | undefined {
  const iso = ISO_TEXT.exec(text)
  if (iso !== null) {
    const [, year = '', month = '', day = '', h = '', min = '', sec = '', fraction, zone = '', bc] = iso
    return instantAt([year, Number(month), day, h, min, sec], fraction, zone, bc)
  }
  const german = GERMAN_TEXT.exec(text)
  if (german !== null) {
    const [, day = '', month = '', year = '', h = '', min = '', sec = '', fraction, zone = '', bc] = german
    return instantAt([year, Number(month), day, h, min, sec], fraction, zone, bc)
  }
  const postgres = POSTGRES_TEXT.exec(text)
  if (postgres === null) return undefined
  const [, dmyDay, dmyMonth, mdyMonth, mdyDay, h = '', min = '', sec = '', fraction, year = '', zone = '', bc] =
    postgres
  const month = MONTHS.indexOf(dmyMonth ?? mdyMonth ?? '') + 1
  return instantAt([year, month, dmyDay ?? mdyDay ?? '', h, min, sec], fraction, zone, bc)
}

/**
 * A grant bound as the driver hands it over: a `Date` (bun-sql), `Infinity` or `-Infinity` (bun-sql, for `infinity`),
 * or the text the session prints (node-postgres and postgres.js, which drizzle gives the raw text).
 * SECURITY: anything else throws `IAM_DRIZZLE_TIMESTAMP_UNREADABLE`, so the read fails and the check is denied. As an
 * Invalid Date the bound made its grant inactive, which takes a ban away as well as an allow.
 */
function readTimestamptz(value: unknown): Date | number {
  if (value instanceof Date || value === Number.POSITIVE_INFINITY || value === Number.NEGATIVE_INFINITY) return value
  if (value === 'infinity') return Number.POSITIVE_INFINITY
  if (value === '-infinity') return Number.NEGATIVE_INFINITY
  const at = typeof value === 'string' ? instantOfText(value) : undefined
  if (at !== undefined) return new Date(at)
  const got = typeof value === 'string' ? JSON.stringify(value.slice(0, 64)) : typeof value
  return throwIamError('IAM_DRIZZLE_TIMESTAMP_UNREADABLE', { got })
}

/**
 * `timestamptz` that maps Postgres `infinity`/`-infinity` to `Infinity`/`-Infinity`; same SQL type, so no migration.
 * INFO: drizzle's `timestamp()` yields `new Date('infinity')`, an Invalid Date the adapter reads as an inactive bound.
 */
const timestamptzWithInfinity = customType<{
  data: Date | number
  driverData: string
}>({
  dataType() {
    return 'timestamp with time zone'
  },
  fromDriver(value: string): Date | number {
    return readTimestamptz(value)
  },
  toDriver(value: Date | number): string {
    if (value === Number.POSITIVE_INFINITY) return 'infinity'
    if (value === Number.NEGATIVE_INFINITY) return '-infinity'
    if (value instanceof Date) return value.toISOString()
    return new Date(value).toISOString()
  },
})

/** Subject-to-role assignments. NULL `scope` is a global grant; NULL `starts_at`/`expires_at` is unbounded that way. */
export const iamAssignments = pgTable(
  'iam_assignments',
  {
    id: text('id')
      .notNull()
      .$defaultFn(() => uuidv7()),
    subjectId: text('subject_id').notNull(),
    roleId: text('role_id').notNull(),
    scope: text('scope'),
    startsAt: timestamptzWithInfinity('starts_at'),
    expiresAt: timestamptzWithInfinity('expires_at'),
    attributes: jsonb('attributes').$type<IamPrimitives.Attributes>(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_assignments', columns: [t.id] }),
    foreignKey({
      name: 'fk_iam_assignments_role',
      columns: [t.roleId],
      foreignColumns: [iamRoles.id],
    }).onDelete('cascade'),
    unique('uq_iam_assignments_subject_role_scope').on(t.subjectId, t.roleId, t.scope).nullsNotDistinct(),
    index('idx_iam_assignments_subject').on(t.subjectId),
    index('idx_iam_assignments_role').on(t.roleId),
    index('idx_iam_assignments_subject_scope').on(t.subjectId, t.scope).where(sql`${t.scope} IS NOT NULL`),
    index('idx_iam_assignments_expires_at').on(t.expiresAt).where(sql`${t.expiresAt} IS NOT NULL`),
    check('ch_iam_assignments_subject_not_blank', sql`${t.subjectId} ~ '[^[:space:]]'`),
    check('ch_iam_assignments_scope_not_blank', sql`${t.scope} IS NULL OR ${t.scope} ~ '[^[:space:]]'`),
    check(
      'ch_iam_assignments_starts_before_expires',
      sql`${t.startsAt} IS NULL OR ${t.expiresAt} IS NULL OR ${t.startsAt} < ${t.expiresAt}`,
    ),
  ],
)

/** Per-subject attribute bags, one row per subject. `data` is `jsonb`. */
export const iamSubjectAttrs = pgTable(
  'iam_subject_attrs',
  {
    subjectId: text('subject_id').notNull(),
    data: jsonb('data').$type<IamPrimitives.Attributes>().notNull(),
    ...auditColumns(),
  },
  (t) => [
    primaryKey({ name: 'pk_iam_subject_attrs', columns: [t.subjectId] }),
    check('ch_iam_subject_attrs_subject_not_blank', sql`${t.subjectId} ~ '[^[:space:]]'`),
  ],
)
