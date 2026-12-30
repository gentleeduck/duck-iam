import { type BinaryOperator, getTableName, type SQL, type SQLWrapper, sql } from 'drizzle-orm'
import type { MySqlTableWithColumns } from 'drizzle-orm/mysql-core/table'
import type { PgTableWithColumns } from 'drizzle-orm/pg-core/table'
import type { SQLiteTableWithColumns } from 'drizzle-orm/sqlite-core/table'
import { creditWrites } from '../../core/batch'
import type { IamConfig } from '../../core/config'
import { type IamKnownOptions, type IamOptionsProblem, iamReadOptions } from '../../core/config/read-options'
import { fail, throwIamError } from '../../core/errors'
import { toError, toErrorMessage } from '../../core/errors/normalize'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../../core/types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../../core/validate'
import { iamAssertValidAssignWindow } from '../../shared/assign-options'
import { IAM_NOT_ATOMIC_CONSTRAINT, iamSubjectWithManyRoles } from '../../shared/assignment-entries'
import { iamAssertRoleExists, iamIsForeignKeyViolation, iamUnknownRoleError } from '../../shared/assignment-target'
import { iamAssertAttributesParam, iamNarrowAttributes, iamRepairableAttributes } from '../../shared/attributes'
import {
  type IamHeldGrant,
  iamIsExactId,
  iamIsSameStoredId,
  iamRefuseOtherSpelling,
  iamRevokeReach,
} from '../../shared/exact-id'
import { type IamRowReportKind, iamRowErrorReporter } from '../../shared/row-error-reporter'
import {
  iamDuplicateJsonKey,
  iamDuplicateKeyReport,
  iamOmitNullishField,
  iamRoleWithoutInherit,
  iamSavablePolicyCopy,
  iamSavableRoleCopy,
  iamUnreadablePolicy,
  iamUnreadableRole,
} from '../../shared/rows'
import { iamAssertAssignableScope } from '../../shared/scope'
import {
  iamAssertAttributeNumbersKept,
  iamAssertJsonNumbersKept,
  iamAssertMysqlJsonDepth,
  iamAssertPgGrantKeyFits,
  iamAssertPgKeyFits,
} from '../../shared/store-limits'
import { iamAsRoleLiteral, iamAsScopeLiteral } from '../../shared/tenant-literals'
import { asKeptAsUtf8, assertWellFormedId, isWellFormedText } from '../../shared/well-formed'
import type { Mysql } from './mysql/mysql.types'
import type { Pg } from './pg/pg.types'
import type { Sqlite } from './sqlite/sqlite.types'
import { HALF_IN_HEX_GLOB, readBackFromHex, readBackFromWtf8, writtenFromHex, wtf8HexOf } from './wtf8'

/** IamDrizzle adapter integration types. Type-only namespace - zero bundle cost. */
export namespace IamDrizzle {
  type TTable<TType extends 'pg' | 'mysql' | 'sqlite'> = TType extends 'pg'
    ? PgTableWithColumns<any>
    : TType extends 'mysql'
      ? MySqlTableWithColumns<any>
      : SQLiteTableWithColumns<any>

  export interface IConfig<TDb extends AnyDrizzleDb, TType extends 'pg' | 'mysql' | 'sqlite'> {
    /**
     * SQL dialect of `db`; defaults to `'pg'`.
     * INFO: MySQL has no `ON CONFLICT` (it has `onDuplicateKeyUpdate()`/`ignore()`), so upserts branch on this. On
     * `'mysql'` the adapter also compares the ids of the rows it reads, since MySQL's default collations fold case.
     */
    dialect?: TType
    /**
     * Drizzle database, or a transaction handle with the same builders.
     * SECURITY: on drizzle's `withReplicas` every write, and each read it depends on, goes to `$primary`, so a write
     * never merges onto or skips a row the replica has yet to see. Checks read the replica, as drizzle routes them,
     * and the engine caches that answer for `cacheTTL`: a revoke still allows until the replica has it and the cache
     * entry ends. Give the adapter the primary where that lag is not acceptable.
     */
    db: TDb
    /** The four tables the adapter reads and writes. */
    tables: {
      [key in 'policies' | 'roles' | 'assignments' | 'attrs']: TTable<TType>
    }
    /** Drizzle operators for building WHERE clauses. */
    ops: {
      /**
       * drizzle-orm's own `eq`.
       * NOTE: typed as `BinaryOperator`; widening the params to `unknown` makes the real `eq` unassignable.
       */
      eq: BinaryOperator
      and: (...conditions: (SQLWrapper | undefined)[]) => SQL<unknown> | undefined
      /**
       * drizzle-orm's `isNull`. Every `updateAssignmentScope` needs it, scoped or not, and throws
       * `IAM_ENGINE_INVALID_CONFIG` without it; a batch grant refused after its insert needs it to delete an unscoped
       * grant of a table without an `id`.
       */
      isNull?: (col: SQLWrapper) => SQL
      /** drizzle-orm's `or`. Without it `revokeRoleMany` issues one `DELETE` per row instead of one statement. */
      or?: (...conditions: (SQLWrapper | undefined)[]) => SQL<unknown> | undefined
    }
    /**
     * JSON encoding: `'native'` (default) writes objects for Postgres `jsonb` / MySQL `json`; `'string'` stringifies
     * for SQLite or text columns. Reads accept both, so switching is migration-safe.
     * On Postgres in `'native'` mode a `jsonb` or `json` column is written as its JSON text cast to the column's type, so
     * every driver stores an object: drizzle's bun-sql driver stored a jsonb string, which a GIN containment search
     * does not find. A subject's bag on a `jsonb` column is merged in the upsert itself.
     */
    json?: 'native' | 'string'
    /**
     * Called when a stored row fails to parse or validate; wire it to alerting.
     * SECURITY: a bad policy or role row then throws, so the engine denies. Only a grant's own `attributes` are left
     * out, and the grant stays.
     */
    onPolicyError?: IamAdapter.RowErrorHandler<'drizzle'>
  }

  /** Row shapes returned by IamDrizzle queries. */
  export type PolicyRow = Pg.PolicyRow | Mysql.PolicyRow | Sqlite.PolicyRow
  /** Database row shape for the roles table. */
  export type RoleRow = Pg.RoleRow | Mysql.RoleRow | Sqlite.RoleRow

  /** Database row shape for the role-to-subject assignments table. */
  export type AssignmentRow = Pg.AssignmentRow | Mysql.AssignmentRow | Sqlite.AssignmentRow

  /** Database row shape for the subject attributes table. */
  export type AttrRow = Pg.AttrRow | Mysql.AttrRow | Sqlite.AttrRow

  export type DrizzleTable = PgTableWithColumns<any> | MySqlTableWithColumns<any> | SQLiteTableWithColumns<any>

  /**
   * Structural db shape every supported Drizzle instance satisfies.
   * NOTE: not a union, which would make `db.select()` uncallable ("incompatible signatures").
   */
  export interface AnyDrizzleDb {
    select(...args: any[]): any
    insert(table: any): any
    update(table: any): any
    delete(table: any): any
  }
}

/** How many times the inherits rewrite writes one role row back before it gives up on a row that keeps changing. */
const REWRITE_TRIES = 5

/** A role row as the inherits rewrite reads it: with the text its `inherits` column held, from the same statement. */
interface IRoleRead {
  row: IamDrizzle.RoleRow
  text: unknown
}

/** Whether two values a driver returned for the `inherits` text are the same text, or the same bytes for a `blob`. */
function isSameText(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (!(a instanceof Uint8Array && b instanceof Uint8Array) || a.length !== b.length) return false
  return a.every((byte, i) => byte === b[i])
}

/**
 * Optional `ops` this process has already warned about.
 * NOTE: module-level because `withClient` re-creates the adapter per transaction; per-instance would warn on each one.
 */
const warnedMissingOps = new Set<'isNull' | 'or'>()
// NOTE: not exported; `entrypoint-naming.test.ts` limits this entrypoint's exports. Tests use `vi.resetModules()`.

/**
 * Provenance columns for an upsert: `createdBy` on insert, `updatedBy` on update.
 * Empty when no actor is named, so a table without the columns is untouched.
 */
function provenance(actor: string | undefined): {
  insert: Record<string, string>
  update: Record<string, string>
} {
  if (actor === undefined) return { insert: {}, update: {} }
  return { insert: { createdBy: actor }, update: { updatedBy: actor } }
}

/**
 * Warns once per process for each optional op left out: without `isNull` no grant is moved, without `or` a batch
 * revoke is slower.
 * INFO: neither can be derived - `eq(col, null)` is not `IS NULL` in SQL, and `or` cannot be built from `eq`/`and`.
 */
function warnMissingOps(ops: { isNull?: unknown; or?: unknown }): void {
  const missing: string[] = []
  if (typeof ops.isNull !== 'function' && !warnedMissingOps.has('isNull')) {
    warnedMissingOps.add('isNull')
    missing.push(
      '`isNull` - updateAssignmentScope() throws, since it cannot tell an unscoped (NULL) grant from a scoped one',
    )
  }
  if (typeof ops.or !== 'function' && !warnedMissingOps.has('or')) {
    warnedMissingOps.add('or')
    missing.push('`or` - revokeRoleMany() issues one DELETE per row instead of one statement')
  }
  if (missing.length === 0) return
  try {
    console.warn(
      `[@gentleduck/iam:drizzle] running on a degraded path; ops is missing ${missing.join('; ')}. ` +
        'Pass them through from drizzle-orm: `ops: { eq, and, isNull, or }`.',
    )
  } catch {
    /* a closed stdout must not break adapter construction */
  }
}

/**
 * Epoch ms for an optional timestamp: `null` when absent, `NaN` when unparseable, `Infinity`/`-Infinity` kept as is.
 * INFO: Postgres `infinity` arrives as a JS number and `new Date(Infinity)` is invalid; as numbers the bounds compare.
 */
function epochMs(value: Date | string | number | null | undefined): number | null {
  if (value === null || value === undefined) return null
  if (typeof value === 'number' && !Number.isFinite(value)) return value
  return value instanceof Date ? value.getTime() : new Date(value).getTime()
}

/**
 * {@link epochMs} for a bound a decision rests on: an unreadable one throws `IAM_DRIZZLE_TIMESTAMP_UNREADABLE`.
 * SECURITY: as `NaN` the row read as inactive, which lifts a ban as well as an allow, and for good. A hand-written
 * forever does it: `'infinity'` or INT64 max in a SQLite `integer` column, a zone-less text a `datetime` column of your
 * own cannot place, or a MySQL zero date. Refused, the read fails and the check is denied, on every dialect.
 */
function boundMs(value: Date | string | number | null | undefined): number | null {
  const ms = epochMs(value)
  if (ms !== null && Number.isNaN(ms)) {
    const got = typeof value === 'string' ? JSON.stringify(value.slice(0, 64)) : typeof value
    throwIamError('IAM_DRIZZLE_TIMESTAMP_UNREADABLE', { got })
  }
  return ms
}

/**
 * How long after a bound passes the grant boundary still names it, in ms.
 * SECURITY: the engine reads a subject's grants and its boundary in one go, each with its own clock, the grants first.
 * A grant that ended in the tick between the two was live to the first read and past to the second, so the load was
 * cached a full TTL. A bound this recent is named, and the engine does not cache a load past its boundary.
 */
const BOUNDARY_SLACK_MS = 1000

/**
 * The first instant a grant bound may name, 0001-01-01T00:00:00Z, and the first one past the last, 10000-01-01T00:00:00Z.
 * Postgres, MySQL and every SQLite text form keep years 1 to 9999 only: Postgres refused a later bound with "time zone
 * displacement out of range", MySQL with "Incorrect datetime value" or, outside strict mode, stored a zero date.
 */
const FIRST_BOUND_MS = -62_135_596_800_000
const PAST_LAST_BOUND_MS = 253_402_300_800_000

/**
 * Bound parameters one statement may carry: SQLite's default `SQLITE_MAX_VARIABLE_NUMBER`, which better-sqlite3 and
 * bun:sqlite keep, and the 65,535 of the Postgres and MySQL protocols.
 */
const PARAMS_PER_STATEMENT: Readonly<Record<'pg' | 'mysql' | 'sqlite', number>> = {
  mysql: 65_535,
  pg: 65_535,
  sqlite: 32_766,
}

/**
 * Grants one batch `DELETE` names. SQLite parses `a or b or ...` as a tree as deep as its terms, and refuses one deeper
 * than 1,000 with "Expression tree is too large".
 */
const GRANTS_PER_DELETE = 250

/** Ids one statement that compares them as a column does carries: see `IamDrizzleAdapter._foldedTogether`. */
const IDS_PER_FOLD = 15_000

/** `items` in runs of at most `size`, in order. */
function chunksOf<T>(items: readonly T[], size: number): T[][] {
  const out: T[][] = []
  for (let at = 0; at < items.length; at += size) out.push(items.slice(at, at + size))
  return out
}

/**
 * A JSON column's value: parsed when the driver returned it as a string (SQLite, or `'string'` mode); passed through
 * when it arrived native (`jsonb`/`json`), so a Postgres `jsonb` string is decoded once.
 * SECURITY: text that gives a key twice in one object throws, naming the key. `JSON.parse` keeps the later of the two,
 * where SQLite's `json_extract` and `json_set` act on the first, so a hand edit or a foreign writer made the adapter read
 * a deny's `effect`, a role's permissions or a grant's bag otherwise than the store, with no report. Every caller
 * reports such a row as it reports one that does not parse. See {@link iamDuplicateJsonKey}.
 */
function readJsonColumn(value: unknown): unknown {
  if (typeof value !== 'string') return value
  const parsed: unknown = JSON.parse(value)
  const twice = iamDuplicateJsonKey(value)
  if (twice !== null) throw new Error(iamDuplicateKeyReport(twice))
  return parsed
}

/** A field in which a held grant and the grant a call asks for differ. */
type GrantField = 'startsAt' | 'expiresAt' | 'attributes'

/** The fields of {@link GrantField}, in the order an `IAM_ASSIGN_GRANT_HELD` names them. */
const GRANT_FIELDS: readonly GrantField[] = ['startsAt', 'expiresAt', 'attributes']

/** A bag a stored grant holds that cannot be read, so it is the same as no bag a call asks for. */
const UNREADABLE_BAG = Symbol('unreadable bag')

/**
 * A grant as it bears on the moment it is compared at: a start already past is no start, as is `-Infinity`, and
 * `Infinity` is no end. An empty bag is no bag.
 */
interface IGrantTerms {
  readonly attributes: unknown
  readonly expiresAt: number | null
  readonly startsAt: number | null
}

/** Whether two JSON values are equal, whatever order their keys are in. */
function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  const keys = Object.keys(a)
  if (keys.length !== Object.keys(b).length) return false
  return keys.every((k) => Object.hasOwn(b, k) && sameJson(Reflect.get(a, k), Reflect.get(b, k)))
}

/**
 * Milliseconds a stored bound may sit from the one written, for a column that keeps less than milliseconds: MySQL
 * `datetime` with no fraction, `timestamp(0)`, or SQLite's `integer` in `timestamp` mode. The shipped schemas keep
 * milliseconds, so 1.
 */
function boundUnitMs(column: unknown, dialect: string): number {
  if (typeof column !== 'object' || column === null) return 1
  if (Reflect.get(column, 'mode') === 'timestamp') return 1000
  const getSQLType: unknown = Reflect.get(column, 'getSQLType')
  const type = typeof getSQLType === 'function' ? String(getSQLType.call(column)) : ''
  const fraction = /^(?:datetime|timestamp)\s*\((\d)\)/i.exec(type)?.[1]
  if (fraction !== undefined) return 10 ** Math.max(0, 3 - Number(fraction))
  return dialect === 'mysql' && /^(?:datetime|timestamp)\b/i.test(type) ? 1000 : 1
}

/**
 * How many characters a column holds when its SQL type says so, as `varchar(191)` does.
 * `undefined` for a type without a length, such as `text`, and for anything that is not a drizzle column.
 */
function declaredLength(column: unknown): number | undefined {
  if (typeof column !== 'object' || column === null) return undefined
  const getSQLType: unknown = Reflect.get(column, 'getSQLType')
  if (typeof getSQLType !== 'function') return undefined
  const type: unknown = Reflect.apply(getSQLType, column, [])
  const length = typeof type === 'string' ? /^(?:var)?char\((\d+)\)/i.exec(type)?.[1] : undefined
  return length === undefined ? undefined : Number(length)
}

/** Whether a Drizzle column is a native `json` one, which MySQL parses and holds to its depth limit. */
function isJsonColumn(column: unknown): boolean {
  if (typeof column !== 'object' || column === null) return false
  const getSQLType: unknown = Reflect.get(column, 'getSQLType')
  return typeof getSQLType === 'function' && /^json$/i.test(String(Reflect.apply(getSQLType, column, [])))
}

/** The columns of a policy and a role that hold JSON. */
const POLICY_JSON_FIELDS = ['rules', 'targets'] as const
const ROLE_JSON_FIELDS = ['permissions', 'inherits', 'metadata'] as const

/** More than `limit` characters as MySQL and Postgres count them, one per code point; `length` counts UTF-16 units. */
function longerThan(value: string, limit: number): boolean {
  return value.length > limit && [...value].length > limit
}

/**
 * How a grant row's ids are matched to the asked ones. `'exact'`, for a read and a grant, wants the very ids.
 * `'as-kept'`, for a scope move, also takes them as a store that keeps text as UTF-8 keeps them, since the move's
 * writes reach those rows: see {@link iamIsSameStoredId}.
 */
type GrantMatch = 'exact' | 'as-kept'

/**
 * The parameter whose id an assignment row spells otherwise than `(subjectId, roleId, scope)`, or `undefined` when the
 * row is exactly that grant, or with `'as-kept'` that grant as the store keeps it. `scopeName` is what the scope
 * parameter is called.
 */
function grantSpelledOtherIn(
  row: IamDrizzle.AssignmentRow,
  subjectId: string,
  roleId: string,
  scope: string | undefined,
  scopeName: string,
  match: GrantMatch = 'exact',
): string | undefined {
  const same = match === 'as-kept' ? iamIsSameStoredId : iamIsExactId
  if (!same(row.subjectId, subjectId)) return 'subjectId'
  if (!same(row.roleId, roleId)) return 'roleId'
  const stored = row.scope ?? undefined
  if (stored === scope) return undefined
  return match === 'as-kept' && stored !== undefined && scope !== undefined && iamIsSameStoredId(stored, scope)
    ? undefined
    : scopeName
}

/**
 * Whether two assignment rows hold one grant as stored: the same subject, role and scope, as the rows hold them.
 * INFO: that is the grant's key, `uq_iam_assignments_subject_role_scope`, so on the shipped tables it picks the row its
 * `id` does. A table of your own may have no `id`, or no such key, and there a copy of the grant is the same grant.
 */
function isSameStoredGrant(a: IamDrizzle.AssignmentRow, b: IamDrizzle.AssignmentRow): boolean {
  return a.subjectId === b.subjectId && a.roleId === b.roleId && (a.scope ?? null) === (b.scope ?? null)
}

/**
 * The `set` of an `ON DUPLICATE KEY UPDATE` that leaves the stored row as it is, each column set to itself.
 * NOTE: drizzle adds every `$onUpdate` column (the schemas' `updatedAt`) to a `set` that leaves it out, so each one
 * is named here; `id` because a `set` cannot be empty. Wrapped in `sql`, which renders a column as a reference on
 * every drizzle the peer range allows.
 */
function unchangedOnDuplicate(table: IamDrizzle.DrizzleTable): Record<string, SQL> {
  const set: Record<string, SQL> = { id: sql`${table.id}` }
  for (const [key, column] of Object.entries(table)) {
    if (typeof column === 'object' && column !== null && Reflect.get(column, 'onUpdateFn') !== undefined) {
      set[key] = sql`${column}`
    }
  }
  return set
}

/** One assignment row as read back from a `RETURNING` clause. `null` is the unscoped row, as the column stores it. */
type ReturnedTriple = { id?: unknown; roleId: string; scope: string | null; subjectId: string }

/**
 * Reads the identifying columns out of untyped `RETURNING` rows.
 * A row without string ids is dropped, so an odd driver loses `changed` detail rather than corrupting the outcome list.
 */
/**
 * Whether `got`, read back from a row a delete by `asked` removed, is that row. A store that keeps half of a surrogate
 * pair as U+FFFD hands back `gil\uFFFD` for `gil\uD800`, and one bun:sqlite wrote three U+FFFD, so a removed grant
 * reported `changed: false` and an audit log that trusts it missed the revoke.
 */
/** A column a revoke or a delete can match loosely; see `IamDrizzleAdapter._asListed`. */
type ListedKey = 'id' | 'subjectId' | 'roleId' | 'scope'

function readsBackAs(got: string, asked: string): boolean {
  return got === asked || got === asKeptAsUtf8(asked) || got === readBackFromWtf8(asked)
}

function returnedTriples(returned: unknown): ReturnedTriple[] {
  const rows: unknown[] = Array.isArray(returned) ? returned : []
  const triples: ReturnedTriple[] = []
  for (const row of rows) {
    if (typeof row !== 'object' || row === null) continue
    if (!('subjectId' in row) || !('roleId' in row)) continue
    const { roleId, subjectId } = row
    if (typeof subjectId !== 'string' || typeof roleId !== 'string') continue
    const scope = 'scope' in row && typeof row.scope === 'string' ? row.scope : null
    triples.push({ ...('id' in row && { id: row.id }), roleId, scope, subjectId })
  }
  return triples
}

/**
 * Drizzle-backed adapter for Postgres, MySQL and SQLite; needs 4 tables (policies, roles, assignments, subject attrs).
 * SECURITY: a malformed policy or role row is reported and throws.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TDb - The Drizzle database instance type; defaults to the minimal structural shape every
 * dialect satisfies.
 * @template TType - Selects the SQL dialect (`'pg' | 'mysql' | 'sqlite'`), which determines the table
 * and operator typing `IConfig` expects.
 *
 * @example
 * ```ts
 * import { drizzle } from 'drizzle-orm/node-postgres'
 * import { and, eq, isNull, or } from 'drizzle-orm'
 * import { IamDrizzleAdapter } from '@gentleduck/iam/adapters/drizzle'
 *
 * const adapter = new IamDrizzleAdapter({ db: drizzle(pool), tables, ops: { eq, and, isNull, or } })
 * const engine = new IamEngine({ adapter })
 * ```
 *
 * @example
 * ```ts
 * const adapter = new IamDrizzleAdapter({ db, tables, ops: { eq, and, isNull, or } })
 *
 * await db.transaction(async (tx) => {
 *   await adapter.withClient(tx).assignRole('user_1', 'admin')
 * })
 * ```
 */
export class IamDrizzleAdapter<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
  TDb extends IamDrizzle.AnyDrizzleDb = IamDrizzle.AnyDrizzleDb,
  TType extends 'pg' | 'mysql' | 'sqlite' = 'pg',
> implements IamAdapter.IAdapter<TAction, TResource, TRole, TScope>
{
  private readonly _db: TDb
  private readonly _t: IamDrizzle.IConfig<TDb, TType>['tables']
  private readonly _eq: IamDrizzle.IConfig<TDb, TType>['ops']['eq']
  private readonly _and: IamDrizzle.IConfig<TDb, TType>['ops']['and']
  private readonly _isNull?: IamDrizzle.IConfig<TDb, TType>['ops']['isNull']
  private readonly _or?: IamDrizzle.IConfig<TDb, TType>['ops']['or']
  private readonly _json: 'native' | 'string'
  private readonly _dialect: 'pg' | 'mysql' | 'sqlite'
  /**
   * Whether the subject id of a row read back is compared again in JavaScript: on MySQL only.
   * SECURITY: MySQL's default collations fold case and accents, and tables made before 6.0.1 still have one. Postgres
   * and SQLite compare a subject as the column does: the shipped `text` exactly, and a type of your own such as
   * `citext` or `collate nocase` the same way for reads, writes and deletes, so its rows are taken as the database
   * answers them. Policy and role ids and grant scopes are compared again on every dialect: the engine matches a grant's
   * role and scope to its roles and to the request exactly, so a grant stored under another spelling of either never
   * applied.
   */
  private readonly _exactIds: boolean
  private readonly _reportPolicyError: (err: Error, rowId: string, kind?: IamRowReportKind) => void
  /** Retained whole so {@link IamDrizzleAdapter.withClient} can re-make this adapter with only `db` swapped. */
  private readonly _config: IamDrizzle.IConfig<TDb, TType>

  /** Warns, once per process, when `ops.isNull` or `ops.or` is missing. */
  constructor(input: IamDrizzle.IConfig<TDb, TType>) {
    // SECURITY: read by name, so a config built from a class or `Object.create(defaults)` keeps every option, here and
    // in `withClient`'s rebind, where a spread fell back to dialect pg and json native inside a transaction.
    const config = iamReadOptions<IamDrizzle.IConfig<TDb, TType>>(input, CONFIG_KEYS, refuseConfig)
    for (const field of ['db', 'tables', 'ops'] as const) {
      const value: unknown = config[field]
      if (typeof value !== 'object' && typeof value !== 'function') {
        throwIamError('IAM_ENGINE_INVALID_CONFIG', {
          constraint: `IamDrizzleAdapter needs ${field}`,
          field,
          got: value === null ? 'null' : typeof value,
        })
      }
    }
    if (config.dialect !== undefined && !DIALECTS.includes(config.dialect)) {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', { allowed: DIALECTS, field: 'dialect', got: String(config.dialect) })
    }
    if (config.json !== undefined && config.json !== 'native' && config.json !== 'string') {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', {
        allowed: ['native', 'string'],
        field: 'json',
        got: String(config.json),
      })
    }
    this._config = config
    this._db = config.db
    this._t = config.tables
    this._eq = config.ops.eq
    this._and = config.ops.and
    this._isNull = config.ops.isNull
    this._or = config.ops.or
    this._json = config.json ?? 'native'
    this._dialect = config.dialect ?? 'pg'
    this._exactIds = this._dialect === 'mysql'
    this._charsetOk = this._dialect !== 'mysql'
    this._reportPolicyError = iamRowErrorReporter('drizzle', config.onPolicyError)
    warnMissingOps(config.ops)
  }

  /**
   * Re-creates this adapter on `client` (e.g. a drizzle transaction), keeping the rest of the config.
   * NOTE: the cast is sound because a transaction handle has the same builders as its db.
   */
  withClient(client: unknown): IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType> {
    return new IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType>({
      ...this._config,
      db: client as TDb,
    })
  }

  /**
   * Insert-or-update keyed on the `key` column, whose value `values` holds as `id`.
   * NOTE: MySQL reads first instead of `onDuplicateKeyUpdate`, which fires on any unique index and could overwrite
   * another row.
   * SECURITY: on MySQL only a row holding exactly that id is updated. A table that still folds case answers `ADMIN`
   * with the row of `admin`, and the write is refused rather than saved over it or stored next to it. A policy or role
   * id is refused so on Postgres and SQLite too, in the same statement: `ON CONFLICT` on a `citext` or `collate nocase`
   * key saved `P1` over the deny kept as `p1`. The update there holds only while the stored id is the very text
   * written, and an upsert that wrote no row is refused.
   */
  private async _upsert(
    table: IamDrizzle.DrizzleTable,
    key: 'id' | 'subjectId',
    id: string,
    values: Record<string, unknown>,
    set: Record<string, unknown>,
  ) {
    const target: SQLWrapper = table[key]
    if (this._dialect !== 'mysql') {
      const upsert = this._db.insert(table).values(values)
      if (key !== 'id') return void (await upsert.onConflictDoUpdate({ target, set }))
      // `where`, not `setWhere`: the peer range starts before drizzle named it so.
      const kept: unknown[] = await upsert
        .onConflictDoUpdate({ set, target, where: this._isExcludedText(table.id) })
        .returning({ id: table.id })
      if (kept.length === 0) iamRefuseOtherSpelling('id')
      return
    }
    if ((await this._selectExact(table, key, id, 'refuse')) !== undefined) {
      await this._db.update(table).set(set).where(this._eq(target, id))
    } else {
      await this._db.insert(table).values(values)
    }
  }

  /**
   * Holds, in an `ON CONFLICT DO UPDATE`, while `column` of the stored row is the very text of the row the insert
   * proposed: Postgres compares the two as text under `"C"`, SQLite under `binary`.
   */
  private _isExcludedText(column: SQLWrapper & { name: string }): SQL {
    const proposed = sql`excluded.${sql.identifier(column.name)}`
    if (this._dialect === 'pg') return sql`${column}::text collate "C" = ${proposed}::text collate "C"`
    return sql`${column} = ${proposed} collate binary`
  }

  /**
   * Insert, leaving a row that already exists as it is.
   * SECURITY: MySQL's is not `INSERT IGNORE`, which turns every error into a warning: it stored the first 191
   * characters of a longer id, and skipped a row a CHECK or the foreign key refused. A duplicate alone is a no-op here.
   */
  private _insertOrSkip(table: IamDrizzle.DrizzleTable, values: Record<string, unknown> | Record<string, unknown>[]) {
    return this._dialect === 'mysql'
      ? this._db
          .insert(table)
          .values(values)
          .onDuplicateKeyUpdate({ set: unchangedOnDuplicate(table) })
      : this._db.insert(table).values(values).onConflictDoNothing()
  }

  /** Typed SELECT helpers: `db` is typed `any`, so `T` names the row shape without checking it. */
  private async _selectAll<T>(table: IamDrizzle.DrizzleTable): Promise<T[]> {
    return await this._db.select().from(table)
  }
  /**
   * The row whose `key` column, the table's primary key, holds `value`.
   * SECURITY: it must hold exactly `value` on MySQL, and for a policy or role id on every dialect. A column that folds
   * case, as MySQL's default collations, `citext` or `collate nocase` do, answers `ALICE` with the row of `alice`, so the
   * rows are compared again. A row of another spelling, by `otherSpelling`:
   * - `'skip'`: is left out, for a read where no row means no role or policy.
   * - `'refuse-alone'`: throws when no exact row is stored, for the attribute read. As no row, the bag would lose the
   *   attribute a deny tests.
   * - `'refuse'`: throws whenever it is stored, for a write or a delete, whose `WHERE` compares as the column does and
   *   would reach that row too. Half of a surrogate pair is not another spelling: MySQL keeps it as U+FFFD, so here the
   *   row kept as `r\uFFFD` is the row of `r\uD800` ({@link iamIsSameStoredId}). A read by such an id still names no
   *   row.
   */
  private async _selectExact<T extends Readonly<Record<TKey, unknown>>, TKey extends 'id' | 'subjectId'>(
    table: IamDrizzle.DrizzleTable,
    key: TKey,
    value: string,
    otherSpelling: 'skip' | 'refuse-alone' | 'refuse',
    lock?: 'share' | 'update',
  ): Promise<T | undefined> {
    const query = this._db.select().from(table).where(this._eq(table[key], value))
    if (!this._exactIds && key === 'subjectId') {
      const first: T[] = await query.limit(1)
      return first[0]
    }
    // No `LIMIT 1`: a table of your own without the key can hold the other spelling too, and answer with it first.
    // A builder without `for`, as SQLite's, takes no row lock.
    const rows: T[] = await (lock !== undefined && typeof query.for === 'function' ? query.for(lock) : query)
    let exact: T | undefined
    let other = false
    const isTheRow = otherSpelling === 'refuse' ? iamIsSameStoredId : iamIsExactId
    for (const row of rows) {
      if (exact === undefined && isTheRow(row[key], value)) exact = row
      else if (!isTheRow(row[key], value)) other = true
    }
    if (other && (otherSpelling === 'refuse' || (otherSpelling === 'refuse-alone' && exact === undefined))) {
      iamRefuseOtherSpelling(key)
    }
    return exact
  }

  /**
   * Every assignment row of exactly `subjectId`, active or not; callers filter by window and scope themselves.
   * SECURITY: on MySQL rows of another spelling are dropped, for the reason {@link IamDrizzleAdapter._selectExact}
   * gives.
   */
  private async _subjectAssignmentRows(subjectId: string): Promise<IamDrizzle.AssignmentRow[]> {
    const rows: IamDrizzle.AssignmentRow[] = await this._db
      .select()
      .from(this._t.assignments)
      .where(this._eq(this._t.assignments.subjectId, subjectId))
    if (!this._exactIds) return rows
    // INFO: a new array only when the database answered with another spelling.
    for (const row of rows) {
      if (!iamIsExactId(row.subjectId, subjectId)) return rows.filter((r) => iamIsExactId(r.subjectId, subjectId))
    }
    return rows
  }

  /**
   * On MySQL, refuses a grant to `subjectId` while a grant or a bag is stored under another spelling of it, as `ALICE`
   * for `alice`.
   * SECURITY: a table that still folds keeps the grant under the spelling asked, and the reads compare the subject
   * exactly, so a check of the stored spelling never read it. A ban so granted did nothing, and the call reported
   * success. Postgres and SQLite read what the column answers, so a grant there reaches every spelling it folds to.
   */
  private async _refuseOtherSpellingOfSubject(subjectId: string): Promise<void> {
    if (!this._exactIds) return
    const rows: IamDrizzle.AssignmentRow[] = await this._db
      .select()
      .from(this._t.assignments)
      .where(this._eq(this._t.assignments.subjectId, subjectId))
    if (rows.some((row) => !iamIsExactId(row.subjectId, subjectId))) iamRefuseOtherSpelling('subjectId')
    await this._selectExact(this._t.attrs, 'subjectId', subjectId, 'refuse')
  }

  /** `true` once a MySQL connection's character sets have read utf8mb4; on Postgres and SQLite from the start. */
  private _charsetOk: boolean
  private _charsetCheck: Promise<void> | undefined

  /**
   * Refuses a MySQL connection whose client, connection or results character set is not utf8mb4, once per adapter
   * and again after a refusal. A rebound adapter, as `withClient` makes, asks on its own client.
   * SECURITY: mysql2 sends text in the connection's set. On latin1 it kept the low byte of each code unit, so a grant
   * landed under another id, and it reads JSON as UTF-8, so every non-ASCII character of a policy or a bag read back as
   * U+FFFD and a deny on it stopped applying. utf8mb3 damaged a 4-byte character of a JSON value with no error.
   */
  private _assertCharset(): Promise<void> {
    this._charsetCheck ??= (async () => {
      const found: { client: unknown; connection: unknown; results: unknown }[] = await this._db
        .select({
          client: sql`@@character_set_client`,
          connection: sql`@@character_set_connection`,
          results: sql`@@character_set_results`,
        })
        .from(sql`dual`)
      const [row] = found
      const got = { client: String(row?.client), connection: String(row?.connection), results: String(row?.results) }
      if (got.client !== 'utf8mb4' || got.connection !== 'utf8mb4' || got.results !== 'utf8mb4') {
        throwIamError('IAM_DRIZZLE_CHARSET_UNSUPPORTED', got)
      }
      this._charsetOk = true
    })().catch((err: unknown) => {
      this._charsetCheck = undefined
      throw err
    })
    return this._charsetCheck
  }

  /** Each column's character set and collation on MySQL, read once; `null` where the server names none. */
  private readonly _collations = new Map<string, Promise<{ charset: string; collation: string } | null>>()

  /**
   * Reads the character set and collation of `key`'s column of `table` from `information_schema`, once per column, and
   * again after a failed read. See {@link IamDrizzleAdapter._collations}.
   */
  private _readCollation(
    table: IamDrizzle.DrizzleTable,
    key: 'id' | 'subjectId',
  ): Promise<{ charset: string; collation: string } | null> {
    const column: { name: string } = table[key]
    const at = `${getTableName(table)}.${column.name}`
    const known = this._collations.get(at)
    if (known !== undefined) return known
    const reading = (async () => {
      const schema: unknown = Reflect.get(table, Symbol.for('drizzle:Schema'))
      const found: { charset: unknown; collation: unknown }[] = await this._db
        .select({ charset: sql`character_set_name`, collation: sql`collation_name` })
        .from(sql`information_schema.columns`)
        .where(
          sql`table_schema = ${typeof schema === 'string' ? schema : sql`database()`} and table_name = ${getTableName(table)} and column_name = ${column.name}`,
        )
      const [row] = found
      const name = /^\w+$/
      if (row === undefined || typeof row.charset !== 'string' || typeof row.collation !== 'string') return null
      return name.test(row.charset) && name.test(row.collation)
        ? { charset: row.charset, collation: row.collation }
        : null
    })().catch((err: unknown) => {
      this._collations.delete(at)
      throw err
    })
    this._collations.set(at, reading)
    return reading
  }

  /** `ids` as a derived table of `v`, the id, and `i`, its index, for MySQL to compare. */
  private _idsAsRows(ids: readonly string[]): SQL {
    return sql.join(
      ids.map((id, i) => (i === 0 ? sql`select ${id} as v, ${i} as i` : sql`select ${id}, ${i}`)),
      sql` union all `,
    )
  }

  /**
   * On MySQL, the first of `ids` the id column of `kind`'s table keeps as one with another: an earlier one of `ids`,
   * or a row stored under another spelling. The database compares them, under the column's own collation, which is
   * read once from `information_schema`. A column whose collation the server does not name is refused.
   * SECURITY: a save refuses an id while another spelling of it is stored, so an import that brought `p1` and `P1`, or
   * `EDITOR` where `editor` was stored, stopped at that save with the rows before it written. `engine.admin.import`
   * asks it before its first write.
   * On Postgres and SQLite the database compares them with the column's own `=`, as its writes do: a `citext` or
   * `collate nocase` id column of your own keeps `p1` and `P1` as one. A replace import deleted the deny kept as `p1`
   * to save an allow as `P1`, and a merge of both kept the last.
   * PERF: two statements a kind, for every `IDS_PER_FOLD` ids, at an import only.
   */
  async idsKeptAsOne(kind: 'policy' | 'role', ids: readonly string[]): Promise<IamAdapter.IIdsKeptAsOne | undefined> {
    const writer = this._writer()
    if (writer !== this) return await writer.idsKeptAsOne(kind, ids)
    if (ids.length === 0) return undefined
    if (!this._exactIds)
      return await this._idsKeptAsOneByColumn(kind === 'policy' ? this._t.policies : this._t.roles, ids)
    if (!this._charsetOk) await this._assertCharset()
    const table = kind === 'policy' ? this._t.policies : this._t.roles
    const column = await this._readCollation(table, 'id')
    if (column === null) return iamRefuseOtherSpelling('id')
    const folded = (value: SQL): SQL =>
      sql`convert(${value} using ${sql.raw(column.charset)}) collate ${sql.raw(column.collation)}`
    if (ids.length > 1) {
      const together: { first: unknown; last: unknown }[] = await this._db
        .select({ first: sql`min(i)`, last: sql`max(i)` })
        .from(sql`(${this._idsAsRows(ids)}) as t`)
        .groupBy(folded(sql`v`))
        .having(sql`count(*) > 1`)
        .limit(1)
      const [pair] = together
      if (pair !== undefined) return { index: Number(pair.last), with: Number(pair.first) }
    }
    const stored: { i: unknown; id: unknown }[] = await this._db
      .select({ i: sql`t.i`, id: table.id })
      .from(sql`(${this._idsAsRows(ids)}) as t`)
      .innerJoin(table, sql`${table.id} = ${folded(sql`t.v`)}`)
    let first: number | undefined
    for (const row of stored) {
      const index = Number(row.i)
      const asked = ids[index]
      if (asked === undefined || iamIsSameStoredId(row.id, asked)) continue
      if (first === undefined || index < first) first = index
    }
    return first === undefined ? undefined : { index: first, with: 'stored' }
  }

  /** {@link IamDrizzleAdapter.idsKeptAsOne} on Postgres and SQLite, with the id column's own comparison. */
  private async _idsKeptAsOneByColumn(
    table: IamDrizzle.DrizzleTable,
    ids: readonly string[],
  ): Promise<IamAdapter.IIdsKeptAsOne | undefined> {
    const groups = await this._foldedTogether(table, table.id, ids)
    for (const [index, first] of groups.entries()) if (first !== index) return { index, with: first }
    let first: number | undefined
    for (const part of chunksOf([...ids.entries()], IDS_PER_FOLD)) {
      const stored: { i: unknown; id: unknown }[] = await this._db
        .select({ i: sql`t.i`, id: table.id })
        .from(sql`(${this._asColumnRows(table, table.id, part)}) as t`)
        .innerJoin(table, sql`${table.id} = t.v`)
      for (const row of stored) {
        const index = Number(row.i)
        const asked = ids[index]
        if (asked === undefined || iamIsSameStoredId(row.id, asked)) continue
        if (first === undefined || index < first) first = index
      }
    }
    return first === undefined ? undefined : { index: first, with: 'stored' }
  }

  /**
   * `entries`, each an index and a text, as a derived table of `v`, the text, and `i`, its index, where `v` has the type
   * and collation of `column`: the first branch selects `column` and no row. Postgres and SQLite then compare `v` as
   * they compare the column, a `citext`, `collate nocase` or `uuid` one included.
   * NOTE: SQLite takes at most 500 terms in a compound `SELECT`, and any number of `VALUES` rows.
   */
  private _asColumnRows(
    table: IamDrizzle.DrizzleTable,
    column: SQLWrapper,
    entries: readonly (readonly [index: number, text: string])[],
  ): SQL {
    const head = sql`select ${column} as v, -1 as i from ${table} where 1 = 0`
    if (this._dialect === 'sqlite') {
      const rows = entries.map(([index, text]) => sql`(${text}, ${sql.raw(String(index))})`)
      return sql`${head} union all values ${sql.join(rows, sql`, `)}`
    }
    const rows = entries.map(([index, text]) => sql`select ${text}, ${sql.raw(String(index))}`)
    return sql`${head} union all ${sql.join(rows, sql` union all `)}`
  }

  /**
   * For each of `texts`, the first index of a text `column` of `table` takes for the same value, its own when none, as
   * Postgres and SQLite compare under the column's type and collation.
   * PERF: one statement for up to `IDS_PER_FOLD` texts; past that, one for each pair of runs of that many.
   */
  private async _foldedTogether(
    table: IamDrizzle.DrizzleTable,
    column: SQLWrapper,
    texts: readonly string[],
  ): Promise<number[]> {
    const parent = texts.map((_, i) => i)
    const root = (i: number): number => {
      let at = i
      while (parent[at] !== at) at = parent[at] ?? at
      return at
    }
    const runs = chunksOf([...texts.entries()], IDS_PER_FOLD)
    const pairs: [number, number][] = runs.length === 1 ? [[0, 0]] : []
    for (let a = 0; a < runs.length; a++) for (let b = a + 1; b < runs.length; b++) pairs.push([a, b])
    for (const [a, b] of pairs) {
      const entries = a === b ? (runs[a] ?? []) : [...(runs[a] ?? []), ...(runs[b] ?? [])]
      const found: { g: unknown; i: unknown }[] = await this._db
        .select({ g: sql`g`, i: sql`i` })
        .from(
          sql`(select i, dense_rank() over (order by v) as g, count(*) over (partition by v) as n from (${this._asColumnRows(table, column, entries)}) as t) as w`,
        )
        .where(sql`n > 1`)
      const firstOf = new Map<string, number>()
      for (const row of found) {
        const i = Number(row.i)
        const first = firstOf.get(String(row.g))
        if (first === undefined) {
          firstOf.set(String(row.g), i)
          continue
        }
        const [x, y] = [root(first), root(i)]
        if (x !== y) parent[Math.max(x, y)] = Math.min(x, y)
      }
    }
    return texts.map((_, i) => root(i))
  }

  /**
   * On MySQL, refuses a batch that grants to two subject ids the subject column takes for one, as `alice` and `ALICE`,
   * before anything is written. The database compares them, under the column's own collation.
   * SECURITY: with nothing stored for either, the check of stored rows passes both, and the grant of one is stored
   * under a spelling no read of the other takes. A ban so granted never applied. A column whose collation the server
   * does not name is refused too.
   */
  private async _refuseFoldedTogether(subjectIds: readonly string[]): Promise<void> {
    if (!this._exactIds || subjectIds.length < 2) return
    const column = await this._readCollation(this._t.assignments, 'subjectId')
    if (column === null) return iamRefuseOtherSpelling('subjectId')
    const ids = sql.join(
      subjectIds.map((id, i) => (i === 0 ? sql`select ${id} as v` : sql`select ${id}`)),
      sql` union all `,
    )
    const folded = sql`convert(v using ${sql.raw(column.charset)}) collate ${sql.raw(column.collation)}`
    const together: unknown[] = await this._db
      .select({ one: sql`1` })
      .from(sql`(${ids}) as t`)
      .groupBy(folded)
      .having(sql`count(*) > 1`)
      .limit(1)
    if (together.length > 0) iamRefuseOtherSpelling('subjectId')
  }

  /**
   * After an insert that skipped the grant, checks the grant stored at its key. One missing then was skipped for
   * another spelling of it at the same key, as `ORG-1` for `org-1`, and is refused with the id spelled otherwise.
   * SECURITY: on every dialect. The engine matches a grant's role and scope exactly, so a ban at `ORG-1` the insert
   * skipped for the grant at `org-1` was reported done, and a check at `ORG-1` never saw it.
   */
  private async _checkStoredGrant(
    subjectId: string,
    roleId: string,
    scope: string | undefined,
    opts: IamAdapter.IAssignOptions | undefined,
    now: number,
    index?: number,
  ): Promise<void> {
    const found = await this._findAssignment(subjectId, roleId, scope)
    if (found.row) return this._refuseHeldOtherwise(found.row, opts, now, index)
    iamRefuseOtherSpelling(found.otherSpelling ?? 'subjectId')
  }

  /**
   * Refuses a value longer than the column it is written to, before anything is written.
   * SECURITY: MySQL stores the first 191 characters instead under `INSERT IGNORE` or outside strict mode, and cuts
   * trailing spaces in strict mode too, so the row would hold another id or scope than the one asked for.
   */
  private _assertFits(column: unknown, name: string, value: string | null | undefined): void {
    if (value === null || value === undefined) return
    const limit = declaredLength(column)
    if (limit === undefined || !longerThan(value, limit)) return
    throwIamError('IAM_ENGINE_PARAM_INVALID', { name, reason: 'too-long', length: value.length })
  }

  /**
   * {@link IamDrizzleAdapter._assertFits} for the id of a policy or a role, which is its table's primary key. On
   * Postgres it refuses one its btree index cannot hold too: Postgres refused a 1,000-character CJK id at the write,
   * with a raw driver error. See {@link iamAssertPgKeyFits}.
   */
  private _assertIdFits(column: unknown, value: string): void {
    this._assertFits(column, 'id', value)
    if (this._dialect === 'pg') iamAssertPgKeyFits('id', value)
  }

  /**
   * Throws, as `savePolicy` would, for a policy or role id this adapter cannot write: see
   * {@link IamDrizzleAdapter._assertIdFits}. `engine.admin.import` asks it of every id before its first write.
   */
  assertWritableId(kind: 'policy' | 'role', id: string): void {
    this._assertIdFits(kind === 'policy' ? this._t.policies.id : this._t.roles.id, id)
  }

  /**
   * Throws, as `savePolicy` or `saveRole` would, for a row this adapter cannot keep as it is: an id as
   * {@link IamDrizzleAdapter.assertWritableId} says, a name, description, role scope or `opts.actor` longer than its
   * column, as MySQL's `varchar(191)` name, a role scope over the Postgres key limit (`idx_iam_roles_scope`), or on
   * MySQL a `JSON` column nested deeper than it keeps. `engine.admin.import` asks it of every row before its first
   * write, with the import's actor.
   */
  assertWritableRow(
    kind: 'policy' | 'role',
    row: AccessControl.IPolicy<TAction, TResource, TRole> | AccessControl.IRole<TAction, TResource, TRole, TScope>,
    opts?: IamAdapter.IActorOptions,
  ): void {
    const table = kind === 'policy' ? this._t.policies : this._t.roles
    this._assertIdFits(table.id, row.id)
    this._assertFits(table.name, 'name', row.name)
    this._assertFits(table.description, 'description', typeof row.description === 'string' ? row.description : null)
    const scope: unknown = kind === 'role' ? Reflect.get(row, 'scope') : undefined
    if (typeof scope === 'string') {
      this._assertFits(table.scope, 'scope', scope)
      if (this._dialect === 'pg') iamAssertPgKeyFits('scope', scope)
    }
    this._assertActorFits(table, opts?.actor)
    if (this._dialect !== 'mysql') return
    const fields = (kind === 'policy' ? POLICY_JSON_FIELDS : ROLE_JSON_FIELDS).filter((field) =>
      isJsonColumn(Reflect.get(table, field)),
    )
    for (const field of fields) {
      const value: unknown = Reflect.get(row, field)
      if (value !== undefined) iamAssertMysqlJsonDepth(kind, field, value)
    }
    iamAssertJsonNumbersKept(kind, row, fields, "MySQL's JSON")
  }

  /** {@link IamDrizzleAdapter._assertFits} for an actor, which goes to `created_by` or `updated_by`. */
  private _assertActorFits(table: IamDrizzle.DrizzleTable, actor: string | undefined): void {
    this._assertFits(table.createdBy, 'actor', actor)
    this._assertFits(table.updatedBy, 'actor', actor)
  }

  /**
   * {@link IamDrizzleAdapter._assertFits} for every value a grant writes, and the attribute guard for its `attributes`.
   * SECURITY: they are written as JSON, which keeps `Infinity` as `null`, and a nested value makes the read drop them.
   * SECURITY: the ids and the scope must be text every driver hands back as it is, as `engine.admin` asks, for an app
   * that calls the adapter itself. node:sqlite reads `acme\u0000x` back as `acme`, so the grant would hold there.
   */
  private _assertGrantFits(
    subjectId: string,
    roleId: string,
    scope: string | undefined,
    opts: IamAdapter.IAssignOptions | undefined,
  ): void {
    assertWellFormedId('subjectId', subjectId)
    assertWellFormedId('roleId', roleId)
    assertWellFormedId('scope', scope)
    const t = this._t.assignments
    this._assertFits(t.subjectId, 'subjectId', subjectId)
    this._assertFits(t.roleId, 'roleId', roleId)
    this._assertFits(t.scope, 'scope', scope)
    // SECURITY: `uq_iam_assignments_subject_role_scope` holds the three in one entry; see `iamAssertPgGrantKeyFits`.
    if (this._dialect === 'pg') iamAssertPgGrantKeyFits(subjectId, roleId, scope)
    this._assertActorFits(t, opts?.actor)
    this._assertTermsKept(scope, opts)
    if (opts?.attributes != null) {
      iamAssertAttributesParam('drizzle', subjectId, opts.attributes)
      if (this._keepsMysqlJson(t.attributes)) iamAssertAttributeNumbersKept('drizzle', subjectId, opts.attributes)
    }
  }

  /**
   * Refuses, before any write, a window or a bag the assignments table cannot keep as asked:
   * - `IAM_ASSIGN_OPTIONS_UNSUPPORTED` for a bound or a bag whose column the table lacks, and for a bag on a grant with
   *   no scope.
   * - `IAM_ASSIGN_WINDOW_INVALID_DATE` for a bound outside years 1 to 9999, or between two instants a column of your own
   *   keeps, as whole seconds, with that step as `unitMs`: see {@link boundUnitMs}.
   * SECURITY: drizzle leaves out a value for a column the table lacks, so on a table made before 5.6.0 "admin for one
   * hour" was stored as admin for good. A column that keeps whole seconds moved a ban's end up to 999 ms earlier. A
   * grant's bag reaches conditions through `scopedRoles` only, so on a grant with no scope no read ever returned it.
   */
  private _assertTermsKept(scope: string | undefined, opts: IamAdapter.IAssignOptions | undefined): void {
    if (opts === undefined) return
    const t = this._t.assignments
    const fields: ('startsAt' | 'expiresAt' | 'attributes')[] = []
    if (opts.startsAt != null && t.startsAt === undefined) fields.push('startsAt')
    if (opts.expiresAt != null && t.expiresAt === undefined) fields.push('expiresAt')
    if (opts.attributes != null && (t.attributes === undefined || scope === undefined)) fields.push('attributes')
    if (fields.length > 0) throwIamError('IAM_ASSIGN_OPTIONS_UNSUPPORTED', { adapter: 'drizzle', fields })
    for (const field of ['startsAt', 'expiresAt'] as const) {
      const at = opts[field]?.getTime()
      if (at === undefined) continue
      if (at < FIRST_BOUND_MS || at >= PAST_LAST_BOUND_MS) {
        throwIamError('IAM_ASSIGN_WINDOW_INVALID_DATE', { adapter: 'drizzle', field })
      }
      // The step the column keeps, named in the refusal, so the caller can round the bound to it.
      const unitMs = boundUnitMs(t[field], this._dialect)
      if (at % unitMs !== 0) throwIamError('IAM_ASSIGN_WINDOW_INVALID_DATE', { adapter: 'drizzle', field, unitMs })
    }
  }

  /** Whether `column` is a MySQL `JSON` one, whose parser keeps some long numbers as others; see `store-limits.ts`. */
  private _keepsMysqlJson(column: unknown): boolean {
    return this._dialect === 'mysql' && isJsonColumn(column)
  }

  /**
   * Parses a policy row's JSON columns and validates its shape.
   * SECURITY: throws instead of returning `null`, since a dropped policy may be the deny.
   * See {@link iamUnreadablePolicy}.
   */
  private _safeParsePolicy(row: IamDrizzle.PolicyRow): AccessControl.IPolicy<TAction, TResource, TRole> {
    let parsedRules: unknown
    let parsedTargets: unknown
    try {
      // No cast: a native column holds whatever was written, and `parsePolicyRow` below decides it is a policy.
      parsedRules = readJsonColumn(row.rules)
      parsedTargets = readJsonColumn(row.targets)
    } catch (err) {
      const detail = toError(err)
      this._reportPolicyError(detail, row.id)
      throw iamUnreadablePolicy('drizzle', row.id, detail.message)
    }

    const candidate = {
      id: row.id,
      name: row.name,
      ...iamOmitNullishField('description', row.description),
      version: row.version,
      algorithm: row.algorithm,
      rules: parsedRules,
      ...iamOmitNullishField('targets', parsedTargets),
    }
    const policy = parsePolicyRow<TAction, TResource, TRole>(candidate)
    if (policy === null) {
      const issues = validatePolicy(candidate)
        .issues.map((i) => i.message)
        .join('; ')
      this._reportPolicyError(new Error(`Invalid policy "${row.id}": ${issues}`), row.id)
      throw iamUnreadablePolicy('drizzle', row.id, issues)
    }
    return policy
  }

  private _safeParseRole(row: IamDrizzle.RoleRow): AccessControl.IRole<TAction, TResource, TRole, TScope> {
    let permissions: unknown
    let inherits: unknown
    let metadata: unknown
    try {
      permissions = readJsonColumn(row.permissions)
      // An absent `inherits` is stored/read as `[]`; `readJsonColumn` only needs to see it's not a string.
      inherits = readJsonColumn(row.inherits ?? [])
      metadata = row.metadata ? readJsonColumn(row.metadata) : undefined
    } catch (err) {
      this._reportPolicyError(toError(err), row.id)
      throw iamUnreadableRole('drizzle', row.id, toErrorMessage(err))
    }

    // Omit absent columns instead of writing `undefined`, so every adapter reads a role back with the same keys.
    const candidate = {
      id: row.id,
      name: row.name,
      ...iamOmitNullishField('description', row.description),
      permissions,
      // An empty `inherits` is how an absent one is stored. Any other value, even a non-array, goes to `parseRoleRow`.
      ...(Array.isArray(inherits) && inherits.length === 0 ? {} : { inherits }),
      ...iamOmitNullishField('scope', row.scope),
      ...iamOmitNullishField('metadata', metadata),
    }
    const role = parseRoleRow<TAction, TResource, TRole, TScope>(candidate)
    if (role === null) {
      const issues = validateRole(candidate)
        .issues.map((i) => i.message)
        .join('; ')
      this._reportPolicyError(new Error(`Invalid role "${row.id}": ${issues}`), row.id)
      throw iamUnreadableRole('drizzle', row.id, issues)
    }
    return role
  }

  /**
   * Epoch ms of the next future `startsAt`/`expiresAt` on the subject's grants (or `null`), so caches expire on time.
   * Computed in JS because the dialects spell `MIN(CASE ...)` differently.
   * See {@link IamAdapter.ISubjectStore.getSubjectGrantBoundary}.
   */
  async getSubjectGrantBoundary(subjectId: string): Promise<number | null> {
    // SECURITY: the clock is read before the query, as the roles read beside it reads it. Read after, a grant that
    // ended while the rows came back was live to that read and past to this one, so the load was cached a full TTL.
    // A bound up to `BOUNDARY_SLACK_MS` old is still named, for a grant that ended between that read's clock and this.
    const now = Date.now()
    if (!this._charsetOk) await this._assertCharset()
    const rows = await this._subjectAssignmentRows(subjectId)
    let next: number | null = null
    for (const row of rows) {
      for (const bound of [boundMs(row.startsAt), boundMs(row.expiresAt)]) {
        if (bound === null || !Number.isFinite(bound) || bound <= now - BOUNDARY_SLACK_MS) continue
        if (next === null || bound < next) next = bound
      }
    }
    return next
  }

  /**
   * True when `now` is inside `[startsAt, expiresAt)`; a missing bound is open.
   * SECURITY: an unreadable bound throws `IAM_DRIZZLE_TIMESTAMP_UNREADABLE`: see {@link boundMs}.
   */
  private _isActive(row: IamDrizzle.AssignmentRow, now: number): boolean {
    // `Infinity` is Postgres's open-ended bound, which stays active.
    const startsAt = boundMs(row.startsAt)
    const expiresAt = boundMs(row.expiresAt)
    if (startsAt !== null && now < startsAt) return false
    if (expiresAt !== null && now >= expiresAt) return false
    return true
  }

  /**
   * The one assignment row at `(subjectId, roleId, scope)` in `row`, and in `otherSpelling` the parameter another row
   * at that key spells otherwise, as the columns compare: a role or a scope, and on MySQL a subject.
   * NOTE: an unscoped row is told apart in JS, not SQL: without `ops.isNull` no query can match one, and an assignment
   * must work without that op. A scope is compared in SQL too, so the rows are those the grant's key takes for it.
   * SECURITY: the role and the scope must be exact on every dialect, and the subject on MySQL, for the reasons
   * {@link IamDrizzleAdapter._exactIds} gives. An insert skips a grant whose key holds another spelling of it.
   */
  private async _findAssignment(
    subjectId: string,
    roleId: string,
    scope: string | undefined,
  ): Promise<{ readonly row?: IamDrizzle.AssignmentRow; readonly otherSpelling?: string }> {
    const t = this._t.assignments
    const keys = [this._eq(t.subjectId, subjectId), this._eq(t.roleId, roleId)]
    if (scope !== undefined) keys.push(this._eq(t.scope, scope))
    const rows: IamDrizzle.AssignmentRow[] = await this._db
      .select()
      .from(t)
      .where(this._and(...keys))
    let otherSpelling: string | undefined
    for (const row of rows) {
      if (scope === undefined && row.scope != null) continue
      const spelled = this._grantSpelledOtherIn(row, subjectId, roleId, scope)
      if (spelled === undefined) return { row }
      if (otherSpelling === undefined || otherSpelling === 'scope') otherSpelling = spelled
    }
    return { otherSpelling }
  }

  /** {@link grantSpelledOtherIn} with the subject left to the column on Postgres and SQLite, as `_exactIds` says. */
  private _grantSpelledOtherIn(
    row: IamDrizzle.AssignmentRow,
    subjectId: string,
    roleId: string,
    scope: string | undefined,
  ): string | undefined {
    if (this._exactIds) return grantSpelledOtherIn(row, subjectId, roleId, scope, 'scope')
    if (!iamIsExactId(row.roleId, roleId)) return 'roleId'
    return (row.scope ?? undefined) === scope ? undefined : 'scope'
  }

  /**
   * Whether a grant's end has passed at `now`. A grant whose start is still ahead has not ended: it is held, as an
   * active one is.
   * SECURITY: taken for an elapsed one, a ban booked from next Monday was deleted and written again with whatever
   * window the next call named, so a one-second ban replaced it.
   */
  private _hasEnded(row: IamDrizzle.AssignmentRow, now: number): boolean {
    const expiresAt = boundMs(row.expiresAt)
    return expiresAt !== null && now >= expiresAt
  }

  /**
   * Parses an assignment's `attributes` column. A value that does not read is reported, then throws
   * `IAM_ATTRIBUTES_CORRUPT`, as the subject's own bag does in `_readStoredAttributes`, so the engine denies the subject.
   * SECURITY: up to 6.0.0 it was dropped and the grant kept, so the role still granted while a deny reading the grant's
   * `suspended` or `risk` missed. Text that gives a key twice is refused here too: see `readJsonColumn`.
   */
  private _parseAssignmentAttributes(row: IamDrizzle.AssignmentRow): IamPrimitives.Attributes | undefined {
    const raw = row.attributes
    if (raw === null || raw === undefined) return undefined
    // Name the row by subject when it has no `id`.
    const rowId = row.id ?? row.subjectId
    const corrupt = (reason: 'parse-failed' | 'not-object') =>
      fail('IAM_ATTRIBUTES_CORRUPT', { adapter: 'drizzle', reason, subjectId: row.subjectId })
    let value: unknown
    try {
      value = readJsonColumn(raw)
    } catch (err) {
      this._reportPolicyError(toError(err), rowId)
      throw corrupt('parse-failed')
    }
    const attrs = iamNarrowAttributes(value)
    if (attrs === null) {
      this._reportPolicyError(
        new Error(`Assignment attributes for "${rowId}" must be a JSON object of scalar values`),
        rowId,
      )
      throw corrupt('not-object')
    }
    return attrs
  }

  /** Lists every policy; throws if any policy row is unreadable. */
  async listPolicies(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IPolicy<TAction, TResource, TRole>[]> {
    if (!this._charsetOk) await this._assertCharset()
    const rows = await this._selectAll<IamDrizzle.PolicyRow>(this._t.policies)
    const out: AccessControl.IPolicy<TAction, TResource, TRole>[] = []
    for (const row of rows) out.push(this._safeParsePolicy(row))
    return out
  }

  /** Fetches a policy by ID, or `null` when absent. */
  async getPolicy(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IPolicy<TAction, TResource, TRole> | null> {
    if (!this._charsetOk) await this._assertCharset()
    const row = await this._selectExact<IamDrizzle.PolicyRow, 'id'>(this._t.policies, 'id', id, 'skip')
    return row ? this._safeParsePolicy(row) : null
  }

  /** Upserts a policy; `opts.actor` fills `created_by` on insert and `updated_by` on update. */
  async savePolicy(
    p: AccessControl.IPolicy<TAction, TResource, TRole>,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    const writer = this._writer()
    if (writer !== this) return await writer.savePolicy(p, opts)
    const row = iamSavablePolicyCopy('drizzle', p)
    this.assertWritableRow('policy', row, opts)
    const data = serializePolicy(row, (name, value) => this._encodeJson(Reflect.get(this._t.policies, name), value))
    const who = provenance(opts?.actor)
    if (!this._charsetOk) await this._assertCharset()
    await this._upsert(this._t.policies, 'id', row.id, { ...data, ...who.insert }, { ...data, ...who.update })
  }

  /**
   * Removes a policy by ID.
   * SECURITY: the delete is refused while a policy of another spelling is stored, even next to this one. Its `WHERE`
   * compares as the column does, so it would remove that policy too, and it may be the deny. See
   * {@link IamDrizzleAdapter._selectExact}.
   */
  async deletePolicy(id: string): Promise<void> {
    const writer = this._writer()
    if (writer !== this) return await writer.deletePolicy(id)
    if (!this._charsetOk) await this._assertCharset()
    await this._selectExact(this._t.policies, 'id', id, 'refuse')
    const policy = await this._asListed(this._t.policies, 'id', id)
    if (policy.loose) await this._assertOneForm(this._t.policies, policy.where, [['id', 'id']])
    await this._db.delete(this._t.policies).where(policy.where)
  }

  /**
   * `key = text`, and on SQLite also each row bun:sqlite wrote in 6.0.0 for half of a surrogate pair that `text` names:
   * one whose bytes read back as `text`, three U+FFFD for the half, or one written from `text` itself. `loose` says
   * whether such a row was found.
   * SECURITY: a revoke or a delete by the id the store lists for such a row, or by the half on a driver that binds it
   * as U+FFFD, matched nothing and reported success, so the holder kept the role. Only text that holds U+FFFD or is not
   * well-formed can name such a row. The caller refuses a call that reaches two stored forms: see `_assertOneForm`.
   * PERF: one more read of the column, only for such text.
   */
  private async _asListed(
    table: IamDrizzle.DrizzleTable,
    key: ListedKey,
    text: string,
  ): Promise<{ readonly where: SQLWrapper; readonly loose: boolean }> {
    const column = table[key]
    const exact: SQLWrapper = this._eq(column, text)
    if (!this._mayBeListed(text)) return { loose: false, where: exact }
    const found: { hex: unknown }[] = await this._db
      .select({ hex: sql`hex(${column})` })
      .from(table)
      .where(sql`hex(${column}) glob ${HALF_IN_HEX_GLOB}`)
    const forms = new Set<string>()
    for (const { hex } of found) {
      if (typeof hex === 'string' && (readBackFromHex(hex) === text || writtenFromHex(hex) === text)) forms.add(hex)
    }
    if (forms.size === 0) return { loose: false, where: exact }
    const listed = sql.join(
      [...forms].map((hex) => sql`${hex}`),
      sql`, `,
    )
    return { loose: true, where: sql`(${exact} or hex(${column}) in (${listed}))` }
  }

  /** Whether `text` can name a row bun:sqlite wrote for half of a surrogate pair: see `_asListed`. */
  private _mayBeListed(text: string): boolean {
    return this._dialect === 'sqlite' && (!isWellFormedText(text) || text.includes('\uFFFD'))
  }

  /**
   * Refuses, before any write, a delete or a move by `where` that reaches more than one stored form of a column its id was
   * matched in loosely, with `IAM_ENGINE_PARAM_INVALID` (`reason: 'collides'`) naming the parameter.
   * SECURITY: two rows that read back as one id are two ids, and one call removed both, one of them maybe a deny another
   * policy relies on. Each can still be named on its own: the half names the row bun:sqlite wrote for it.
   */
  private async _assertOneForm(
    table: IamDrizzle.DrizzleTable,
    where: SQLWrapper,
    keys: readonly (readonly [key: ListedKey, name: string])[],
  ): Promise<void> {
    if (keys.length === 0) return
    const rows: Record<string, unknown>[] = await this._db
      .select(Object.fromEntries(keys.map(([key]) => [key, sql`hex(${table[key]})`])))
      .from(table)
      .where(where)
    for (const [key, name] of keys) {
      if (new Set(rows.map((row) => row[key])).size > 1) iamRefuseOtherSpelling(name)
    }
  }

  /** Lists every role; throws if any role row is unreadable. */
  async listRoles(_opts?: IamAdapter.IReadOptions): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope>[]> {
    if (!this._charsetOk) await this._assertCharset()
    const rows = await this._selectAll<IamDrizzle.RoleRow>(this._t.roles)
    const out: AccessControl.IRole<TAction, TResource, TRole, TScope>[] = []
    for (const row of rows) out.push(this._safeParseRole(row))
    return out
  }

  /** Fetches a role by ID, or `null` when absent. Throws (via {@link iamUnreadableRole}) when the row is unreadable. */
  async getRole(
    id: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope> | null> {
    if (!this._charsetOk) await this._assertCharset()
    const row = await this._selectExact<IamDrizzle.RoleRow, 'id'>(this._t.roles, 'id', id, 'skip')
    return row ? this._safeParseRole(row) : null
  }

  /** Upserts a role; `opts.actor` fills `created_by` on insert and `updated_by` on update. */
  async saveRole(
    r: AccessControl.IRole<TAction, TResource, TRole, TScope>,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    const writer = this._writer()
    if (writer !== this) return await writer.saveRole(r, opts)
    const row = iamSavableRoleCopy('drizzle', r)
    this.assertWritableRow('role', row, opts)
    const data = serializeRole(row, (name, value) => this._encodeJson(Reflect.get(this._t.roles, name), value))
    const who = provenance(opts?.actor)
    if (!this._charsetOk) await this._assertCharset()
    await this._upsert(this._t.roles, 'id', row.id, { ...data, ...who.insert }, { ...data, ...who.update })
  }

  /**
   * Removes a role by ID, with its grants and the `inherits` edges that name it.
   * SECURITY: an orphan grant or edge re-attaches to a role recreated under the same id. The grants are deleted here,
   * not left to `ON DELETE CASCADE`: SQLite checks a foreign key only on a connection that turns the checks on. They go
   * first, so a failed role delete leaves the role without holders rather than grants without a role, and again after
   * the role, so a grant stored meanwhile goes as well. One stored later finds the role gone: see `_refuseIfRoleGone`.
   * WARN: inside a transaction of yours, another connection sees the role until it commits, so without the key a grant
   * stored meanwhile can outlive it. Delete roles outside one there.
   * SECURITY: the delete is refused while a role of another spelling is stored, even next to this one. Its `WHERE`
   * would take that role and its grants too, while the sweep below, which compares ids exactly, would leave the edges
   * that name it.
   */
  async deleteRole(id: string): Promise<void> {
    const writer = this._writer()
    if (writer !== this) return await writer.deleteRole(id)
    if (!this._charsetOk) await this._assertCharset()
    await this._selectExact(this._t.roles, 'id', id, 'refuse')
    const role = await this._asListed(this._t.roles, 'id', id)
    const grants = await this._asListed(this._t.assignments, 'roleId', id)
    if (role.loose) await this._assertOneForm(this._t.roles, role.where, [['id', 'id']])
    if (grants.loose) await this._assertOneForm(this._t.assignments, grants.where, [['roleId', 'id']])
    await this._dropGrantsOf(id, grants.where)
    await this._db.delete(this._t.roles).where(role.where)
    await this._dropGrantsOf(id, grants.where)
    await this._disinheritEverywhere(id)
  }

  /**
   * Writes every role that inherits `deletedId` back without that edge. A row it cannot read or write does not stop the
   * others; the first error is thrown once they are done.
   */
  private async _disinheritEverywhere(deletedId: string): Promise<void> {
    let failure: { error: unknown } | undefined
    const reads = await this._readRolesForRewrite()
    const keptAs = await this._edgeKeptAs(reads, deletedId)
    for (const read of reads) {
      try {
        await this._disinherit(read, asKeptAsUtf8(deletedId), keptAs)
      } catch (error) {
        failure ??= { error }
      }
    }
    if (failure !== undefined) throw failure.error
  }

  /**
   * How the sweep of `deletedId` compares an `inherits` edge with it: as a store that keeps text as UTF-8 keeps it, so
   * `r\uD800` and `r\uFFFD` are one id. On SQLite an edge that holds half of a surrogate pair also names `deletedId`
   * when it reads back as `deletedId` once bun:sqlite wrote it, three U+FFFD for the half.
   * SECURITY: such an edge is taken only while no role is stored under the bytes bun:sqlite writes for it. `r\uD800` and
   * `r\uDBFF` are two roles bun:sqlite wrote, and deleting one took the edge to the other. The rule asks nothing of the
   * deleted rows, so a call run again after a sweep that failed, which finds no role row, still takes the edge.
   */
  private async _edgeKeptAs(reads: readonly IRoleRead[], deletedId: string): Promise<(id: string) => string> {
    if (this._dialect !== 'sqlite') return asKeptAsUtf8
    const gone = asKeptAsUtf8(deletedId)
    const halves = new Set<string>()
    for (const { row } of reads) {
      const inherits: unknown = Reflect.get(row, 'inherits')
      let edges: unknown
      try {
        edges = typeof inherits === 'string' ? JSON.parse(inherits) : inherits
      } catch {
        continue
      }
      if (!Array.isArray(edges)) continue
      for (const edge of edges) {
        if (typeof edge !== 'string' || isWellFormedText(edge)) continue
        if (asKeptAsUtf8(edge) === gone || readBackFromWtf8(edge) === deletedId) halves.add(edge)
      }
    }
    if (halves.size === 0) return asKeptAsUtf8
    const column = this._t.roles.id
    const hexes = [...halves].map(wtf8HexOf)
    const found: { hex: unknown }[] = await this._db
      .select({ hex: sql`hex(${column})` })
      .from(this._t.roles)
      .where(
        sql`hex(${column}) in (${sql.join(
          hexes.map((hex) => sql`${hex}`),
          sql`, `,
        )})`,
      )
    const stored = new Set(found.map(({ hex }) => hex))
    const taken = new Set([...halves].filter((edge) => !stored.has(wtf8HexOf(edge))))
    // An edge of a role that stays maps to text no id keeps as `gone`.
    return (edge) => (isWellFormedText(edge) ? asKeptAsUtf8(edge) : taken.has(edge) ? gone : `\u0000${edge}`)
  }

  /**
   * Takes the edge to `deletedId` out of the `inherits` of the role row in `read`, only while the row still holds what
   * was read.
   * SECURITY: the rows are read once for the whole rewrite. Up to 6.0.0 `inherits` was set over whatever the row held by
   * then, so an inherit a `saveRole` took away meanwhile came back. The `UPDATE` now holds only while the column holds
   * the text read with the row, and the row is read again after each write. One that still inherits `deletedId` is
   * written from what it holds now, {@link REWRITE_TRIES} times at most. An `UPDATE` creates no row, so a role deleted
   * meanwhile stays deleted.
   * NOTE: a row read again with the text the `UPDATE` compared with, and the same `updatedAt`, has not changed, so that
   * text cannot compare equal to what the row holds. A SQLite text holding a byte that is not UTF-8 does that: the
   * driver reads U+FFFD in its place. Writing again cannot help, so the row is reported at once. A row whose
   * `updatedAt` moved was saved meanwhile, as a `saveRole` that changed it just before the write and back just after
   * does, and is written again: that edge stayed, with the call refused.
   */
  private async _disinherit(read: IRoleRead, deletedId: string, keptAs: (id: string) => string): Promise<void> {
    const roles = this._t.roles
    let current: IRoleRead | undefined = read
    let compared: unknown
    let comparedAt: unknown
    for (let tries = 0; current !== undefined; tries++) {
      const { row, text }: IRoleRead = current
      // The store found the role by the form it keeps, so an edge in either form names it.
      const stripped = iamRoleWithoutInherit(this._safeParseRole(row), deletedId, keptAs)
      if (stripped === null) return
      const at: unknown = Reflect.get(row, 'updatedAt')
      if (tries > 0 && isSameText(text, compared) && isSameStamp(at, comparedAt)) {
        this._reportPolicyError(
          new Error(
            `the role was deleted but role "${row.id}" may still inherit it: that row does not compare equal to what ` +
              'was read from it. Save that role again, then call deleteRole again.',
          ),
          `roles:${deletedId}`,
          'sweep',
        )
        throw new Error(
          `IamDrizzleAdapter: role "${row.id}" could not be compared with what was read from it, so its inherits edge ` +
            `to "${deletedId}" was not taken away`,
        )
      }
      if (tries === REWRITE_TRIES) {
        this._reportPolicyError(
          new Error(
            `the role was deleted but role "${row.id}" may still inherit it: that row changed before each of ` +
              `${REWRITE_TRIES} writes. Call deleteRole again.`,
          ),
          `roles:${deletedId}`,
          'sweep',
        )
        throw new Error(
          `IamDrizzleAdapter: role "${row.id}" changed before each of ${REWRITE_TRIES} writes that would take away its ` +
            `inherits edge to "${deletedId}"`,
        )
      }
      await this._db
        .update(roles)
        .set({ inherits: this._encodeJson(roles.inherits, stripped.inherits ?? []) })
        .where(this._and(this._eq(roles.id, row.id), this._inheritsTextIs(text)))
      compared = text
      comparedAt = at
      current = (await this._readRolesForRewrite(row.id))[0]
    }
  }

  /**
   * Every role row, or the row of `id`, each with the text its `inherits` column holds, read in the same statement.
   * SECURITY: the row of `id` must hold exactly `id`, as `_selectExact` keeps it with `'skip'`. A column that folds
   * case answers `STAFF` too.
   * NOTE: the text has a name of its own, so a driver that keys a row by column name keeps the column too.
   */
  private async _readRolesForRewrite(id?: string): Promise<IRoleRead[]> {
    const roles = this._t.roles
    const query = this._db.select({ row: roles, text: this._inheritsText().as('iam_inherits_text') }).from(roles)
    if (id === undefined) return await query
    const rows: IRoleRead[] = await query.where(this._eq(roles.id, id))
    return rows.filter((read) => iamIsExactId(read.row.id, id)).slice(0, 1)
  }

  /**
   * The text the roles' `inherits` column holds, as SQL. The rewrite reads it with each row and writes the row back only
   * while the column still holds it.
   * NOTE: text, so the compare holds for every form the reader takes: a JSON array in a `jsonb` or `json` column, a
   * JSON string holding one, which `'string'` mode stores in such a column, and a text column of your own. A compare of
   * the JSON values never holds for a JSON string, nor one through drizzle's `json` mode on SQLite for a list stored
   * with other spacing, and such a row would keep its edge.
   */
  private _inheritsText(): SQL {
    const column: SQLWrapper = this._t.roles.inherits
    if (this._dialect === 'pg') return sql`${column}::text`
    if (this._dialect === 'mysql') return sql`cast(${column} as char character set utf8mb4)`
    return sql`${column}`
  }

  /**
   * A condition that holds while the roles' `inherits` column still holds `text`, exactly.
   * NOTE: exact whatever the column's own collation: Postgres compares under `"C"` and SQLite under `binary`. MySQL
   * compares the bytes, since its default collation ignores case and accents, and `utf8mb4_bin` trailing spaces.
   */
  private _inheritsTextIs(text: unknown): SQL {
    const held = this._inheritsText()
    if (text === null || text === undefined) return sql`${held} is null`
    if (this._dialect === 'pg') return sql`${held} collate "C" = ${text}`
    if (this._dialect === 'mysql') return sql`cast(${held} as binary) = cast(${text} as binary)`
    return sql`${held} = ${text} collate binary`
  }

  /** Deduplicated IDs of the subject's active *unscoped* roles; scoped ones come from `getSubjectScopedRoles`. */
  async getSubjectRoles(subjectId: string, _opts?: IamAdapter.IReadOptions): Promise<TRole[]> {
    // Before the query, so a grant is live here only if it was live when `getSubjectGrantBoundary` read the clock.
    const now = Date.now()
    if (!this._charsetOk) await this._assertCharset()
    const rows = await this._subjectAssignmentRows(subjectId)
    return [
      ...new Set(
        rows.filter((r) => r.scope == null && this._isActive(r, now)).map((r) => iamAsRoleLiteral<TRole>(r.roleId)),
      ),
    ]
  }

  /** The subject's active scoped assignments as `(role, scope, attributes?)`; unscoped rows are excluded. */
  async getSubjectScopedRoles(
    subjectId: string,
    _opts?: IamAdapter.IReadOptions,
  ): Promise<IamRequest.IScopedRole<TRole, TScope>[]> {
    // Before the query, as in `getSubjectRoles`.
    const now = Date.now()
    if (!this._charsetOk) await this._assertCharset()
    const rows = await this._subjectAssignmentRows(subjectId)
    // Narrow per row: a `filter` predicate does not narrow `r.scope`, and a `null` must never pass as a scope.
    const out: IamRequest.IScopedRole<TRole, TScope>[] = []
    for (const r of rows) {
      if (r.scope === null || r.scope === undefined || !this._isActive(r, now)) continue
      const attributes = this._parseAssignmentAttributes(r)
      out.push({
        role: iamAsRoleLiteral<TRole>(r.roleId),
        scope: iamAsScopeLiteral<TScope>(r.scope),
        ...(attributes !== undefined && { attributes }),
      })
    }
    return out
  }

  /** The terms of the grant a call asks for, at `now`. */
  private _askedTerms(opts: IamAdapter.IAssignOptions | undefined, now: number): IGrantTerms {
    const startsAt = opts?.startsAt?.getTime() ?? null
    // `null` is no bag, as the insert writes it: a JSON body or a plain JS caller can send it.
    const attributes = opts?.attributes == null ? {} : JSON.parse(JSON.stringify(opts.attributes))
    return { attributes, expiresAt: opts?.expiresAt?.getTime() ?? null, startsAt: this._startAt(startsAt, now) }
  }

  /** The terms of a stored grant, at `now`. A bag it cannot read is {@link UNREADABLE_BAG}. */
  private _storedTerms(row: IamDrizzle.AssignmentRow, now: number): IGrantTerms {
    const expiresAt = epochMs(row.expiresAt)
    let attributes: unknown = {}
    if (row.attributes !== null && row.attributes !== undefined) {
      try {
        attributes = iamNarrowAttributes(readJsonColumn(row.attributes)) ?? UNREADABLE_BAG
      } catch {
        attributes = UNREADABLE_BAG
      }
    }
    return {
      attributes,
      expiresAt: expiresAt === Number.POSITIVE_INFINITY ? null : expiresAt,
      startsAt: this._startAt(epochMs(row.startsAt), now),
    }
  }

  /** A start as it bears on `now`: one already reached, `-Infinity` among them, is no start. */
  private _startAt(startsAt: number | null, now: number): number | null {
    return startsAt === null || startsAt <= now ? null : startsAt
  }

  /** The fields in which two grants differ. A bound is compared to what its column keeps: see {@link boundUnitMs}. */
  private _termsDiffer(a: IGrantTerms, b: IGrantTerms): GrantField[] {
    const fields: GrantField[] = []
    const same = (x: number | null, y: number | null, column: unknown) =>
      x === y || (x !== null && y !== null && Math.abs(x - y) < boundUnitMs(column, this._dialect))
    if (!same(a.startsAt, b.startsAt, this._t.assignments.startsAt)) fields.push('startsAt')
    if (!same(a.expiresAt, b.expiresAt, this._t.assignments.expiresAt)) fields.push('expiresAt')
    if (!sameJson(a.attributes, b.attributes)) fields.push('attributes')
    return fields
  }

  /**
   * Throws `IAM_ASSIGN_GRANT_HELD` when `row`, the grant stored at the call's `(subject, role, scope)`, is not the grant
   * `opts` asks for. An option the call leaves out asks for none: no start, no end, no bag.
   * SECURITY: the insert skips a held grant, so its window and bag were dropped and the call reported success. A grant
   * cut short kept granting, and a ban made permanent still lapsed.
   */
  private _refuseHeldOtherwise(
    row: IamDrizzle.AssignmentRow,
    opts: IamAdapter.IAssignOptions | undefined,
    now: number,
    index?: number,
  ): void {
    const fields = this._termsDiffer(this._storedTerms(row, now), this._askedTerms(opts, now))
    if (fields.length > 0) {
      throwIamError('IAM_ASSIGN_GRANT_HELD', { adapter: 'drizzle', fields, ...(index !== undefined && { index }) })
    }
  }

  /**
   * Grants a role, optionally scoped, time-bounded and attributed. An exact repeat of a held grant, active or with its
   * start still ahead, is a no-op; one that asks for another window or other attributes throws `IAM_ASSIGN_GRANT_HELD`
   * and writes nothing. A grant whose end has passed is cleared first, so the grant is not silently blocked by its own
   * expired predecessor.
   * SECURITY: a grant the column stores under another spelling of its role or scope, as `citext` or `uuid` do, is
   * refused with `IAM_ENGINE_PARAM_INVALID` (`reason: 'collides'`): the engine would never match it. One the call wrote
   * is deleted first.
   */
  async assignRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IAssignOptions): Promise<void> {
    const writer = this._writer()
    if (writer !== this) return await writer.assignRole(subjectId, roleId, scope, opts)
    iamAssertAssignableScope('drizzle', scope)
    iamAssertValidAssignWindow('drizzle', opts)
    this._assertGrantFits(subjectId, roleId, scope, opts)
    if (!this._charsetOk) await this._assertCharset()
    await this._refusingUnknownRole(async () => {
      iamAssertRoleExists('drizzle', await this._roleIsStored(roleId))
      await this._refuseOtherSpellingOfSubject(subjectId)
      const now = Date.now()
      const found = await this._findAssignment(subjectId, roleId, scope)
      if (found.otherSpelling !== undefined) iamRefuseOtherSpelling(found.otherSpelling)
      const existing = found.row
      if (existing && !this._hasEnded(existing, now)) {
        this._refuseHeldOtherwise(existing, opts, now)
        return
      }
      if (existing) {
        await this._db.delete(this._t.assignments).where(this._eq(this._t.assignments.id, existing.id))
      }
      const statement = this._insertOrSkip(this._t.assignments, {
        subjectId,
        roleId,
        scope: scope ?? null,
        startsAt: opts?.startsAt ?? null,
        expiresAt: opts?.expiresAt ?? null,
        attributes: opts?.attributes ? this._encodeJson(this._t.assignments.attributes, opts.attributes) : null,
        // Spread rather than written as null, so a table without the column is untouched unless an actor is named.
        ...(opts?.actor !== undefined && { createdBy: opts.actor }),
      })
      // INFO: MySQL has no `RETURNING`. Elsewhere only the ids come back: a time column the driver hands over as text
      // this schema cannot read would fail the call after the write landed.
      const written = this._dialect === 'mysql' ? [] : returnedTriples(await statement.returning(this._keyColumns()))
      if (this._dialect === 'mysql') await statement
      await this._refuseWrittenOtherwise([{ roleId, scope: scope ?? null }], written)
      // SECURITY: a writer that stored this grant after the read above made the insert skip. Read once more.
      if (written.length === 0) await this._checkStoredGrant(subjectId, roleId, scope, opts, now)
    })
    await this._refuseIfRoleGone([roleId])
  }

  /** The columns a grant's `RETURNING` names: its id, where the table has one, and its key. */
  private _keyColumns(): Record<string, unknown> {
    const { id, roleId, scope, subjectId } = this._t.assignments
    return id === undefined ? { roleId, scope, subjectId } : { id, roleId, scope, subjectId }
  }

  /**
   * Deletes each grant in `written` that no row of `asked` names with its very role and scope, and then refuses the call
   * with the parameter the store spelled otherwise.
   * SECURITY: a `uuid` column keeps `ORG-1-UUID` in lower case, and the engine, which matches scopes exactly, never
   * applied the grant so stored.
   */
  private async _refuseWrittenOtherwise(
    asked: readonly { readonly roleId: string; readonly scope: string | null }[],
    written: readonly ReturnedTriple[],
  ): Promise<void> {
    const named = new Set(asked.map((a) => JSON.stringify([a.roleId, a.scope])))
    const other = written.filter((w) => !named.has(JSON.stringify([w.roleId, w.scope])))
    if (other.length === 0) return
    await this._deleteWritten(other)
    const spelledRole = other.some((w) => !asked.some((a) => a.roleId === w.roleId))
    iamRefuseOtherSpelling(spelledRole ? 'roleId' : 'scope')
  }

  /**
   * Deletes the grants in `written`, which this call stored, by their ids where the table has them, else by their key.
   * A grant with no scope and no id is left without `ops.isNull`, which alone tells it from the scoped grants.
   */
  private async _deleteWritten(written: readonly ReturnedTriple[]): Promise<void> {
    const t = this._t.assignments
    for (const w of written) {
      if (w.id !== undefined && t.id !== undefined) {
        await this._db.delete(t).where(this._eq(t.id, w.id))
        continue
      }
      const scoped = w.scope === null ? this._isNull?.(t.scope) : this._eq(t.scope, w.scope)
      if (scoped === undefined) continue
      await this._db
        .delete(t)
        .where(this._and(this._eq(t.subjectId, w.subjectId), this._eq(t.roleId, w.roleId), scoped))
    }
  }

  /** Whether a role is stored under exactly `id`. */
  private async _roleIsStored(id: string, lock?: 'share' | 'update'): Promise<boolean> {
    return (await this._selectExact(this._t.roles, 'id', id, 'skip', lock)) !== undefined
  }

  /** Deletes every grant of `roleId`, in every scope and for every subject, or those `where` names. */
  private async _dropGrantsOf(roleId: string, where?: SQLWrapper): Promise<void> {
    await this._db.delete(this._t.assignments).where(where ?? this._eq(this._t.assignments.roleId, roleId))
  }

  /**
   * Reads the roles of grants just stored once more, and refuses the write if one is gone, with the grants of it and
   * the grants in `written`, the rest this call stored.
   * SECURITY: a role deleted between the read before the write and the write itself leaves a grant without a role where
   * no foreign key refuses it, and the grant goes to its holder again with a role created later under that id. Read
   * after the write, the role is either still stored, so its delete takes the grant with it, or gone, so it goes here.
   * A refused batch keeps none of its grants: they were stored with no event, by a call that failed.
   */
  private async _refuseIfRoleGone(roleIds: Iterable<string>, written: readonly ReturnedTriple[] = []): Promise<void> {
    let gone = false
    for (const roleId of roleIds) {
      if (await this._roleIsStored(roleId)) continue
      await this._dropGrantsOf(roleId)
      gone = true
    }
    if (gone) await this._deleteWritten(written)
    iamAssertRoleExists('drizzle', !gone)
  }

  /**
   * Runs a write and turns a `fk_iam_assignments_role` violation into the shared unknown-role error, keeping `cause`.
   * NOTE: the read before the write refuses a role that is not stored where the database checks no foreign key, and the
   * key still refuses a role deleted between the two. drizzle hides the constraint under `Failed query`.
   */
  private async _refusingUnknownRole<T>(write: () => Promise<T>): Promise<T> {
    try {
      return await write()
    } catch (err) {
      // An index of a table of your own that the check before the write does not know refuses a long key so.
      if (hasSqlState(err, PG_INDEX_ROW_TOO_LARGE)) {
        const refusal = fail('IAM_ENGINE_PARAM_INVALID', { name: 'subjectId, roleId, scope', reason: 'too-long' })
        refusal.cause = err
        throw refusal
      }
      if (!iamIsForeignKeyViolation(err)) throw err
      throw iamUnknownRoleError('drizzle', err)
    }
  }

  /**
   * Removes the subject's assignment of `roleId`; with no `scope`, removes it in every scope. Refuses, before the
   * delete, a revoke under another spelling of a grant the subject holds: see `_refuseRevokesOfOtherSpelling`.
   */
  async revokeRole(subjectId: string, roleId: TRole, scope?: TScope): Promise<void> {
    const writer = this._writer()
    if (writer !== this) return await writer.revokeRole(subjectId, roleId, scope)
    iamAssertAssignableScope('drizzle', scope, 'lookup')
    if (!this._charsetOk) await this._assertCharset()
    await this._refuseRevokesOfOtherSpelling([{ roleId, scope, subjectId }])
    await this._db.delete(this._t.assignments).where(await this._grantAsListed(subjectId, roleId, scope))
  }

  /**
   * Refuses, before any delete, a revoke that names no grant its subject holds while the subject holds one under another
   * spelling of the role or the scope, with `IAM_ENGINE_PARAM_INVALID` (`reason: 'collides'`) naming `roleId` or `scope`.
   * A revoke of a grant held under no spelling stays a quiet no-op. A column that takes the two spellings for one, as a
   * `citext` or `collate nocase` column of your own does, reaches the grant, so that revoke goes on.
   * SECURITY: such a revoke removed nothing and said nothing, so the caller took the grant for gone while it kept
   * answering. See `iamRefuseRevokeOfOtherSpelling`.
   * PERF: one read of the subjects' grants per run of `GRANTS_PER_DELETE` of them, and one more for each revoke such a
   * spelling is found for.
   */
  private async _refuseRevokesOfOtherSpelling(rows: readonly IamAdapter.ITripleRow<TRole, TScope>[]): Promise<void> {
    const t = this._t.assignments
    const held = new Map<string, IamHeldGrant[]>(rows.map((r) => [r.subjectId, []]))
    const or = this._or
    for (const run of chunksOf([...held.keys()], or ? GRANTS_PER_DELETE : 1)) {
      const parts = run.map((id) => this._eq(t.subjectId, id))
      const where = or && parts.length > 1 ? (or(...parts) as SQLWrapper) : (parts[0] as SQLWrapper)
      // The key columns only: a bound a session prints in a DateStyle the adapter cannot read must not stop a revoke.
      const found: { roleId: unknown; scope: unknown; subjectId: unknown }[] = await this._db
        .select({ roleId: t.roleId, scope: t.scope, subjectId: t.subjectId })
        .from(t)
        .where(where)
      for (const row of found) {
        // Each by the subject it names exactly; a spelling only a column of your own folds reaches it at the delete.
        const grants = run.find((id) => iamIsExactId(row.subjectId, id))
        if (grants === undefined) continue
        held.get(grants)?.push({ role: String(row.roleId), scope: row.scope == null ? null : String(row.scope) })
      }
    }
    for (const r of rows) {
      const reach = iamRevokeReach(held.get(r.subjectId) ?? [], r.roleId, r.scope)
      if (reach !== 'roleId' && reach !== 'scope') continue
      const reached: unknown[] = await this._db
        .select({ roleId: t.roleId })
        .from(t)
        .where(await this._grantAsListed(r.subjectId, r.roleId, r.scope))
      if (reached.length === 0) iamRefuseOtherSpelling(reach)
    }
  }

  /**
   * The grant `(subjectId, roleId, scope?)` as {@link IamDrizzleAdapter._asListed} reaches it; no `scope`, any scope.
   * With `at`, the grant at one scope of a move, so no `scope` is the unscoped grant, and `at` names the scope.
   * Refuses one that reaches two stored forms of an id: see {@link IamDrizzleAdapter._assertOneForm}.
   */
  private async _grantAsListed(
    subjectId: string,
    roleId: string,
    scope: string | undefined,
    at?: 'fromScope' | 'toScope',
  ): Promise<SQLWrapper> {
    const table = this._t.assignments
    const asked: [ListedKey, string, string][] = [
      ['subjectId', subjectId, 'subjectId'],
      ['roleId', roleId, 'roleId'],
    ]
    if (scope !== undefined) asked.push(['scope', scope, at ?? 'scope'])
    const conditions: SQLWrapper[] = []
    const loose: [ListedKey, string][] = []
    for (const [key, text, name] of asked) {
      const match = await this._asListed(table, key, text)
      conditions.push(match.where)
      if (match.loose) loose.push([key, name])
    }
    if (scope === undefined && at !== undefined && this._isNull) conditions.push(this._isNull(table.scope))
    const where = this._and(...conditions) as SQLWrapper
    await this._assertOneForm(table, where, loose)
    return where
  }

  /**
   * Grants every row in multi-row inserts, as many rows to each as its bound parameters allow; an exact repeat of a
   * held grant is skipped and an elapsed one is cleared first, like {@link IamDrizzleAdapter.assignRole}. A row that
   * asks for another window or other attributes than its held grant, or than an earlier row of the same grant, throws
   * `IAM_ASSIGN_GRANT_HELD` before any write. On Postgres and SQLite two rows are the same grant when the subject column
   * takes their subjects for one, as a `citext` or `collate nocase` column of your own does.
   * A batch refused after its inserts, as for a role deleted meanwhile, deletes the grants it stored. The batch runs in
   * one transaction where one opens: see {@link IamDrizzleAdapter._atomically}. There each role is read with a lock,
   * `FOR SHARE` on Postgres and `FOR UPDATE` on MySQL, so a role deleted meanwhile waits for the commit and takes the
   * batch's grants with it; on MySQL two batches over one role wait for each other. The roles are read again once that
   * transaction commits, and a role then gone takes the batch's grants away in statements after the commit, not
   * atomically. On MySQL, which names no rows it inserted, only the grants of the role gone go: the batch's grants of
   * roles still stored stay, as they cannot be told from another writer's. The lock makes that rare.
   * WARN: on a transaction of yours, `withClient(tx)`, the roles are read before your commit, so a role another
   * connection deletes meanwhile leaves the grants without one, unless the table has a foreign key on the role, as the
   * shipped schemas' `fk_iam_assignments_role` is.
   * @returns Indices of rows this call inserted (read via `RETURNING`), or `null` on MySQL.
   */
  async assignRoleMany(rows: readonly IamAdapter.IAssignRow<TRole, TScope>[]): Promise<readonly number[] | null> {
    const writer = this._writer()
    if (writer !== this) return await writer.assignRoleMany(rows)
    for (const r of rows) {
      iamAssertAssignableScope('drizzle', r.scope)
      iamAssertValidAssignWindow('drizzle', r.opts)
      this._assertGrantFits(r.subjectId, r.roleId, r.scope, r.opts)
    }
    if (rows.length === 0) return []
    const inserts = Math.ceil(rows.length / this._grantsPerInsert())
    const done = await this._atomically(
      rows,
      inserts,
      (adapter) => adapter._assignMany(rows),
      // SECURITY: read only inside the transaction, a role another connection deleted as the batch committed, whose
      // delete could not see the batch's rows, left grants with no role where no foreign key refuses them, and they
      // went to their holders again with a role created later under that id. The lock on each role read closes that;
      // this read after the commit, as `assignRole` makes, is for a driver or proxy where the lock does not hold. The
      // grants of a role gone go, and so do the other rows this call stored, in statements after the commit, so not
      // atomically.
      (result) => this._refuseIfRoleGone(new Set<string>(rows.map((r) => r.roleId)), result.stored),
    )
    return done.written
  }

  /** Rows one multi-row insert of grants takes: as many as its bound parameters allow, one to each column. */
  private _grantsPerInsert(): number {
    return Math.max(1, Math.floor(PARAMS_PER_STATEMENT[this._dialect] / Object.keys(this._t.assignments).length))
  }

  /** Whether this adapter is on a transaction a batch of its own opened: see {@link IamDrizzleAdapter._atomically}. */
  private _inOwnTransaction = false

  /**
   * Runs `write`, a batch of `rows` in `statements` statements, in one transaction of this adapter's db, a savepoint
   * inside one of yours, so a check sees all of it or none, and a failure part-way leaves nothing written.
   * Where none opens, as on SQLite, whose better-sqlite3 and bun:sqlite drivers refuse an async transaction callback,
   * and on a driver that opens none, as neon-http and the Postgres proxy, a batch in more than one statement that gives
   * one subject more than one role is refused before any write, with `IAM_ENGINE_BATCH_NOT_ATOMIC`, as the engine
   * refuses it over an adapter with no batch form, and on MySQL so is any batch of more than one row; on a transaction
   * of yours, as `withClient(tx)` makes, it runs.
   * `committed` runs on this adapter once a transaction this call opened has committed, and only then.
   * SECURITY: a batch in more than one statement, as one over a statement's bound parameters or a revoke with no
   * `ops.or`, let a check between two of them see a grant without the ban beside it.
   * WARN: on a transaction of yours, what `committed` reads after a commit is read before yours: a role another
   * connection deletes meanwhile, where the table has no foreign key on the role, leaves the grants without one. The
   * shipped schemas' `fk_iam_assignments_role` closes that.
   */
  private async _atomically<T>(
    rows: readonly { readonly subjectId: string; readonly roleId: string }[],
    statements: number,
    write: (adapter: IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType>) => Promise<T>,
    committed?: (value: T) => Promise<void>,
  ): Promise<T> {
    if (this._inOwnTransaction) return await write(this)
    const transaction: unknown = this._dialect === 'sqlite' ? undefined : Reflect.get(this._db, 'transaction')
    if (typeof transaction === 'function') {
      let started = false
      let value: T | undefined
      try {
        value = await Reflect.apply(transaction, this._db, [
          (tx: unknown) => {
            started = true
            const bound = this.withClient(tx)
            bound._inOwnTransaction = true
            bound._charsetOk = this._charsetOk
            return write(bound)
          },
        ])
      } catch (err) {
        // A driver that opens no transaction refuses before the callback runs, and nothing is written.
        if (started) throw err
      }
      if (started) {
        await committed?.(value as T)
        return value as T
      }
    }
    // A drizzle transaction has `rollback`; a database has not.
    const onTransaction = typeof Reflect.get(this._db, 'rollback') === 'function'
    // SECURITY: on MySQL, which names no rows it inserted, a batch refused after its writes, as by a grant another
    // writer raced in, left them live while the call threw and sent no event, with no safe way to take them back.
    const alone = this._dialect === 'mysql' && rows.length > 1 ? rows[0]?.subjectId : undefined
    const shared = onTransaction ? undefined : (alone ?? (statements > 1 ? iamSubjectWithManyRoles(rows) : undefined))
    if (shared !== undefined) {
      throwIamError('IAM_ENGINE_BATCH_NOT_ATOMIC', { constraint: IAM_NOT_ATOMIC_CONSTRAINT, subjectId: shared })
    }
    return await write(this)
  }

  /**
   * The body of {@link IamDrizzleAdapter.assignRoleMany}, after its checks: the indices of the rows it inserted, or
   * `null` on MySQL, and the grants it stored, none on MySQL.
   */
  private async _assignMany(
    rows: readonly IamAdapter.IAssignRow<TRole, TScope>[],
  ): Promise<{ readonly written: readonly number[] | null; readonly stored: readonly ReturnedTriple[] }> {
    const roleIds = new Set<string>(rows.map((r) => r.roleId))
    if (!this._charsetOk) await this._assertCharset()
    // SECURITY: on a transaction this batch opened, each role is read with a lock, so a `deleteRole` on another
    // connection waits at its delete of the role until the batch commits, and its second sweep of the grants then takes
    // the batch's. Unlocked, the role was gone before the commit, that delete could not see the batch's rows, and on a
    // table with no foreign key on the role they stayed with no role. `FOR SHARE` on Postgres; `FOR UPDATE` on MySQL,
    // as MySQL 5.7 and MariaDB have no `FOR SHARE`, so there two batches over one role wait for each other.
    const lock = !this._inOwnTransaction ? undefined : this._dialect === 'pg' ? 'share' : 'update'
    for (const roleId of roleIds) {
      iamAssertRoleExists('drizzle', await this._roleIsStored(roleId, lock))
    }
    const subjectIds = [...new Set(rows.map((r) => r.subjectId))]
    for (const subjectId of subjectIds) await this._refuseOtherSpellingOfSubject(subjectId)
    await this._refuseFoldedTogether(subjectIds)
    // SECURITY: an exact key let `alice` with a one-hour window and `ALICE` with none through to the insert, on a column
    // that takes them for one subject, and the second was refused after the first was stored.
    const subjectAs = await this._asColumnCompares(this._t.assignments.subjectId, subjectIds)
    const now = Date.now()
    const firstOf = new Map<string, IamAdapter.IAssignRow<TRole, TScope>>()
    for (const [index, r] of rows.entries()) {
      const key = JSON.stringify([subjectAs(r.subjectId), r.roleId, r.scope ?? null])
      const first = firstOf.get(key)
      if (first === undefined) firstOf.set(key, r)
      else {
        const fields = this._termsDiffer(this._askedTerms(first.opts, now), this._askedTerms(r.opts, now))
        if (fields.length > 0) throwIamError('IAM_ASSIGN_GRANT_HELD', { adapter: 'drizzle', fields, index })
      }
    }
    // Every row is read and checked before the first write, so a refusal leaves the batch unwritten.
    const existing: (IamDrizzle.AssignmentRow | undefined)[] = []
    for (const [index, r] of rows.entries()) {
      const found = await this._findAssignment(r.subjectId, r.roleId, r.scope)
      if (found.otherSpelling !== undefined) iamRefuseOtherSpelling(found.otherSpelling)
      if (found.row && !this._hasEnded(found.row, now)) this._refuseHeldOtherwise(found.row, r.opts, now, index)
      existing.push(found.row)
    }
    const cleared = new Set<unknown>()
    for (const row of existing) {
      if (!row || !this._hasEnded(row, now) || cleared.has(row.id)) continue
      cleared.add(row.id)
      await this._db.delete(this._t.assignments).where(this._eq(this._t.assignments.id, row.id))
    }
    // A multi-row insert takes its column list from the value objects, so if any row names an actor, every row
    // carries `createdBy` (null where it has none).
    const anyActor = rows.some((r) => r.opts?.actor !== undefined)
    const values = rows.map((r) => ({
      subjectId: r.subjectId,
      roleId: r.roleId,
      scope: r.scope ?? null,
      startsAt: r.opts?.startsAt ?? null,
      expiresAt: r.opts?.expiresAt ?? null,
      attributes: r.opts?.attributes ? this._encodeJson(this._t.assignments.attributes, r.opts.attributes) : null,
      ...(anyActor && { createdBy: r.opts?.actor ?? null }),
    }))
    // SECURITY: one statement over SQLite's 32,766 bound parameters, or the 65,535 of Postgres and MySQL, failed with
    // the driver's error after the elapsed grants above were cleared. Every column of the table may take one.
    const perInsert = this._grantsPerInsert()
    // INFO: MySQL has no `RETURNING`; `null` tells the engine to leave `changed` unset.
    if (this._dialect === 'mysql') {
      // NOTE: with no `RETURNING`, the rows this call stored cannot be told from another writer's identical ones, which
      // the insert skips, so none is named: a refusal drops only the grants of a role gone, whoever wrote them. Inside
      // the batch's own transaction a refusal rolls the rest back.
      for (const part of chunksOf(values, perInsert)) {
        await this._refusingUnknownRole(() => Promise.resolve(this._insertOrSkip(this._t.assignments, part)))
      }
      await this._refuseIfRoleGone(roleIds)
      await this._refuseRacedGrants(rows, existing, null, now)
      return { stored: [], written: null }
    }
    // Only the ids: a time column the driver hands over as text this schema cannot read would fail the call after
    // the write landed.
    const written: number[] = []
    const stored: ReturnedTriple[] = []
    try {
      for (let at = 0; at < values.length; at += perInsert) {
        const statement = this._insertOrSkip(this._t.assignments, values.slice(at, at + perInsert))
        const returned = returnedTriples(await this._refusingUnknownRole(() => statement.returning(this._keyColumns())))
        stored.push(...returned)
        for (const k of await this._creditGrants(rows.slice(at, at + perInsert), returned)) written.push(at + k)
      }
      await this._refuseIfRoleGone(roleIds)
      await this._refuseWrittenOtherwise(
        rows.map((r) => ({ roleId: r.roleId, scope: r.scope ?? null })),
        stored,
      )
      await this._refuseRacedGrants(rows, existing, written, now)
    } catch (err) {
      await this._deleteWritten(stored).catch(() => undefined)
      throw err
    }
    return { stored, written }
  }

  /**
   * Indices into `asked` of the rows `returned`, the grants one insert stored, account for. A grant is credited to the
   * first row of its subject, role and scope; `r.scope ?? null` matches the stored column, keeping an unscoped row
   * distinct from the `''` scope.
   * SECURITY: a grant `RETURNING` names in another spelling of its subject, as a `uuid` column keeps `ABC` in lower
   * case, is credited by the column's own comparison, else an audit log that follows `changed` recorded nothing.
   */
  private async _creditGrants(
    asked: readonly IamAdapter.IAssignRow<TRole, TScope>[],
    returned: readonly ReturnedTriple[],
  ): Promise<number[]> {
    const same = (as: (id: string) => string) => (r: IamAdapter.IAssignRow<TRole, TScope>, t: ReturnedTriple) =>
      as(r.subjectId) === as(t.subjectId) && r.roleId === t.roleId && (r.scope ?? null) === t.scope
    const credited = creditWrites(
      asked,
      returned,
      same((id) => id),
    )
    if (credited.length === returned.length) return credited
    const subjects = [...new Set([...asked.map((r) => r.subjectId), ...returned.map((t) => t.subjectId)])]
    return creditWrites(asked, returned, same(await this._asColumnCompares(this._t.assignments.subjectId, subjects)))
  }

  /**
   * How `column` of the assignments table compares `texts`: each maps to the first of them it takes for the same
   * value. Identity on MySQL, which compares ids in JavaScript, and for fewer than two texts.
   * PERF: one statement on Postgres and SQLite for two or more texts: see {@link IamDrizzleAdapter._foldedTogether}.
   */
  private async _asColumnCompares(column: SQLWrapper, texts: readonly string[]): Promise<(text: string) => string> {
    const distinct = [...new Set(texts)]
    if (this._exactIds || distinct.length < 2) return (text) => text
    const groups = await this._foldedTogether(this._t.assignments, column, distinct)
    const as = new Map(distinct.map((text, i) => [text, distinct[groups[i] ?? i] ?? text]))
    return (text) => as.get(text) ?? text
  }

  /**
   * Reads once more each row the insert skipped where no grant was held before it, and refuses one now held
   * otherwise. `written` are the rows `RETURNING` named; `null`, as on MySQL, reads every such row.
   * SECURITY: a writer that stored the grant after the reads before the insert made the insert skip it.
   */
  private async _refuseRacedGrants(
    rows: readonly IamAdapter.IAssignRow<TRole, TScope>[],
    existing: readonly (IamDrizzle.AssignmentRow | undefined)[],
    written: readonly number[] | null,
    now: number,
  ): Promise<void> {
    const landed = new Set(written)
    for (const [index, r] of rows.entries()) {
      const before = existing[index]
      if (landed.has(index) || (before && !this._hasEnded(before, now))) continue
      await this._checkStoredGrant(r.subjectId, r.roleId, r.scope, r.opts, now, index)
    }
  }

  /**
   * Revokes every row with `DELETE ... WHERE a OR b`, for each run of `GRANTS_PER_DELETE` rows, or one delete per row
   * without `ops.or`. A row with no `scope` revokes the role in every scope. The batch runs in one transaction where one
   * opens: see {@link IamDrizzleAdapter._atomically}.
   * @returns Indices of rows that removed a grant (read via `RETURNING`), or `null` on MySQL.
   */
  async revokeRoleMany(rows: readonly IamAdapter.ITripleRow<TRole, TScope>[]): Promise<readonly number[] | null> {
    const writer = this._writer()
    if (writer !== this) return await writer.revokeRoleMany(rows)
    for (const r of rows) iamAssertAssignableScope('drizzle', r.scope, 'lookup')
    if (rows.length === 0) return []
    const deletes = this._or ? Math.ceil(rows.length / GRANTS_PER_DELETE) : rows.length
    return await this._atomically(rows, deletes, (adapter) => adapter._revokeMany(rows))
  }

  /** The body of {@link IamDrizzleAdapter.revokeRoleMany}, after its checks. */
  private async _revokeMany(rows: readonly IamAdapter.ITripleRow<TRole, TScope>[]): Promise<readonly number[] | null> {
    if (!this._charsetOk) await this._assertCharset()
    await this._refuseRevokesOfOtherSpelling(rows)
    const conditions: SQLWrapper[] = []
    for (const r of rows) conditions.push(await this._grantAsListed(r.subjectId, r.roleId, r.scope))
    const or = this._or
    // SECURITY: SQLite refused an `OR` of more than about 1,000 grants, and Postgres one over its parameter limit, with
    // the driver's error. Crediting is per statement, as before.
    const runs = chunksOf([...rows.keys()], or ? GRANTS_PER_DELETE : 1)
    const whereOf = (run: readonly number[]): SQLWrapper => {
      const parts = run.map((i) => conditions[i]).filter((c) => c !== undefined)
      return or && parts.length > 1 ? (or(...parts) as SQLWrapper) : (parts[0] as SQLWrapper)
    }

    // INFO: MySQL has no `RETURNING` on `DELETE`.
    if (this._dialect === 'mysql') {
      for (const run of runs) await this._db.delete(this._t.assignments).where(whereOf(run))
      return null
    }

    const credited: number[] = []
    for (const run of runs) {
      // Only the ids, for the reason `assignRoleMany` gives.
      const gone = returnedTriples(
        await this._db.delete(this._t.assignments).where(whereOf(run)).returning(this._keyColumns()),
      )
      const asked = run.map((i) => rows[i]).filter((r) => r !== undefined)
      for (const k of await this._creditRevokes(asked, gone)) credited.push(run[k] ?? k)
    }
    return credited.sort((a, b) => a - b)
  }

  /**
   * Indices into `asked` of the rows that account for `gone`, the grants one delete removed. A row with no scope is
   * credited before the scoped ones, since it covers them; a scoped one only with its own (`''` is not `null`).
   * SECURITY: a grant the delete matched in another spelling of its subject, role or scope, as a `citext`,
   * `collate nocase` or `uuid` column does, is credited by that column's own comparison, else an audit log that
   * follows `changed` recorded nothing for it.
   */
  private async _creditRevokes(
    asked: readonly IamAdapter.ITripleRow<TRole, TScope>[],
    gone: readonly ReturnedTriple[],
  ): Promise<number[]> {
    const order = [...asked.keys()].sort(
      (a, b) => Number(asked[a]?.scope !== undefined) - Number(asked[b]?.scope !== undefined),
    )
    const ordered = order.map((i) => asked[i]).filter((r) => r !== undefined)
    type As = (text: string) => string
    const credit = (subject?: As, role?: As, scope?: As): number[] =>
      creditWrites(ordered, gone, (r, t) => {
        const same = (got: string, want: string, as?: As) =>
          readsBackAs(got, want) || (as !== undefined && as(got) === as(want))
        return (
          same(t.subjectId, r.subjectId, subject) &&
          same(t.roleId, r.roleId, role) &&
          (r.scope === undefined || (t.scope !== null && same(t.scope, r.scope, scope)))
        )
      }).map((k) => order[k] ?? k)
    const credited = credit()
    if (credited.length === gone.length) return credited
    const t = this._t.assignments
    const scopes = [...asked.map((r) => r.scope), ...gone.map((g) => g.scope)].filter((x) => typeof x === 'string')
    return credit(
      await this._asColumnCompares(t.subjectId, [...asked.map((r) => r.subjectId), ...gone.map((g) => g.subjectId)]),
      await this._asColumnCompares(t.roleId, [...asked.map((r) => r.roleId), ...gone.map((g) => g.roleId)]),
      await this._asColumnCompares(t.scope, scopes),
    )
  }

  /**
   * Moves `(subjectId, roleId, fromScope)` to `toScope` in place. If `toScope` already holds the grant, active or with
   * its start still ahead, the source row is dropped when the two grants have the same window and bag, and the move is
   * refused with `IAM_ASSIGN_GRANT_HELD`, naming the fields, when they differ. A grant at `toScope` whose end has passed
   * is cleared and the source row moves into its place. A move to the scope the grant already has leaves the row as it
   * is, and records only the actor. So does a move to a scope its column takes for that one, such as `ORG-1` for
   * `org-1` where the column ignores case, except that the row takes the scope as asked. A move to no scope of a grant
   * that holds a bag is refused with `IAM_ASSIGN_OPTIONS_UNSUPPORTED`: no read returns the bag of a grant with no scope.
   * Returns `false` when nothing matches, or when the row was gone by the write, as after a racing revoke; the engine
   * then writes nothing. Throws `IAM_ENGINE_INVALID_CONFIG` without `ops.isNull`, which every move needs.
   * SECURITY: a held target used to take the moved grant's place whatever its window, so a ban ending tonight moved onto
   * a grant that never ends became that grant, and one booked ahead was cleared as elapsed.
   * SECURITY: on MySQL only a row of exactly this grant counts, for the reason {@link IamDrizzleAdapter._selectExact}
   * gives, so a grant stored only under another spelling reads as none. While the grant itself is stored, a grant of
   * another spelling at either scope is refused before anything is written: the `DELETE` and the `UPDATE` below compare
   * as the columns do, so they would move or drop it too. The grant being moved is not such a grant. Nor is the grant
   * as MySQL keeps it: a move from `org\uD800`, which the engine takes as a lookup, moves the grant kept at
   * `org\uFFFD`, as those writes reach it ({@link iamIsSameStoredId}).
   */
  async updateAssignmentScope(
    subjectId: string,
    roleId: TRole,
    fromScope: TScope | undefined,
    toScope: TScope | undefined,
    actor?: string,
  ): Promise<boolean> {
    const writer = this._writer()
    if (writer !== this) return await writer.updateAssignmentScope(subjectId, roleId, fromScope, toScope, actor)
    iamAssertAssignableScope('drizzle', fromScope, 'lookup')
    iamAssertAssignableScope('drizzle', toScope)
    assertWellFormedId('toScope', toScope)
    this._assertFits(this._t.assignments.scope, 'toScope', toScope)
    if (this._dialect === 'pg') iamAssertPgGrantKeyFits(subjectId, roleId, toScope)
    this._assertFits(this._t.assignments.updatedBy, 'actor', actor)
    // SECURITY: `false` reads as "no such grant", and the engine reported every move applied while the grant stayed.
    if (!this._isNull) {
      return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
        constraint: "updateAssignmentScope needs drizzle-orm's isNull: pass ops: { eq, and, isNull, or }",
        field: 'ops.isNull',
        got: 'undefined',
      })
    }
    if (!this._charsetOk) await this._assertCharset()
    // SECURITY: on Postgres and MySQL the move's reads and writes run in one transaction, a savepoint inside one of
    // yours, and its reads lock the rows they find (`FOR UPDATE`), so no revoke or grant lands between them.
    // WARN: not on SQLite, whose better-sqlite3 and bun:sqlite drivers refuse an async transaction callback, nor where
    // the driver opens none, as neon-http and the Postgres proxy: there a grant stored at the target between the reads
    // and the writes stays, as `_clearEnded` says. Run the move in `engine.withTransaction` to make it atomic there.
    const transaction: unknown = this._dialect === 'sqlite' ? undefined : Reflect.get(this._db, 'transaction')
    if (typeof transaction === 'function') {
      let started = false
      try {
        return await Reflect.apply(transaction, this._db, [
          (tx: unknown) => {
            started = true
            return this._lockingOn(tx)._moveScope(subjectId, roleId, fromScope, toScope, actor)
          },
        ])
      } catch (err) {
        // A driver that opens no transaction refuses before the callback runs, and nothing is written.
        if (started) throw err
      }
    }
    return await this._moveScope(subjectId, roleId, fromScope, toScope, actor)
  }

  /** Whether the move's reads lock the rows they find: on the adapter `_lockingOn` makes for its transaction. */
  private _lockReads = false

  /** This adapter on `tx`, a transaction the move opened, with its reads locking the rows they find. */
  private _lockingOn(tx: unknown): IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType> {
    const bound = this.withClient(tx)
    bound._lockReads = true
    bound._charsetOk = this._charsetOk
    return bound
  }

  /** The body of {@link IamDrizzleAdapter.updateAssignmentScope}, after its checks. */
  private async _moveScope(
    subjectId: string,
    roleId: TRole,
    fromScope: TScope | undefined,
    toScope: TScope | undefined,
    actor?: string,
  ): Promise<boolean> {
    // SECURITY: on SQLite the ids and scopes reach what a revoke reaches, the rows bun:sqlite wrote in 6.0.0 for half of
    // a surrogate pair too, and two stored forms of one are refused before any write. See `_asListed`.
    const fromCondition = await this._grantAsListed(subjectId, roleId, fromScope, 'fromScope')
    const source = await this._grantAt(fromCondition, subjectId, roleId, fromScope, 'fromScope')
    if (source.rows.length === 0) return false
    if (source.otherSpelling !== undefined) iamRefuseOtherSpelling(source.otherSpelling)
    const now = Date.now()
    // Each row at the source moves: a table of your own without the unique key can hold the grant twice there.
    const moving = source.rows.map((row) => this._storedTerms(row, now))
    if (toScope === undefined && moving.some((terms) => !sameJson(terms.attributes, {}))) {
      throwIamError('IAM_ASSIGN_OPTIONS_UNSUPPORTED', { adapter: 'drizzle', fields: ['attributes'] })
    }

    // SECURITY: at the scope the grant already has, the row at the target is the source row itself. Dropped as a
    // conflict, it would take the grant away, so the update below runs alone. A column that ignores case, such as
    // `citext`, `collate nocase` or a MySQL table not yet migrated, also answers a move from `org-1` to `ORG-1` with the
    // source row, so the rows at the target are told from it by the grant they store, not by the two scopes asked for.
    if (fromScope !== toScope) {
      const toCondition = await this._grantAsListed(subjectId, roleId, toScope, 'toScope')
      // SECURITY: each scope can hold one stored form of the subject or the role and the other scope another, as a row
      // bun:sqlite wrote and one kept as U+FFFD. The move would then take the target's grant as this one and drop the
      // source, leaving a grant of another stored form, which a check of the id may never read. Refused before any write.
      const listed: [ListedKey, string][] = []
      if (this._mayBeListed(subjectId)) listed.push(['subjectId', 'subjectId'])
      if (this._mayBeListed(roleId)) listed.push(['roleId', 'roleId'])
      await this._assertOneForm(this._t.assignments, sql`(${fromCondition}) or (${toCondition})`, listed)
      const target = await this._grantAt(toCondition, subjectId, roleId, toScope, 'toScope', source.rows)
      if (target.otherSpelling !== undefined) iamRefuseOtherSpelling(target.otherSpelling)
      // With a source row there, the column takes the two scopes for one: every row it finds there moves below.
      const conflicts = target.holdsSource ? [] : target.rows
      const held = conflicts.filter((row) => !this._hasEnded(row, now))
      if (held.length > 0) {
        // The target scope holds the grant: the same grant moves by dropping the source rows. One that differs from
        // any source row, on any row at either scope, is refused.
        const differ = new Set<GrantField>()
        for (const row of held) {
          const kept = this._storedTerms(row, now)
          for (const terms of moving) for (const field of this._termsDiffer(kept, terms)) differ.add(field)
        }
        const fields = GRANT_FIELDS.filter((field) => differ.has(field))
        if (fields.length > 0) throwIamError('IAM_ASSIGN_GRANT_HELD', { adapter: 'drizzle', fields })
        return await this._touched(this._db.delete(this._t.assignments).where(fromCondition))
      }
      // NOTE: the ended grants at the target go first, each alone, so the source rows can move into their place.
      // Should the source be gone by the update, no grant was lost: the ones cleared had ended.
      for (const row of conflicts) await this._clearEnded(row, toCondition)
    }

    const update = this._db
      .update(this._t.assignments)
      .set({ scope: toScope ?? null, ...(actor !== undefined && { updatedBy: actor }) })
      .where(fromCondition)
    return await this._touched(update, fromScope !== toScope)
  }

  /**
   * Runs an `UPDATE` or a `DELETE` of grants and says whether it touched a row: by `RETURNING` on Postgres and SQLite,
   * by `affectedRows` on MySQL. There `changes` says the statement changes each row it matches, so that no change
   * means no match; otherwise, or where the driver names no count, `true`.
   * SECURITY: a move that a revoke raced reported a grant at the new scope, and the engine an event for it.
   */
  private async _touched(statement: any, changes = true): Promise<boolean> {
    if (this._dialect !== 'mysql') return (await statement.returning(this._keyColumns())).length > 0
    const result: unknown = await statement
    const header: unknown = Array.isArray(result) ? result[0] : result
    const affected = typeof header === 'object' && header !== null ? Reflect.get(header, 'affectedRows') : undefined
    return typeof affected !== 'number' || !changes || affected > 0
  }

  /**
   * Every assignment row of exactly `(subjectId, roleId, scope)`, or of it as the store keeps it, among the rows `where`
   * matches, and on MySQL the parameter whose id another of those rows spells otherwise, if one does. Elsewhere every
   * row `where` matches is the grant.
   * With `sources`, a row that stores the same grant as one of them is left out of both, and `holdsSource` says one was
   * found: the column then takes this scope for the one the sources hold.
   * NOTE: every row, not the first: a table of your own without the unique key can hold the grant twice at one scope,
   * and another spelling of it, and the move checks each of them.
   */
  private async _grantAt(
    where: SQLWrapper | undefined,
    subjectId: string,
    roleId: string,
    scope: string | undefined,
    scopeName: 'fromScope' | 'toScope',
    sources: readonly IamDrizzle.AssignmentRow[] = [],
  ): Promise<{
    readonly rows: readonly IamDrizzle.AssignmentRow[]
    readonly otherSpelling: string | undefined
    readonly holdsSource: boolean
  }> {
    const query = this._db.select().from(this._t.assignments).where(where)
    // A builder without `for`, as SQLite's, takes no row lock.
    const locks = this._lockReads && typeof query.for === 'function'
    const found: IamDrizzle.AssignmentRow[] = await (locks ? query.for('update') : query)
    const rows: IamDrizzle.AssignmentRow[] = []
    let otherSpelling: string | undefined
    let holdsSource = false
    for (const candidate of found) {
      if (sources.some((source) => isSameStoredGrant(candidate, source))) {
        holdsSource = true
        continue
      }
      const other = this._exactIds
        ? grantSpelledOtherIn(candidate, subjectId, roleId, scope, scopeName, 'as-kept')
        : undefined
      if (other === undefined) rows.push(candidate)
      else otherSpelling ??= other
    }
    return { holdsSource, otherSpelling, rows }
  }

  /**
   * Deletes `row`, a grant at the move's target whose end had passed when it was read, and no other row: by its `id`
   * where the table has one, else by its key and the end it was read with.
   * SECURITY: a delete of every row at the target also erased a grant stored there between the move's reads and this
   * delete, such as a ban. That row has another `id`, or another end, and stays; the move's `UPDATE` then meets it at
   * the grant's unique key and fails rather than drop it.
   */
  private async _clearEnded(row: IamDrizzle.AssignmentRow, toCondition: SQLWrapper): Promise<void> {
    const t = this._t.assignments
    const which =
      t.id !== undefined && row.id !== undefined && row.id !== null
        ? this._eq(t.id, row.id)
        : this._eq(t.expiresAt, row.expiresAt)
    await this._db.delete(t).where(this._and(toCondition, which))
  }

  /**
   * The subject's attribute bag, or `{}` when none is stored.
   * SECURITY: a corrupt bag throws, so the engine fails closed.
   */
  async getSubjectAttributes(subjectId: string, _opts?: IamAdapter.IReadOptions): Promise<IamPrimitives.Attributes> {
    if (!this._charsetOk) await this._assertCharset()
    const stored = await this._readStoredAttributes(subjectId)
    if (!stored.ok) throw stored.error
    return stored.attrs
  }

  /** Reads and narrows the stored bag: a failed query rejects, a corrupt row resolves `{ ok: false }`. */
  private async _readStoredAttributes(subjectId: string): Promise<IStoredBag> {
    // A bag stored only under another spelling throws, so a check fails closed. The write refuses it on its own read.
    // WARN: so until the migration runs, a bag of another spelling denies this subject every check, RBAC-only ones too,
    // and its own writes, and another user can store one. Reading none instead could skip a deny.
    const row = await this._selectExact<IamDrizzle.AttrRow, 'subjectId'>(
      this._t.attrs,
      'subjectId',
      subjectId,
      'refuse-alone',
    )
    if (!row) return { ok: true, attrs: {} }
    const data = row.data
    if (typeof data === 'string') {
      let parsed: unknown
      try {
        parsed = JSON.parse(data)
      } catch (err) {
        // SECURITY: corruption is not "no attributes"; surface it so the engine fails closed.
        this._reportPolicyError(toError(err), subjectId)
        return {
          ok: false,
          error: fail('IAM_ATTRIBUTES_CORRUPT', { adapter: 'drizzle', subjectId, reason: 'parse-failed' }),
        }
      }
      // SECURITY: up to 6.0.0 the later of two equal keys won with no report, while SQLite's `json_set` and
      // `json_extract` act on the first, so `{"suspended":true,"suspended":false}` read as not suspended. Refused as a
      // bag that does not parse, which only a repair by hand ends. See `readJsonColumn`.
      const twice = iamDuplicateJsonKey(data)
      if (twice !== null) {
        this._reportPolicyError(
          new Error(`Attributes for "${subjectId}" have a ${iamDuplicateKeyReport(twice)}`),
          subjectId,
        )
        return {
          ok: false,
          error: fail('IAM_ATTRIBUTES_CORRUPT', { adapter: 'drizzle', subjectId, reason: 'parse-failed' }),
        }
      }
      return this._narrowStoredAttributes(parsed, subjectId)
    }
    // SECURITY: no `null -> {}` shortcut. `data` is NOT NULL, so `null` here is a stored `'null'::jsonb`, and `{}`
    // would disable every deny rule that tests an attribute. `_narrowStoredAttributes` refuses it.
    return this._narrowStoredAttributes(data ?? null, subjectId)
  }

  private _narrowStoredAttributes(value: unknown, subjectId: string): IStoredBag {
    const attrs = iamNarrowAttributes(value)
    if (attrs === null) {
      const got = value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value
      this._reportPolicyError(
        new Error(`Attributes for "${subjectId}" must be a JSON object of scalar values (got ${got})`),
        subjectId,
      )
      return {
        error: fail('IAM_ATTRIBUTES_CORRUPT', { adapter: 'drizzle', subjectId, reason: 'not-object' }),
        ok: false,
        stored: value,
      }
    }
    return { ok: true, attrs }
  }

  /**
   * Shallow-merges `attrs` into the subject's stored bag (upsert).
   * SECURITY: a stored bag the read refuses as corrupt is reported, and the write refused with its
   * `IAM_ATTRIBUTES_CORRUPT`, unless `attrs` names every key the read refuses: merged onto `{}`, a write of any key
   * dropped what the bag held, a `suspended` among it. Such a write keeps every key that reads. A bag that does not
   * parse, or is no object, is repaired by hand.
   * SECURITY: on drizzle's `withReplicas` the read goes to `$primary`, as every read a write depends on does: merged
   * onto the replica's bag, a write dropped the suspension the call before had written.
   * SECURITY: on Postgres with a `jsonb` column and `json: 'native'`, the merge runs in the upsert itself, `data || the
   * new keys`, so a write racing this one, a subject's first bag included, keeps its keys.
   */
  async setSubjectAttributes(
    subjectId: string,
    attrs: IamPrimitives.Attributes,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    const writer = this._writer()
    if (writer !== this) return await writer.setSubjectAttributes(subjectId, attrs, opts)
    // Refuse a non-object `attrs`, which would spread into per-character keys.
    iamAssertAttributesParam('drizzle', subjectId, attrs)
    assertWellFormedId('subjectId', subjectId)
    if (this._keepsMysqlJson(this._t.attrs.data)) iamAssertAttributeNumbersKept('drizzle', subjectId, attrs)
    this._assertFits(this._t.attrs.subjectId, 'subjectId', subjectId)
    if (this._dialect === 'pg') iamAssertPgKeyFits('subjectId', subjectId)
    this._assertActorFits(this._t.attrs, opts?.actor)
    // A failed read propagates instead of replacing the bag.
    if (!this._charsetOk) await this._assertCharset()
    const stored = await this._readStoredAttributes(subjectId)
    let existing: IamPrimitives.Attributes
    if (stored.ok) existing = stored.attrs
    else {
      this._reportPolicyError(stored.error, subjectId)
      const kept = iamRepairableAttributes(stored.stored, attrs)
      if (kept === null) throw stored.error
      existing = kept
    }
    const mergedObj = { ...existing, ...attrs }
    // A stored number MySQL keeps as another is written again here, so the merged bag is checked too.
    if (this._keepsMysqlJson(this._t.attrs.data)) iamAssertAttributeNumbersKept('drizzle', subjectId, mergedObj)
    const who = provenance(opts?.actor)
    const column = this._t.attrs.data
    if (stored.ok && this._dialect === 'pg' && this._json === 'native' && isJsonbColumn(column)) {
      // A bag kept as a jsonb string, as bun-sql stores one, is read as the object it holds.
      const held = sql`(case jsonb_typeof(${column}) when 'string' then (${column} #>> '{}')::jsonb else ${column} end)`
      const patch = this._encodeJson(column, attrs)
      await this._db
        .insert(this._t.attrs)
        .values({ subjectId, data: patch, ...who.insert })
        .onConflictDoUpdate({
          set: { data: sql`${held} || excluded.${sql.identifier(column.name)}`, ...who.update },
          target: this._t.attrs.subjectId,
        })
      return
    }
    const merged = this._encodeJson(column, mergedObj)
    await this._upsert(
      this._t.attrs,
      'subjectId',
      subjectId,
      { subjectId, data: merged, ...who.insert },
      { data: merged, ...who.update },
    )
  }

  /**
   * `value` as a JSON column of this adapter takes it: text in `json: 'string'` mode; on Postgres, for a `jsonb` or
   * `json` column, the JSON text cast to the column's type; else the value, for drizzle to encode.
   * SECURITY: bun-sql stored every value drizzle handed it for a `jsonb` column as a jsonb string, which a GIN
   * containment search, and the `||` merge of a bag, take as no object.
   */
  private _encodeJson(column: unknown, value: unknown): unknown {
    if (this._json === 'string') return JSON.stringify(value)
    if (this._dialect !== 'pg') return value
    if (isJsonbColumn(column)) return sql`${JSON.stringify(value)}::jsonb`
    if (isJsonColumn(column)) return sql`${JSON.stringify(value)}::json`
    return value
  }

  /** This adapter on `$primary`, the db drizzle's `withReplicas` writes to, if `db` has one; else this adapter. */
  private _writer(): IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType> {
    if (this._onPrimary !== undefined) return this._onPrimary
    const primary: unknown = Reflect.get(this._db, '$primary')
    this._onPrimary =
      primary === undefined || primary === null || primary === this._db ? this : this.withClient(primary)
    return this._onPrimary
  }

  /** See {@link IamDrizzleAdapter._writer}. */
  private _onPrimary: IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType> | undefined
}

/** A stored attribute bag as read: the bag, or the error a check throws for it and, when it parsed, what it holds. */
type IStoredBag =
  | { readonly ok: true; readonly attrs: IamPrimitives.Attributes }
  | { readonly ok: false; readonly error: Error; readonly stored?: unknown }

/** Every option of {@link IamDrizzle.IConfig}, and so all a config may hold. */
const CONFIG_KEYS: IamKnownOptions<IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg' | 'mysql' | 'sqlite'>> = {
  db: true,
  dialect: true,
  json: true,
  onPolicyError: true,
  ops: true,
  tables: true,
}

/** The dialects the adapter speaks. */
const DIALECTS: readonly string[] = ['mysql', 'pg', 'sqlite']

/** Throws for a config `iamReadOptions` refuses: no object, or an option the adapter does not know. */
function refuseConfig(problem: IamOptionsProblem): never {
  if (problem.reason === 'not-an-object') {
    return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'an object of IamDrizzleAdapter options',
      field: 'config',
      got: problem.got,
    })
  }
  return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
    constraint: 'an option of IamDrizzleAdapter',
    field: problem.key,
    got: 'unknown option',
    ...(problem.nearest !== undefined && { nearest: problem.nearest }),
  })
}

/** Postgres SQLSTATE `program_limit_exceeded`, which an index entry over its size raises. */
const PG_INDEX_ROW_TOO_LARGE = '54000'

/** Whether `err`, or anything in its `cause` chain, where drizzle puts the driver's, carries SQLSTATE `code`. */
function hasSqlState(err: unknown, code: string): boolean {
  let cursor: unknown = err
  for (let depth = 0; depth < 8 && typeof cursor === 'object' && cursor !== null; depth++) {
    if (Reflect.get(cursor, 'code') === code) return true
    cursor = Reflect.get(cursor, 'cause')
  }
  return false
}

/** Whether two `updatedAt` values a read handed back are one time: a `Date` by its time, else by value. */
function isSameStamp(a: unknown, b: unknown): boolean {
  if (a instanceof Date && b instanceof Date) return a.getTime() === b.getTime()
  return Object.is(a, b)
}

/** Whether a Drizzle column is a `jsonb` one. */
function isJsonbColumn(column: unknown): boolean {
  if (typeof column !== 'object' || column === null) return false
  const getSQLType: unknown = Reflect.get(column, 'getSQLType')
  return typeof getSQLType === 'function' && /^jsonb$/i.test(String(Reflect.apply(getSQLType, column, [])))
}

/** Encodes a value for the JSON column of the table named `column`, as {@link IamDrizzleAdapter._encodeJson} does. */
type JsonEncoder = (column: string, value: unknown) => unknown

/** Converts a Policy object into a flat record for storage, its JSON columns through `json`. */
function serializePolicy(p: AccessControl.IPolicy, json: JsonEncoder): Record<string, unknown> {
  return {
    id: p.id,
    name: p.name,
    description: p.description ?? null,
    version: p.version ?? 1,
    algorithm: p.algorithm,
    rules: json('rules', p.rules),
    targets: p.targets ? json('targets', p.targets) : null,
  }
}

/** Converts a Role object into a flat record for storage, its JSON columns through `json`. */
function serializeRole(r: AccessControl.IRole, json: JsonEncoder): Record<string, unknown> {
  return {
    id: r.id,
    name: r.name,
    description: r.description ?? null,
    permissions: json('permissions', r.permissions),
    inherits: json('inherits', r.inherits ?? []),
    scope: r.scope ?? null,
    metadata: r.metadata ? json('metadata', r.metadata) : null,
  }
}

/**
 * Creates an {@link IamDrizzleAdapter} typed from an engine config.
 *
 * @template TEngine - The access control engine configuration.
 * @template TDb - The Drizzle db instance.
 * @template TType - The Drizzle db dialect.
 * @template Params - The action, resource, role, scope and env types inferred from `TEngine`.
 */
export function createIamDrizzleAdapter<
  TEngine extends IamConfig.IAccessConfig<any, any, any, any, any>,
  TDb extends IamDrizzle.AnyDrizzleDb,
  TType extends 'pg' | 'mysql' | 'sqlite' = 'pg',
  Params extends string[] = TEngine extends IamConfig.IAccessConfig<
    infer TAction,
    infer TResource,
    infer TRole,
    infer TScope,
    infer TEnv
  >
    ? [TAction, TResource, TRole, TScope, TEnv]
    : never,
>(config: IamDrizzle.IConfig<TDb, TType>): IamDrizzleAdapter<Params[0], Params[1], Params[2], Params[3], TDb, TType> {
  return new IamDrizzleAdapter(config)
}

/** Factory around {@link IamDrizzleAdapter}, for callers who prefer functions to `new`. */
export function iamDrizzleAdapter<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
  TDb extends IamDrizzle.AnyDrizzleDb = IamDrizzle.AnyDrizzleDb,
  TType extends 'pg' | 'mysql' | 'sqlite' = 'pg',
>(
  ...args: ConstructorParameters<typeof IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType>>
): IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType> {
  return new IamDrizzleAdapter<TAction, TResource, TRole, TScope, TDb, TType>(...args)
}
