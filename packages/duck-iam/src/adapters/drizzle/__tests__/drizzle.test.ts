import { and, eq, isNull, or, type SQL } from 'drizzle-orm'
import { drizzle as mysqlProxy } from 'drizzle-orm/mysql-proxy'
import { drizzle as pgProxy } from 'drizzle-orm/pg-proxy'
import { drizzle as sqliteProxy } from 'drizzle-orm/sqlite-proxy'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { IamConfig } from '../../../core/config'
import { hasIamErrorCode, type IamError, metaOf } from '../../../core/errors'
import type { AccessControl, IamAdapter } from '../../../core/types'
import { runAdapterCompliance } from '../../__compliance__/compliance'
import { runEngineCapabilityCompliance } from '../../__compliance__/engine-capability'
import { OPTIONAL_SUPPORT } from '../../__compliance__/optional-support'
import { createIamDrizzleAdapter, type IamDrizzle, IamDrizzleAdapter, iamDrizzleAdapter } from '../index'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '../mysql'
import * as pgTables from '../pg'
import * as sqliteTables from '../sqlite'
import { fakeSql } from './fake-sql'

type TestConfig = IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>
/** MySQL config shape: `dialect` narrows to `'mysql'`, branching the adapter's upsert chain. */
type MysqlTestConfig = IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'mysql'>

type A = 'read' | 'write'
type R = 'post' | 'comment'
type Ro = 'viewer' | 'editor'
type S = 'org-1' | 'org-2'

interface Row {
  [key: string]: unknown
}

/** What a write threw, or `'resolved'`. */
function outcomeOf(write: Promise<unknown>): Promise<unknown> {
  return write.then(
    () => 'resolved',
    (err: unknown) => err,
  )
}

/** The meta of an `IAM_ENGINE_PARAM_INVALID`, or whatever else the write ended with. */
function paramInvalid(outcome: unknown): unknown {
  return hasIamErrorCode(outcome, 'IAM_ENGINE_PARAM_INVALID') ? outcome.meta : outcome
}

interface WhereCondition {
  type: 'eq' | 'and' | 'or' | 'isNull'
  args: unknown[]
}

function isEq(c: unknown): c is { type: 'eq'; args: [{ name: string }, unknown] } {
  return typeof c === 'object' && c !== null && (c as { type?: string }).type === 'eq'
}

function isAnd(c: unknown): c is { type: 'and'; args: WhereCondition[] } {
  return typeof c === 'object' && c !== null && (c as { type?: string }).type === 'and'
}

function isOr(c: unknown): c is { type: 'or'; args: WhereCondition[] } {
  return typeof c === 'object' && c !== null && (c as { type?: string }).type === 'or'
}

function isNullCond(c: unknown): c is { type: 'isNull'; args: [{ name: string }] } {
  return typeof c === 'object' && c !== null && (c as { type?: string }).type === 'isNull'
}

/** `eq` as the column's collation reads it: exact unless a mock says otherwise. */
type Same = (stored: unknown, asked: unknown) => boolean

/** Whether drizzle SQL `c` names the `inherits` column, itself, in SQL it holds or under an alias `.as()` gave it. */
function namesInherits(c: unknown): boolean {
  if (typeof c !== 'object' || c === null) return false
  if (Reflect.get(c, 'name') === 'inherits' || namesInherits(Reflect.get(c, 'sql'))) return true
  const chunks: unknown = Reflect.get(c, 'queryChunks')
  return Array.isArray(chunks) && chunks.some(namesInherits)
}

/** The text a mock role row's `inherits` column holds: the string stored, or the JSON of the value stored. */
function inheritsTextOf(row: Row): string | null {
  if (row.inherits === undefined || row.inherits === null) return null
  return typeof row.inherits === 'string' ? row.inherits : JSON.stringify(row.inherits)
}

/**
 * The text the adapter's rewrite compares a role row's `inherits` column with, as in `col::text collate "C" = $1` or
 * `cast(cast(col as char ...) as binary) = cast(? as binary)`. `undefined` for any other condition.
 */
function inheritsTextComparedWith(c: unknown): string | undefined {
  if (!namesInherits(c)) return undefined
  const chunks: unknown = Reflect.get(c as object, 'queryChunks')
  return Array.isArray(chunks) ? chunks.find((k): k is string => typeof k === 'string') : undefined
}

/**
 * A row as `select(fields)` answers it: the whole row for a bare `select()`. Else each field, `ref`, the table read,
 * as the whole row, and the rewrite's `inherits` text as the text the row holds.
 */
function selected(row: Row, fields: Record<string, unknown> | undefined, ref: unknown): Row {
  if (fields === undefined) return row
  const picked: Row = {}
  for (const [key, field] of Object.entries(fields)) {
    const column = typeof field === 'object' && field !== null ? Reflect.get(field, 'name') : undefined
    if (field === ref) picked[key] = row
    else if (namesInherits(field)) picked[key] = inheritsTextOf(row)
    else if (typeof column === 'string') picked[key] = row[column] ?? null
    else throw new Error(`the mock selects no field like ${key}`)
  }
  return picked
}

function rowMatches(row: Row, cond: unknown, same: Same = (stored, asked) => stored === asked): boolean {
  if (!cond) return true
  if (isAnd(cond)) return cond.args.every((sub) => rowMatches(row, sub, same))
  // `and()`/`or()` drop undefined conditions in drizzle, and an `or` over
  // nothing matches nothing - the opposite of an `and` over nothing.
  if (isOr(cond)) return cond.args.filter((sub) => sub !== undefined).some((sub) => rowMatches(row, sub, same))
  if (isNullCond(cond)) {
    const [col] = cond.args
    // `IS NULL` matches a stored null only; treating a missing key as NULL would let a malformed row match unscoped.
    return row[col.name] === null
  }
  if (isEq(cond)) {
    const [col, val] = cond.args
    return same(row[col.name], val)
  }
  const compared = inheritsTextComparedWith(cond)
  if (compared !== undefined) return inheritsTextOf(row) === compared
  return false
}

function makeDrizzleMock(): {
  config: TestConfig
  tables: { policies: Row[]; roles: Row[]; assignments: Row[]; attrs: Row[] }
} {
  const tables = {
    policies: [] as Row[],
    roles: [] as Row[],
    assignments: [] as Row[],
    attrs: [] as Row[],
  }

  const tableRefs = {
    policies: { id: { name: 'id' } },
    roles: { id: { name: 'id' }, inherits: { name: 'inherits' } },
    assignments: {
      id: { name: 'id' },
      subjectId: { name: 'subjectId' },
      roleId: { name: 'roleId' },
      scope: { name: 'scope' },
    },
    attrs: { id: { name: 'id' }, subjectId: { name: 'subjectId' } },
  } as unknown as TestConfig['tables']

  const tableForRef = (ref: unknown): Row[] => {
    if (ref === tableRefs.policies) return tables.policies
    if (ref === tableRefs.roles) return tables.roles
    if (ref === tableRefs.assignments) return tables.assignments
    if (ref === tableRefs.attrs) return tables.attrs
    throw new Error('unknown table ref')
  }

  const buildSelect = (table: Row[], fields?: Record<string, unknown>, ref?: unknown) => {
    let where: unknown = null
    let lim: number | null = null
    const result = (): Row[] => {
      let rows = table.filter((r) => rowMatches(r, where))
      if (lim != null) rows = rows.slice(0, lim)
      return rows.map((r) => selected(r, fields, ref))
    }
    const chain = {
      innerJoin() {
        return chain
      },
      where(c: unknown) {
        where = c
        return chain
      },
      limit(n: number) {
        lim = n
        return Promise.resolve(result())
      },
      then(onFulfilled: (v: Row[]) => unknown) {
        return Promise.resolve(result()).then(onFulfilled)
      },
    }
    return chain
  }

  /** An awaitable drizzle statement with `returning()`; `null` omits `returning()` so calling it fails loudly. */
  const statement = (returned: Row[] | null) => {
    const base = { then: (onFulfilled: (v: undefined) => unknown) => Promise.resolve(undefined).then(onFulfilled) }
    return returned === null ? base : { ...base, returning: () => Promise.resolve(returned) }
  }

  const config: TestConfig = {
    db: {
      select: vi.fn((fields?: Record<string, unknown>) => ({
        // A derived table of ids, as the adapter builds to compare them as a column does, answers no row: this
        // mock's columns compare exactly, so no two ids are kept as one.
        from: (tableRef: unknown) =>
          buildSelect(
            Object.values(tableRefs).includes(tableRef as never) ? tableForRef(tableRef) : [],
            fields,
            tableRef,
          ) as unknown as ReturnType<TestConfig['db']['select']>['from'] extends (...a: any) => infer X ? X : never,
      })) as unknown as TestConfig['db']['select'],
      insert: vi.fn((tableRef: unknown) => {
        const table = tableForRef(tableRef)
        // The unique key: `id` where the table has one, else the assignment triple. Duplicates are skipped,
        // so `RETURNING` never names a row the database did not write.
        const identity = (row: Row): string =>
          'id' in row ? String(row.id) : `${String(row.subjectId)} ${String(row.roleId)} ${String(row.scope ?? '')}`
        const insertNew = (data: Record<string, unknown> | Record<string, unknown>[]): Row[] => {
          const held = new Set(table.map(identity))
          const fresh: Row[] = []
          for (const row of Array.isArray(data) ? data : [data]) {
            // `fk_iam_assignments_role`: like the shipped schema, refuse a grant naming a role that does not exist.
            if (table === tables.assignments && !tables.roles.some((r) => r.id === row.roleId)) {
              throw new Error(
                `insert or update on table "iam_assignments" violates foreign key constraint "fk_iam_assignments_role"`,
              )
            }
            if (held.has(identity(row))) continue
            held.add(identity(row))
            table.push({ ...row })
            fresh.push({ ...row })
          }
          return fresh
        }
        return {
          values(data: Record<string, unknown> | Record<string, unknown>[]) {
            return {
              onConflictDoUpdate({ set }: { target: unknown; set: Record<string, unknown> }) {
                if (Array.isArray(data)) throw new Error('the onConflictDoUpdate mock takes a single row')
                const idCol = (data as { id?: string; subjectId?: string }).id ?? data.subjectId
                const idKey = 'id' in data ? 'id' : 'subjectId'
                const idx = table.findIndex((r) => r[idKey] === idCol)
                if (idx >= 0) table[idx] = { ...table[idx], ...set }
                else table.push({ ...data })
                // The row written, as `RETURNING` names it; a policy or role upsert asks for it.
                const done = Promise.resolve(undefined)
                return { returning: () => Promise.resolve([{ id: idCol }]), then: done.then.bind(done) }
              },
              onConflictDoNothing() {
                return statement(insertNew(data))
              },
            }
          },
        }
      }) as unknown as TestConfig['db']['insert'],
      update: vi.fn((tableRef: unknown) => {
        const table = tableForRef(tableRef)
        return {
          set(data: Record<string, unknown>) {
            return {
              where(c: unknown) {
                const touched: Row[] = []
                for (let i = 0; i < table.length; i++) {
                  if (!rowMatches(table[i]!, c)) continue
                  table[i] = { ...table[i], ...data }
                  touched.push({ ...table[i] })
                }
                return statement(touched)
              },
            }
          },
        }
      }) as unknown as TestConfig['db']['update'],
      delete: vi.fn((tableRef: unknown) => {
        const table = tableForRef(tableRef)
        const cascades = tableRef === tableRefs.roles
        return {
          where(c: unknown) {
            const removed: Row[] = []
            for (let i = table.length - 1; i >= 0; i--) {
              if (rowMatches(table[i]!, c)) removed.unshift(...table.splice(i, 1))
            }
            // INFO: `fk_iam_assignments_role` is `ON DELETE CASCADE` on all three dialects.
            if (cascades && removed.length > 0) {
              const gone = new Set(removed.map((r) => String(r.id)))
              for (let i = tables.assignments.length - 1; i >= 0; i--) {
                if (gone.has(String(tables.assignments[i]?.roleId))) tables.assignments.splice(i, 1)
              }
            }
            return statement(removed)
          },
        }
      }) as unknown as TestConfig['db']['delete'],
    },
    tables: tableRefs,
    // NOTE: `isNull` and `or` gate `updateAssignmentScope` and single-statement `revokeRoleMany`; without them
    // the compliance matrix only exercises the fallbacks.
    ops: {
      and: (...conditions: unknown[]) => fakeSql({ type: 'and', args: conditions }),
      eq: (col: unknown, val: unknown) => fakeSql({ type: 'eq', args: [col, val] }),
      isNull: (col: unknown) => fakeSql({ type: 'isNull', args: [col] }),
      or: (...conditions: unknown[]) => fakeSql({ type: 'or', args: conditions }),
    },
  }

  return { config, tables }
}

/** The characters MySQL's `varchar(191)` holds, counted by code point as MySQL counts them. */
const MYSQL_ID_CHARS = 191

/** A column the shipped MySQL schema declares `varchar(191)`: every id, scope and actor. */
function varchar191(name: string): { name: string; getSQLType: () => string } {
  return { getSQLType: () => 'varchar(191)', name }
}

/** Case and accents folded away, as MySQL 8's default `utf8mb4_0900_ai_ci` compares; it does not pad. */
function foldCaseAndAccents(value: string): string {
  return value.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
}

/** What MySQL answers the adapter's question about the connection's character sets, on a utf8mb4 connection. */
const UTF8MB4_ROW = ['utf8mb4', 'utf8mb4', 'utf8mb4']

/** A drizzle `sql` object, as far as a mock needs to tell one apart. */
type SqlObject = { readonly queryChunks: readonly unknown[] }

function isSqlObject(value: unknown): value is SqlObject {
  return typeof value === 'object' && value !== null && 'queryChunks' in value && Array.isArray(value.queryChunks)
}

/** The text and the parameters of a drizzle `sql` object, nested ones included. */
function flattenSql(source: SqlObject): { params: string[]; text: string } {
  const params: string[] = []
  let text = ''
  const walk = (chunk: unknown): void => {
    if (isSqlObject(chunk)) for (const inner of chunk.queryChunks) walk(inner)
    else if (typeof chunk === 'string') params.push(chunk)
    else if (typeof chunk === 'object' && chunk !== null && 'value' in chunk && Array.isArray(chunk.value)) {
      text += chunk.value.join('')
    }
  }
  walk(source)
  return { params, text }
}

/** Whether a `set` value is `sql\`${column}\``, which sets the column to itself. */
function isColumnItself(value: unknown, column: unknown): boolean {
  if (typeof value !== 'object' || value === null || !('queryChunks' in value)) return false
  return Array.isArray(value.queryChunks) && value.queryChunks.includes(column)
}

/**
 * MySQL deployment shape at the same fidelity as {@link makeDrizzleMock}, so it backs the full compliance matrix.
 * NOTE: no `onConflictDoUpdate`/`onConflictDoNothing`/`returning()`, as on MySQL; a regression to them fails loudly.
 * Writes go as in MySQL 8's default strict mode: a value too long for its column, a duplicate key, a refused CHECK or a
 * refused foreign key throws, where `INSERT IGNORE` cuts the value or skips the row with a warning. Trailing spaces
 * past the limit are cut in either mode. `collation: 'folding'` compares ids as the 6.0.0 schema did.
 */
function makeMysqlMock({ collation = 'exact' }: { collation?: 'exact' | 'folding' } = {}): {
  config: MysqlTestConfig
  tables: { policies: Row[]; roles: Row[]; assignments: Row[]; attrs: Row[] }
} {
  const tables = { assignments: [] as Row[], attrs: [] as Row[], policies: [] as Row[], roles: [] as Row[] }
  const tableRefs = {
    assignments: {
      attributes: { name: 'attributes' },
      createdBy: varchar191('createdBy'),
      expiresAt: { name: 'expiresAt' },
      id: varchar191('id'),
      roleId: varchar191('roleId'),
      scope: varchar191('scope'),
      startsAt: { name: 'startsAt' },
      subjectId: varchar191('subjectId'),
      updatedBy: varchar191('updatedBy'),
    },
    attrs: {
      createdBy: varchar191('createdBy'),
      id: { name: 'id' },
      subjectId: varchar191('subjectId'),
      updatedBy: varchar191('updatedBy'),
    },
    policies: { createdBy: varchar191('createdBy'), id: varchar191('id'), updatedBy: varchar191('updatedBy') },
    roles: {
      createdBy: varchar191('createdBy'),
      id: varchar191('id'),
      inherits: { name: 'inherits' },
      scope: varchar191('scope'),
      updatedBy: varchar191('updatedBy'),
    },
  }
  const tableForRef = (ref: unknown): Row[] => {
    for (const [key, val] of Object.entries(tableRefs)) {
      if (val === ref) return tables[key as keyof typeof tables]
    }
    throw new Error('unknown table ref')
  }
  const refsOf = (table: Row[]): Record<string, unknown> => {
    for (const [key, rows] of Object.entries(tables)) {
      if (rows === table) return tableRefs[key as keyof typeof tableRefs]
    }
    throw new Error('unknown table')
  }

  const folds = collation === 'folding'
  const keyOf = (value: unknown): string =>
    folds && typeof value === 'string' ? foldCaseAndAccents(value) : String(value ?? '')
  const same: Same = (stored, asked) =>
    folds && typeof stored === 'string' && typeof asked === 'string' ? keyOf(stored) === keyOf(asked) : stored === asked
  const matches = (row: Row, cond: unknown): boolean => rowMatches(row, cond, same)
  // The unique key: `id` where the row has one, else the assignment triple, as `uq_iam_assignments_subject_role_scope`.
  const identity = (row: Row): string =>
    'id' in row ? keyOf(row.id) : `${keyOf(row.subjectId)} ${keyOf(row.roleId)} ${keyOf(row.scope ?? '')}`

  /** The values as MySQL would store them, or `null` for a row `INSERT IGNORE` skips. Throws as strict mode does. */
  const admit = (table: Row[], values: Row, ignore: boolean): Row | null => {
    const stored: Row = { ...values }
    for (const [key, value] of Object.entries(values)) {
      const ref = refsOf(table)[key]
      if (typeof value !== 'string' || typeof ref !== 'object' || ref === null || !('getSQLType' in ref)) continue
      const chars = [...value]
      if (chars.length <= MYSQL_ID_CHARS) continue
      // Spaces past the limit are cut with a note in every mode; anything else only under IGNORE.
      if (!ignore && chars.slice(MYSQL_ID_CHARS).some((c) => c !== ' ')) {
        throw new Error(`Data too long for column '${key}' at row 1`)
      }
      stored[key] = chars.slice(0, MYSQL_ID_CHARS).join('')
    }
    const subjectBlank = 'subjectId' in values && !/\S/.test(String(stored.subjectId))
    if (subjectBlank && (table === tables.assignments || table === tables.attrs)) {
      if (ignore) return null
      const name = table === tables.assignments ? 'iam_assignments' : 'iam_subject_attrs'
      throw new Error(`Check constraint 'ch_${name}_subject_not_blank' is violated.`)
    }
    // `fk_iam_assignments_role`, as in the pg mock; it compares under the column's collation.
    if (table === tables.assignments && 'roleId' in values && !tables.roles.some((r) => same(r.id, stored.roleId))) {
      if (ignore) return null
      throw new Error(
        'Cannot add or update a child row: a foreign key constraint fails (CONSTRAINT `fk_iam_assignments_role`)',
      )
    }
    return stored
  }

  /** Runs `write` when the statement is awaited, as drizzle's builders do, so its error rejects the await. */
  const deferred = (write: () => void) => ({
    then: (onFulfilled?: (v: undefined) => unknown, onRejected?: (e: unknown) => unknown) =>
      new Promise<undefined>((resolve) => {
        write()
        resolve(undefined)
      }).then(onFulfilled, onRejected),
  })

  /** One multi-row insert. `onDuplicate` is the `set` of `ON DUPLICATE KEY UPDATE`, `'ignore'` is `INSERT IGNORE`. */
  const insertRows = (table: Row[], data: Row | Row[], onDuplicate: 'throw' | 'ignore' | Row): void => {
    for (const values of Array.isArray(data) ? data : [data]) {
      const stored = admit(table, values, onDuplicate === 'ignore')
      if (stored === null) continue
      const held = table.find((r) => identity(r) === identity(stored))
      if (held === undefined) {
        table.push(stored)
        continue
      }
      if (onDuplicate === 'ignore') continue
      if (onDuplicate === 'throw') throw new Error(`Duplicate entry '${identity(stored)}' for key 'PRIMARY'`)
      // A `set` value that is the row's own column, as `sql` wraps it, leaves it unchanged: `id = iam_assignments.id`.
      for (const [key, value] of Object.entries(onDuplicate)) {
        if (!isColumnItself(value, refsOf(table)[key])) held[key] = value
      }
    }
  }

  // Awaitable bare (list reads), after `.where()` (scoped reads) and after `.where().limit()` (the upsert probe).
  const buildSelect = (table: Row[], fields?: Record<string, unknown>, ref?: unknown) => {
    let where: unknown = null
    let lim: number | null = null
    const result = (): Row[] => {
      const rows = table.filter((r) => matches(r, where))
      return (lim === null ? rows : rows.slice(0, lim)).map((r) => selected(r, fields, ref))
    }
    const chain = {
      limit(n: number) {
        lim = n
        return Promise.resolve(result())
      },
      then(onFulfilled: (v: Row[]) => unknown) {
        return Promise.resolve(result()).then(onFulfilled)
      },
      where(c: unknown) {
        where = c
        return chain
      },
    }
    return chain
  }

  /**
   * MySQL's own questions, from a `select` whose source is SQL: the subject column's collation, and which of a batch's
   * subject ids it takes for one, compared as the mock's ids are.
   */
  const askMysql = (source: SqlObject) => {
    const { params, text } = flattenSql(source)
    if (text === 'dual') return Promise.resolve([{ client: 'utf8mb4', connection: 'utf8mb4', results: 'utf8mb4' }])
    if (text.includes('information_schema')) {
      const collation = folds ? 'utf8mb4_0900_ai_ci' : 'utf8mb4_0900_bin'
      return { where: () => Promise.resolve([{ charset: 'utf8mb4', collation }]) }
    }
    const together = new Set(params.map(keyOf)).size < params.length
    const chain = {
      groupBy: () => chain,
      having: () => chain,
      limit: () => Promise.resolve(together ? [{ one: 1 }] : []),
    }
    return chain
  }

  const config: MysqlTestConfig = {
    db: {
      delete: vi.fn((tableRef: unknown) => {
        const table = tableForRef(tableRef)
        const cascades = tableRef === tableRefs.roles
        return {
          // No `returning()`: MySQL has none.
          where: (cond: unknown) => {
            const gone: Row[] = []
            for (let i = table.length - 1; i >= 0; i--) {
              if (matches(table[i]!, cond)) gone.push(...table.splice(i, 1))
            }
            // `fk_iam_assignments_role` is `ON DELETE CASCADE` here too.
            if (cascades) {
              for (let i = tables.assignments.length - 1; i >= 0; i--) {
                if (gone.some((r) => same(r.id, tables.assignments[i]?.roleId))) tables.assignments.splice(i, 1)
              }
            }
            return Promise.resolve(undefined)
          },
        }
      }) as unknown as MysqlTestConfig['db']['delete'],
      insert: vi.fn((tableRef: unknown) => {
        const table = tableForRef(tableRef)
        return {
          // `.ignore().values(...)`: MySQL's `INSERT IGNORE`. A bare promise with no `returning()`.
          ignore() {
            return {
              values: (data: Row | Row[]) => deferred(() => insertRows(table, data, 'ignore')),
            }
          },
          // Plain `.values(...)`, the insert half of the select-then-branch upsert, and `.onDuplicateKeyUpdate()`.
          values: (data: Row | Row[]) => ({
            ...deferred(() => insertRows(table, data, 'throw')),
            onDuplicateKeyUpdate: ({ set }: { set: Row }) => deferred(() => insertRows(table, data, set)),
          }),
        }
      }) as unknown as MysqlTestConfig['db']['insert'],
      select: vi.fn((fields?: Record<string, unknown>) => ({
        from: (tableRef: unknown) =>
          isSqlObject(tableRef) ? askMysql(tableRef) : buildSelect(tableForRef(tableRef), fields, tableRef),
      })) as unknown as MysqlTestConfig['db']['select'],
      update: vi.fn((tableRef: unknown) => {
        const table = tableForRef(tableRef)
        return {
          set: (set: Record<string, unknown>) => ({
            where: (cond: unknown) =>
              deferred(() => {
                const stored = admit(table, set, false) ?? set
                // Every matching row: a first-match-only update would leave `updateAssignmentScope` half done.
                for (let i = 0; i < table.length; i++) {
                  if (matches(table[i]!, cond)) table[i] = { ...table[i], ...stored }
                }
              }),
          }),
        }
      }) as unknown as MysqlTestConfig['db']['update'],
    },
    dialect: 'mysql',
    // `isNull` and `or` gate optional paths, as in the pg mock.
    ops: {
      and: (...c: unknown[]) => fakeSql({ type: 'and', args: c }),
      eq: (col: unknown, val: unknown) => fakeSql({ type: 'eq', args: [col, val] }),
      isNull: (col: unknown) => fakeSql({ type: 'isNull', args: [col] }),
      or: (...c: unknown[]) => fakeSql({ type: 'or', args: c }),
    },
    tables: tableRefs as unknown as MysqlTestConfig['tables'],
  }
  // As drizzle's MySQL drivers do: the body runs on the same tables, and a throw puts the grants back as they were.
  Object.assign(config.db, {
    transaction: async (body: (tx: unknown) => Promise<unknown>) => {
      const before = tables.assignments.map((row) => ({ ...row }))
      try {
        return await body(config.db)
      } catch (err) {
        tables.assignments.splice(0, tables.assignments.length, ...before)
        throw err
      }
    },
  })
  return { config, tables }
}

// IamAdapter compliance - fresh mock per call.
runAdapterCompliance('IamDrizzleAdapter', () => new IamDrizzleAdapter(makeDrizzleMock().config), {
  supports: OPTIONAL_SUPPORT.IamDrizzleAdapter,
})

// The one adapter implementing all three optional writes, so here the suite
// exercises the in-place and set-based paths rather than the fallbacks.
runEngineCapabilityCompliance('IamDrizzleAdapter', () => new IamDrizzleAdapter(makeDrizzleMock().config))

// The same matrix on the MySQL chain: select-then-branch upserts and `ON DUPLICATE KEY UPDATE` grant inserts are a
// second implementation.
runAdapterCompliance(
  'IamDrizzleAdapter (mysql)',
  () => new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>(makeMysqlMock().config),
  { supports: OPTIONAL_SUPPORT.IamDrizzleAdapter },
)
runEngineCapabilityCompliance(
  'IamDrizzleAdapter (mysql)',
  () => new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>(makeMysqlMock().config),
)

describe('IamDrizzleAdapter', () => {
  let mock: ReturnType<typeof makeDrizzleMock>
  let adapter: IamDrizzleAdapter<A, R, Ro, S>

  beforeEach(() => {
    mock = makeDrizzleMock()
    adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
  })

  describe('IamAdapter.IPolicyStore', () => {
    const policy: AccessControl.IPolicy<A, R, Ro> = {
      id: 'p1',
      name: 'Test AccessControl.IPolicy',
      description: 'desc',
      version: 2,
      algorithm: 'deny-overrides',
      rules: [],
      targets: { actions: ['read'] },
    }

    it('listPolicies starts empty', async () => {
      expect(await adapter.listPolicies()).toEqual([])
    })

    it('savePolicy + listPolicies roundtrip with JSON serialization', async () => {
      await adapter.savePolicy(policy)
      const list = await adapter.listPolicies()
      expect(list).toHaveLength(1)
      expect(list[0]?.id).toBe('p1')
      expect(list[0]?.targets).toEqual({ actions: ['read'] })
    })

    it('rules and targets stored as native JSON by default', async () => {
      await adapter.savePolicy(policy)
      const raw = mock.tables.policies[0]!
      expect(raw.rules).toEqual([])
      expect(raw.targets).toEqual({ actions: ['read'] })
    })

    it('rules and targets stringified in json:string mode', async () => {
      const m = makeDrizzleMock()
      const a = new IamDrizzleAdapter<A, R, Ro, S>({ ...m.config, json: 'string' })
      await a.savePolicy(policy)
      const raw = m.tables.policies[0]!
      expect(typeof raw.rules).toBe('string')
      expect(typeof raw.targets).toBe('string')
      expect(JSON.parse(raw.rules as string)).toEqual([])
    })

    it('parsePolicy handles object form (already deserialized JSON)', async () => {
      mock.tables.policies.push({
        id: 'pre',
        name: 'Pre',
        description: null,
        version: 1,
        algorithm: 'allow-overrides',
        rules: [
          { id: 'r1', actions: ['read'], resources: ['post'], effect: 'allow', conditions: { all: [] }, priority: 0 },
        ],
        targets: null,
      })
      const got = await adapter.getPolicy('pre')
      expect(got?.rules).toHaveLength(1)
      expect(got?.targets).toBeUndefined()
    })

    it('getPolicy returns null when missing', async () => {
      expect(await adapter.getPolicy('nope')).toBeNull()
    })

    it('savePolicy normalizes optionals', async () => {
      await adapter.savePolicy({
        id: 'p2',
        name: 'Bare',
        algorithm: 'first-match',
        rules: [],
      })
      const raw = mock.tables.policies[0]!
      expect(raw.description).toBeNull()
      expect(raw.targets).toBeNull()
      expect(raw.version).toBe(1)
    })

    it('savePolicy upserts existing row by id', async () => {
      await adapter.savePolicy(policy)
      await adapter.savePolicy({ ...policy, name: 'Updated' })
      expect(mock.tables.policies).toHaveLength(1)
      const got = await adapter.getPolicy('p1')
      expect(got?.name).toBe('Updated')
    })

    it('deletePolicy removes row', async () => {
      await adapter.savePolicy(policy)
      await adapter.deletePolicy('p1')
      expect(await adapter.listPolicies()).toEqual([])
    })
  })

  describe('IamAdapter.IRoleStore', () => {
    const role: AccessControl.IRole<A, R, Ro, S> = {
      id: 'editor',
      name: 'Editor',
      description: 'desc',
      permissions: [{ action: 'write', resource: 'post' }],
      inherits: ['viewer'] as Ro[],
      scope: 'org-1',
      metadata: { color: 'blue' },
    }

    it('saveRole stores native JSON columns by default', async () => {
      await adapter.saveRole(role)
      const raw = mock.tables.roles[0]!
      expect(raw.permissions).toEqual([{ action: 'write', resource: 'post' }])
      expect(raw.inherits).toEqual(['viewer'])
      expect(raw.metadata).toEqual({ color: 'blue' })
    })

    it('saveRole stringifies JSON columns in json:string mode', async () => {
      const m = makeDrizzleMock()
      const a = new IamDrizzleAdapter<A, R, Ro, S>({ ...m.config, json: 'string' })
      await a.saveRole(role)
      const raw = m.tables.roles[0]!
      expect(typeof raw.permissions).toBe('string')
      expect(typeof raw.inherits).toBe('string')
      expect(typeof raw.metadata).toBe('string')
    })

    it('getRole roundtrip parses JSON columns', async () => {
      await adapter.saveRole(role)
      const got = await adapter.getRole('editor')
      expect(got?.permissions).toEqual([{ action: 'write', resource: 'post' }])
      expect(got?.inherits).toEqual(['viewer'])
      expect(got?.metadata).toEqual({ color: 'blue' })
    })

    it('parseRole handles already-parsed objects', async () => {
      mock.tables.roles.push({
        id: 'pre',
        name: 'Pre',
        description: null,
        permissions: [{ action: 'read', resource: 'post' }],
        inherits: ['viewer'],
        scope: null,
        metadata: null,
      })
      const got = await adapter.getRole('pre')
      expect(got?.permissions).toEqual([{ action: 'read', resource: 'post' }])
      expect(got?.inherits).toEqual(['viewer'])
    })

    it('saveRole normalizes empty inherits', async () => {
      await adapter.saveRole({ id: 'r1' as Ro, name: 'R', permissions: [] })
      const raw = mock.tables.roles[0]!
      expect(raw.inherits).toEqual([])
      expect(raw.scope).toBeNull()
      expect(raw.metadata).toBeNull()
    })

    it('getRole null when missing', async () => {
      expect(await adapter.getRole('nope')).toBeNull()
    })

    it('listRoles returns parsed array', async () => {
      await adapter.saveRole(role)
      const list = await adapter.listRoles()
      expect(list).toHaveLength(1)
      expect(list[0]?.id).toBe('editor')
    })

    it('deleteRole removes', async () => {
      await adapter.saveRole(role)
      await adapter.deleteRole('editor')
      expect(await adapter.listRoles()).toEqual([])
    })
  })

  describe('IamAdapter.ISubjectStore', () => {
    // `fk_iam_assignments_role` refuses a grant naming a role that does not
    // exist, so the grants below name roles the store holds.
    beforeEach(() => {
      mock.tables.roles.push({ id: 'editor' }, { id: 'viewer' })
    })

    it('assignRole + getSubjectRoles dedups', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.assignRole('user-1', 'viewer' as Ro)
      const out = await adapter.getSubjectRoles('user-1')
      expect(out.sort()).toEqual(['editor', 'viewer'])
    })

    it('getSubjectRoles returns ONLY unscoped roles, not scoped', async () => {
      await adapter.assignRole('user-1', 'viewer' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      const unscoped = await adapter.getSubjectRoles('user-1')
      expect(unscoped).toEqual(['viewer'])
      const scoped = await adapter.getSubjectScopedRoles('user-1')
      expect(scoped).toEqual([{ role: 'editor', scope: 'org-1' }])
    })

    it('getSubjectScopedRoles only returns scoped assignments', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      const scoped = await adapter.getSubjectScopedRoles('user-1')
      expect(scoped).toEqual([{ role: 'editor', scope: 'org-1' }])
    })

    it('revokeRole without scope clears all matching assignments', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-2')
      await adapter.revokeRole('user-1', 'editor' as Ro)
      expect(await adapter.getSubjectRoles('user-1')).toEqual([])
    })

    it('revokeRole refuses an empty-string scope and leaves both grants standing', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await expect(adapter.revokeRole('user-1', 'editor' as Ro, '' as S)).rejects.toThrow('IAM_SCOPE_INVALID')
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
      expect((await adapter.getSubjectScopedRoles('user-1')).map((r) => r.scope)).toEqual(['org-1'])
    })

    it('revokeRole with scope only clears scoped assignment', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.revokeRole('user-1', 'editor' as Ro, 'org-1')
      const scoped = await adapter.getSubjectScopedRoles('user-1')
      expect(scoped).toEqual([])
    })

    it('assignRoleMany reports only the grants it created', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)

      const changed = await adapter.assignRoleMany([
        { roleId: 'editor' as Ro, subjectId: 'user-1' },
        { roleId: 'viewer' as Ro, subjectId: 'user-1' },
      ])

      // Only the second grant is new; the conflict clause skipped the first, so `RETURNING` never named it.
      expect(changed).toEqual([1])
      expect((await adapter.getSubjectRoles('user-1')).sort()).toEqual(['editor', 'viewer'])
    })

    it('revokeRoleMany reports nothing for a triple that was never granted', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)

      const changed = await adapter.revokeRoleMany([
        { roleId: 'editor' as Ro, subjectId: 'user-1' },
        { roleId: 'viewer' as Ro, subjectId: 'user-1' },
      ])

      expect(changed).toEqual([0])
    })

    // The whole batch is refused, since a partially applied revocation is the worse outcome.
    it('revokeRoleMany refuses a batch containing an empty-string scope', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)

      await expect(
        adapter.revokeRoleMany([
          { roleId: 'editor' as Ro, scope: '' as S, subjectId: 'user-1' },
          { roleId: 'editor' as Ro, subjectId: 'user-1' },
        ]),
      ).rejects.toThrow('IAM_SCOPE_INVALID')

      // Nothing was applied: the guard runs before the first write.
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
    })

    it('control: the same batch without the empty scope still revokes', async () => {
      // Its own subject, so no state leaks in from earlier tests.
      await adapter.assignRole('user-ctl', 'editor' as Ro)
      // `creditWrites` returns row indices, so a single-row batch credits index 0.
      expect(await adapter.revokeRoleMany([{ roleId: 'editor' as Ro, subjectId: 'user-ctl' }])).toEqual([0])
      expect(await adapter.getSubjectRoles('user-ctl')).toEqual([])
    })

    it('credits a write once when two rows of a batch ask for the same grant', async () => {
      const changed = await adapter.assignRoleMany([
        { roleId: 'editor' as Ro, subjectId: 'user-1' },
        { roleId: 'editor' as Ro, subjectId: 'user-1' },
      ])

      // One INSERT happened, so only the first row is credited.
      expect(changed).toEqual([0])
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
    })

    it('credits a subsuming revoke, not the row it already covers', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')

      // The first row revokes the role in every scope, so it already accounts
      // for what the second asks for.
      const changed = await adapter.revokeRoleMany([
        { roleId: 'editor' as Ro, subjectId: 'user-1' },
        { roleId: 'editor' as Ro, scope: 'org-1' as S, subjectId: 'user-1' },
      ])

      expect(changed).toEqual([0])
      expect(await adapter.getSubjectScopedRoles('user-1')).toEqual([])
    })

    it('getSubjectAttributes returns {} when missing', async () => {
      expect(await adapter.getSubjectAttributes('nobody')).toEqual({})
    })

    it('setSubjectAttributes merges and stringifies', async () => {
      await adapter.setSubjectAttributes('user-1', { team: 'A' })
      await adapter.setSubjectAttributes('user-1', { plan: 'pro' })
      const got = await adapter.getSubjectAttributes('user-1')
      expect(got).toEqual({ team: 'A', plan: 'pro' })
      expect(mock.tables.attrs[0]?.data).toEqual({ team: 'A', plan: 'pro' })
    })

    it('setSubjectAttributes stringifies in json:string mode', async () => {
      const m = makeDrizzleMock()
      const a = new IamDrizzleAdapter<A, R, Ro, S>({ ...m.config, json: 'string' })
      await a.setSubjectAttributes('user-1', { team: 'A' })
      expect(typeof m.tables.attrs[0]?.data).toBe('string')
      expect(await a.getSubjectAttributes('user-1')).toEqual({ team: 'A' })
    })

    it('getSubjectAttributes parses string blob', async () => {
      mock.tables.attrs.push({ subjectId: 'pre', data: JSON.stringify({ x: 1 }) })
      expect(await adapter.getSubjectAttributes('pre')).toEqual({ x: 1 })
    })

    it('getSubjectAttributes accepts object blob', async () => {
      mock.tables.attrs.push({ subjectId: 'pre', data: { x: 2 } })
      expect(await adapter.getSubjectAttributes('pre')).toEqual({ x: 2 })
    })

    it('getSubjectAttributes throws on corrupt JSON string', async () => {
      mock.tables.attrs.push({ subjectId: 'corrupt', data: '{not-json' })
      await expect(adapter.getSubjectAttributes('corrupt')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
    })

    // SECURITY: merged onto `{}`, the write dropped whatever the corrupt bag held, a `suspended` among it.
    it('setSubjectAttributes refuses to write onto a corrupt existing blob, and keeps it', async () => {
      mock.tables.attrs.push({ subjectId: 'corrupt', data: '{not-json' })
      await expect(adapter.setSubjectAttributes('corrupt', { team: 'A' })).rejects.toMatchObject({
        code: 'IAM_ATTRIBUTES_CORRUPT',
      })
      expect(mock.tables.attrs).toEqual([{ subjectId: 'corrupt', data: '{not-json' }])
    })
  })

  describe('malformed-row handling (P0)', () => {
    // SECURITY: a malformed row is reported and throws, policy or role. A role's permissions only grant, but a
    // deny selects on the role *id*, so dropping the row retires that deny. See `iamUnreadableRole`.
    it('refuses a policy row whose rules column is unparseable', async () => {
      const errors: Array<{ rowId: string }> = []
      const mock = makeDrizzleMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S>({
        ...mock.config,
        onPolicyError: (_err, ctx) => errors.push({ rowId: ctx.rowId }),
      })
      // Seed one good row + one with a corrupt JSON column.
      mock.tables.policies.push({
        id: 'good',
        name: 'good',
        description: null,
        version: 1,
        algorithm: 'deny-overrides',
        rules: '[]',
        targets: null,
      })
      mock.tables.policies.push({
        id: 'bad',
        name: 'bad',
        description: null,
        version: 1,
        algorithm: 'deny-overrides',
        rules: '{not json',
        targets: null,
      })

      // Not `['good']`: serving the readable half is the fail-open.
      await expect(adapter.listPolicies()).rejects.toThrow('IAM_UNREADABLE_POLICY')
      expect(errors[0]?.rowId).toBe('bad')
    })

    it('refuses a policy row that parses but fails shape validation', async () => {
      const errors: Array<{ rowId: string }> = []
      const mock = makeDrizzleMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S>({
        ...mock.config,
        onPolicyError: (_err, ctx) => errors.push({ rowId: ctx.rowId }),
      })
      // Invalid algorithm => shape validation rejects.
      mock.tables.policies.push({
        id: 'bad-algo',
        name: 'bad',
        description: null,
        version: 1,
        algorithm: 'not-an-algorithm',
        rules: '[]',
        targets: null,
      })
      await expect(adapter.listPolicies()).rejects.toThrow('IAM_UNREADABLE_POLICY')
      expect(errors[0]?.rowId).toBe('bad-algo')
    })

    // SECURITY: read as "no targets", an allow meant for one role would apply to everybody.
    it.each(['', 0, false])('refuses a policy row whose targets column holds %j', async (targets) => {
      const errors: Array<{ rowId: string }> = []
      const mock = makeDrizzleMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S>({
        ...mock.config,
        onPolicyError: (_err, ctx) => errors.push({ rowId: ctx.rowId }),
      })
      mock.tables.policies.push({
        id: 'bad',
        name: 'bad',
        description: null,
        version: 1,
        algorithm: 'deny-overrides',
        rules: '[]',
        targets,
      })
      await expect(adapter.listPolicies()).rejects.toThrow('IAM_UNREADABLE_POLICY')
      expect(errors[0]?.rowId).toBe('bad')
    })

    it('refuses a role row whose permissions column is unparseable', async () => {
      const errors: Array<{ rowId: string }> = []
      const mock = makeDrizzleMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S>({
        ...mock.config,
        onPolicyError: (_err, ctx) => errors.push({ rowId: ctx.rowId }),
      })
      mock.tables.roles.push({
        id: 'good',
        name: 'g',
        description: null,
        permissions: '[]',
        inherits: '[]',
        scope: null,
        metadata: null,
      })
      mock.tables.roles.push({
        id: 'bad',
        name: 'b',
        description: null,
        permissions: '{not json',
        inherits: '[]',
        scope: null,
        metadata: null,
      })
      await expect(adapter.listRoles()).rejects.toThrow('IAM_UNREADABLE_ROLE')
      expect(errors[0]?.rowId).toBe('bad')
    })

    it('refuses a role row that parses but has the wrong shape', async () => {
      const errors: Array<{ message: string; rowId: string }> = []
      const mock = makeDrizzleMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S>({
        ...mock.config,
        onPolicyError: (err, ctx) => errors.push({ message: err.message, rowId: ctx.rowId }),
      })
      mock.tables.roles.push({
        id: 'bad',
        name: 'b',
        description: null,
        permissions: '{"action":"read","resource":"post"}',
        inherits: '[]',
        scope: null,
        metadata: null,
      })
      await expect(adapter.listRoles()).rejects.toThrow('IAM_UNREADABLE_ROLE')
      expect(errors).toEqual([{ message: 'Invalid role "bad": Role must have a "permissions" array', rowId: 'bad' }])
    })

    it('getPolicy throws when the row fails validation, rather than reading as absent', async () => {
      const errors: Array<{ rowId: string }> = []
      const mock = makeDrizzleMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S>({
        ...mock.config,
        onPolicyError: (_err, ctx) => errors.push({ rowId: ctx.rowId }),
      })
      mock.tables.policies.push({
        id: 'bad',
        name: 'bad',
        description: null,
        version: 1,
        algorithm: 'deny-overrides',
        rules: '{not json',
        targets: null,
      })
      // SECURITY: `null` means absent; a corrupt row must not impersonate a deleted one.
      await expect(adapter.getPolicy('bad')).rejects.toThrow('IAM_UNREADABLE_POLICY')
      expect(errors[0]?.rowId).toBe('bad')
    })
  })

  describe('mysql dialect', () => {
    // INFO: MySQL has no `ON CONFLICT` and `onDuplicateKeyUpdate` fires on any unique index, so upserts read first.
    // The mock implements only MySQL's real chains, so a regression to `onConflictDo*` fails loudly.

    it('refuses a grant another writer stored with another end during a batch, with no RETURNING to say so', async () => {
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
      await adapter.saveRole({ id: 'editor' as Ro, name: 'Editor', permissions: [] })
      const insert = mock.config.db.insert
      let raced = false
      // The racer's row lands between the reads and the insert, which skips it on the unique key.
      Object.assign(mock.config.db, {
        insert: (ref: unknown) => {
          if (ref === mock.config.tables.assignments && !raced) {
            raced = true
            mock.tables.assignments.push({
              expiresAt: new Date(Date.now() + 7_200_000),
              roleId: 'editor',
              subjectId: 'bob',
            })
          }
          return (insert as (r: unknown) => unknown)(ref)
        },
      })

      const err = await adapter
        .assignRoleMany([
          { roleId: 'editor' as Ro, subjectId: 'alice' },
          { opts: { expiresAt: new Date(Date.now() + 3_600_000) }, roleId: 'editor' as Ro, subjectId: 'bob' },
        ])
        .catch((e: unknown) => e)

      expect((err as IamError).code).toBe('IAM_ASSIGN_GRANT_HELD')
      expect(metaOf(err as IamError<'IAM_ASSIGN_GRANT_HELD'>, 'IAM_ASSIGN_GRANT_HELD')).toMatchObject({ index: 1 })
    })

    it('savePolicy inserts a new row via select-then-insert, not onConflictDoUpdate', async () => {
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
      await adapter.savePolicy({
        id: 'p1',
        name: 'p1',
        version: 1,
        algorithm: 'deny-overrides',
        rules: [],
      } as unknown as AccessControl.IPolicy<A, R, Ro>)
      expect(mock.tables.policies).toHaveLength(1)
    })

    it('saveRole with a new id inserts a new row, even if an existing row shares its name', async () => {
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
      await adapter.saveRole({ id: 'r1' as Ro, name: 'editor', permissions: [] })
      await adapter.saveRole({ id: 'r2' as Ro, name: 'editor', permissions: [] })

      // Two rows, not one overwritten by a name match: the adapter keys strictly on `id`.
      expect(mock.tables.roles).toHaveLength(2)
      expect(mock.tables.roles.map((r) => r.id)).toEqual(['r1', 'r2'])
    })

    it('saveRole with an existing id updates that row in place', async () => {
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
      await adapter.saveRole({ id: 'r1' as Ro, name: 'editor', permissions: [] })
      await adapter.saveRole({ id: 'r1' as Ro, name: 'editor-v2', permissions: [] })

      expect(mock.tables.roles).toHaveLength(1)
      expect(mock.tables.roles[0]?.name).toBe('editor-v2')
    })

    it('assignRole inserts one row, and leaves it as it is when the grant is made again', async () => {
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
      // `fk_iam_assignments_role` is enforced, so the role must exist first.
      await adapter.saveRole({ id: 'editor' as Ro, name: 'editor', permissions: [] })
      await adapter.assignRole('u1', 'editor' as Ro, undefined, { actor: 'admin-1' })
      await adapter.assignRole('u1', 'editor' as Ro, undefined, { actor: 'admin-2' })
      expect(mock.tables.assignments).toEqual([expect.objectContaining({ createdBy: 'admin-1', subjectId: 'u1' })])
    })

    it('a grant the database refuses throws, where INSERT IGNORE skipped it', async () => {
      // A subject id of spaces passes the adapter, and `ch_iam_assignments_subject_not_blank` refuses it.
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
      await adapter.saveRole({ id: 'editor' as Ro, name: 'editor', permissions: [] })
      const outcomes = [
        await outcomeOf(adapter.assignRole('   ', 'editor' as Ro)),
        await outcomeOf(adapter.assignRoleMany([{ roleId: 'editor' as Ro, subjectId: '   ' }])),
      ]
      expect(outcomes.map(String)).toEqual([
        "Error: Check constraint 'ch_iam_assignments_subject_not_blank' is violated.",
        "Error: Check constraint 'ch_iam_assignments_subject_not_blank' is violated.",
      ])
    })

    it('assignRoleMany writes every row and answers null, having no RETURNING to read', async () => {
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)

      await adapter.saveRole({ id: 'editor' as Ro, name: 'editor', permissions: [] })
      await adapter.saveRole({ id: 'viewer' as Ro, name: 'viewer', permissions: [] })
      const changed = await adapter.assignRoleMany([
        { roleId: 'editor' as Ro, subjectId: 'u1' },
        { roleId: 'viewer' as Ro, subjectId: 'u2' },
      ])

      // `null` means the driver cannot name the new rows, not that nothing was written.
      // The mock's `ignore()` chain has no `returning()`, so reaching for one would throw.
      expect(changed).toBeNull()
      expect(mock.tables.assignments).toHaveLength(2)
    })

    it('revokeRoleMany removes every row and answers null', async () => {
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
      await adapter.saveRole({ id: 'editor' as Ro, name: 'editor', permissions: [] })
      await adapter.saveRole({ id: 'viewer' as Ro, name: 'viewer', permissions: [] })
      await adapter.assignRole('u1', 'editor' as Ro)
      await adapter.assignRole('u2', 'viewer' as Ro)

      const changed = await adapter.revokeRoleMany([
        { roleId: 'editor' as Ro, subjectId: 'u1' },
        { roleId: 'viewer' as Ro, subjectId: 'u2' },
      ])

      expect(changed).toBeNull()
      expect(mock.tables.assignments).toHaveLength(0)
    })

    it('setSubjectAttributes upserts on subjectId via select-then-branch', async () => {
      const mock = makeMysqlMock()
      const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
      await adapter.setSubjectAttributes('u1', { tier: 'gold' })
      expect(mock.tables.attrs).toHaveLength(1)
    })

    // SECURITY: `INSERT IGNORE` stored the first 191 characters of a longer id, so the grant went to whoever holds
    // that prefix; trailing spaces are cut in strict mode as well.
    describe('an id or a scope longer than its column', () => {
      const longId = `${'a'.repeat(191)}-victim`
      const setup = async () => {
        const mock = makeMysqlMock()
        const adapter = new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>(
          mock.config,
        )
        await adapter.saveRole({ id: 'editor', name: 'editor', permissions: [] })
        return { adapter, mock }
      }

      it('assignRole refuses the subject id instead of granting its first 191 characters', async () => {
        const { adapter, mock } = await setup()
        const outcome = await outcomeOf(adapter.assignRole(longId, 'editor'))
        expect(mock.tables.assignments.map((r) => r.subjectId)).toEqual([])
        expect(paramInvalid(outcome)).toEqual({ length: 198, name: 'subjectId', reason: 'too-long' })
      })

      it('assignRole refuses the scope instead of granting the scope it starts with', async () => {
        const { adapter, mock } = await setup()
        const longScope = `${'org-acme.'.repeat(21)}team-x`
        const outcome = await outcomeOf(adapter.assignRole('bob', 'editor', longScope))
        expect(mock.tables.assignments.map((r) => r.scope)).toEqual([])
        expect(paramInvalid(outcome)).toEqual({ length: 195, name: 'scope', reason: 'too-long' })
      })

      it('refuses an id that only trailing spaces make too long, which strict mode cuts too', async () => {
        const { adapter, mock } = await setup()
        const outcome = await outcomeOf(adapter.assignRole(`${'b'.repeat(191)} `, 'editor'))
        expect(mock.tables.assignments.map((r) => r.subjectId)).toEqual([])
        expect(paramInvalid(outcome)).toEqual({ length: 192, name: 'subjectId', reason: 'too-long' })
      })

      it('assignRoleMany refuses the whole batch before it writes a row', async () => {
        const { adapter, mock } = await setup()
        const outcome = await outcomeOf(
          adapter.assignRoleMany([
            { roleId: 'editor', subjectId: 'u1' },
            { roleId: 'editor', subjectId: longId },
          ]),
        )
        expect(mock.tables.assignments).toEqual([])
        expect(paramInvalid(outcome)).toEqual({ length: 198, name: 'subjectId', reason: 'too-long' })
      })

      type MysqlAdapter = IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>
      const writes: [string, string, (a: MysqlAdapter) => Promise<unknown>][] = [
        ['savePolicy id', 'id', (a) => a.savePolicy({ algorithm: 'deny-overrides', id: longId, name: 'P', rules: [] })],
        ['saveRole id', 'id', (a) => a.saveRole({ id: longId, name: 'R', permissions: [] })],
        ['saveRole scope', 'scope', (a) => a.saveRole({ id: 'scoped', name: 'R', permissions: [], scope: longId })],
        ['setSubjectAttributes subjectId', 'subjectId', (a) => a.setSubjectAttributes(longId, { tier: 'gold' })],
        ['updateAssignmentScope toScope', 'toScope', (a) => a.updateAssignmentScope('held', 'editor', 'org-1', longId)],
        ['assignRole actor', 'actor', (a) => a.assignRole('u1', 'editor', undefined, { actor: longId })],
        [
          'savePolicy actor',
          'actor',
          (a) => a.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] }, { actor: longId }),
        ],
        [
          'setSubjectAttributes actor',
          'actor',
          (a) => a.setSubjectAttributes('u1', { tier: 'gold' }, { actor: longId }),
        ],
        [
          'updateAssignmentScope actor',
          'actor',
          (a) => a.updateAssignmentScope('held', 'editor', 'org-1', 'org-2', longId),
        ],
      ]

      it.each(writes)('%s is refused before anything is written', async (_label, name, write) => {
        const { adapter, mock } = await setup()
        await adapter.assignRole('held', 'editor', 'org-1')
        const before = structuredClone(mock.tables)
        const outcome = await outcomeOf(write(adapter))
        expect(mock.tables).toEqual(before)
        expect(paramInvalid(outcome)).toEqual({ length: 198, name, reason: 'too-long' })
      })

      it('counts characters by code point, as MySQL does', async () => {
        const { adapter, mock } = await setup()
        // One emoji is two UTF-16 units and one character of the column.
        await adapter.assignRole('\u{1F600}'.repeat(191), 'editor')
        const outcome = await outcomeOf(adapter.assignRole('\u{1F600}'.repeat(192), 'editor'))
        expect(mock.tables.assignments.map((r) => [...String(r.subjectId)].length)).toEqual([191])
        expect(paramInvalid(outcome)).toEqual({ length: 384, name: 'subjectId', reason: 'too-long' })
      })
    })

    // SECURITY: a table created by 6.0.0 keeps the default collation until it is migrated, and folds case and accents,
    // so the database answers `ALICE` with the rows of `alice`. The adapter keeps only the rows of the id it asked for.
    describe('on a table that still folds case and accents', () => {
      const setup = async () => {
        const mock = makeMysqlMock({ collation: 'folding' })
        const adapter = new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>(
          mock.config,
        )
        await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
        return { adapter, mock }
      }

      it('reads no grant of another spelling of the subject', async () => {
        const { adapter } = await setup()
        await adapter.assignRole('alice', 'editor')
        await adapter.assignRole('alice', 'editor', 'org-1', { expiresAt: new Date(Date.now() + 60_000) })
        const read = async (subjectId: string) => ({
          boundary: (await adapter.getSubjectGrantBoundary(subjectId)) !== null,
          roles: await adapter.getSubjectRoles(subjectId),
          scoped: (await adapter.getSubjectScopedRoles(subjectId)).map((r) => r.scope),
        })
        expect({
          alice: await read('alice'),
          ALICE: await read('ALICE'),
          'Al\u00edce': await read('Al\u00edce'),
        }).toEqual({
          alice: { boundary: true, roles: ['editor'], scoped: ['org-1'] },
          ALICE: { boundary: false, roles: [], scoped: [] },
          'Al\u00edce': { boundary: false, roles: [], scoped: [] },
        })
      })

      // SECURITY: read as no bag, the other spelling would pass every deny that tests the bag, such as `suspended`.
      it('refuses to read attributes stored under another spelling of the subject', async () => {
        const { adapter } = await setup()
        await adapter.setSubjectAttributes('erin', { suspended: true })
        expect({
          ERIN: paramInvalid(await outcomeOf(adapter.getSubjectAttributes('ERIN'))),
          erin: await adapter.getSubjectAttributes('erin'),
        }).toEqual({
          ERIN: { name: 'subjectId', reason: 'collides' },
          erin: { suspended: true },
        })
      })

      it('reads the exact row on a table of your own that holds other spellings too', async () => {
        const { adapter, mock } = await setup()
        // A table without the primary key can hold both spellings, and the other one may come first.
        mock.tables.attrs.push(
          { data: { plan: 'free' }, subjectId: 'Erin' },
          { data: { suspended: true }, subjectId: 'erin' },
        )
        expect(await adapter.getSubjectAttributes('erin')).toEqual({ suspended: true })
      })

      // SECURITY: the `WHERE` of an update or a delete compares as the column does, so it would reach the other row too.
      it('writes and deletes nothing on a table of your own that holds the id and another spelling of it', async () => {
        const { adapter, mock } = await setup()
        mock.tables.attrs.push(
          { data: { plan: 'free' }, subjectId: 'Erin' },
          { data: { suspended: true }, subjectId: 'erin' },
        )
        await adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
        mock.tables.policies.push({ ...mock.tables.policies[0], id: 'P1', name: 'Other' })
        await adapter.assignRole('bob', 'editor')
        mock.tables.roles.push({ ...mock.tables.roles[0], id: 'EDITOR', name: 'Other' })
        const before = structuredClone(mock.tables)
        const outcomes = [
          await outcomeOf(adapter.setSubjectAttributes('erin', { plan: 'pro' })),
          await outcomeOf(adapter.savePolicy({ algorithm: 'allow-overrides', id: 'p1', name: 'P', rules: [] })),
          await outcomeOf(adapter.deletePolicy('p1')),
          await outcomeOf(adapter.saveRole({ id: 'editor', name: 'Editor 2', permissions: [] })),
          await outcomeOf(adapter.deleteRole('editor')),
        ]
        expect({ outcomes: outcomes.map(paramInvalid), tables: mock.tables }).toEqual({
          outcomes: [
            { name: 'subjectId', reason: 'collides' },
            { name: 'id', reason: 'collides' },
            { name: 'id', reason: 'collides' },
            { name: 'id', reason: 'collides' },
            { name: 'id', reason: 'collides' },
          ],
          tables: before,
        })
      })

      it('finds no role or policy under another spelling of its id', async () => {
        const { adapter } = await setup()
        await adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
        expect({ policy: await adapter.getPolicy('P1'), role: await adapter.getRole('EDITOR') }).toEqual({
          policy: null,
          role: null,
        })
      })

      // SECURITY: a ban granted under `ALICE` while alice's own rows are stored. The reads skip it as another spelling,
      // so the ban never applied, and the call reported success.
      it('refuses a grant under another spelling of a subject whose rows are stored, and writes nothing', async () => {
        const attempt = async (
          subject: string,
          seed: (
            adapter: IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>,
          ) => Promise<unknown>,
          grant: 'one' | 'many' = 'one',
        ) => {
          const { adapter, mock } = await setup()
          await adapter.saveRole({ id: 'banned', name: 'Banned', permissions: [] })
          await seed(adapter)
          const before = structuredClone(mock.tables)
          const outcome = await outcomeOf(
            grant === 'one'
              ? adapter.assignRole(subject, 'banned')
              : adapter.assignRoleMany([
                  { roleId: 'editor', subjectId: 'bob' },
                  { roleId: 'banned', subjectId: subject },
                ]),
          )
          return { outcome: paramInvalid(outcome), unchanged: JSON.stringify(mock.tables) === JSON.stringify(before) }
        }
        const refused = { outcome: { name: 'subjectId', reason: 'collides' }, unchanged: true }
        expect({
          bag: await attempt('Alice', (a) => a.setSubjectAttributes('alice', { plan: 'pro' })),
          batch: await attempt('ALICE', (a) => a.assignRole('alice', 'editor'), 'many'),
          grants: await attempt('ALICE', (a) => a.assignRole('alice', 'editor', 'org-1')),
        }).toEqual({ bag: refused, batch: refused, grants: refused })
      })

      // The key folds, so the insert skips the grant asked for when another spelling of it is stored at that key.
      it('refuses a grant the insert skipped for another spelling of its role or scope', async () => {
        const { adapter, mock } = await setup()
        mock.tables.assignments.push({ roleId: 'editor', scope: 'ORG-1', subjectId: 'alice' })
        const before = structuredClone(mock.tables)
        expect(paramInvalid(await outcomeOf(adapter.assignRole('alice', 'editor', 'org-1')))).toEqual({
          name: 'scope',
          reason: 'collides',
        })
        expect(mock.tables).toEqual(before)
      })

      it('refuses to grant a role that is stored under another spelling', async () => {
        const { adapter, mock } = await setup()
        await expect(adapter.assignRole('bob', 'EDITOR')).rejects.toThrow('IAM_ROLE_NOT_FOUND')
        expect(mock.tables.assignments).toEqual([])
      })

      it('does not save over a role, a policy or attributes stored under another spelling', async () => {
        const { adapter, mock } = await setup()
        await adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
        await adapter.setSubjectAttributes('erin', { suspended: true })
        const before = structuredClone(mock.tables)
        // Refused before the write, rather than left to the key, which a table of your own may not have.
        const outcomes = [
          await outcomeOf(adapter.saveRole({ id: 'EDITOR', name: 'Taken over', permissions: [] })),
          await outcomeOf(
            adapter.savePolicy({ algorithm: 'allow-overrides', id: 'P1', name: 'Taken over', rules: [] }),
          ),
          await outcomeOf(adapter.setSubjectAttributes('ERIN', { suspended: false })),
        ]
        expect(mock.tables).toEqual(before)
        expect(outcomes.map(paramInvalid)).toEqual([
          { name: 'id', reason: 'collides' },
          { name: 'id', reason: 'collides' },
          { name: 'subjectId', reason: 'collides' },
        ])
      })

      // SECURITY: the delete would take the role of another spelling, and leave the `inherits` edges that name it, so a
      // role created again under that id would go to every holder of a role that inherits it.
      it('does not delete a role or a policy stored under another spelling', async () => {
        const { adapter, mock } = await setup()
        await adapter.saveRole({ id: 'staff', inherits: ['editor'], name: 'Staff', permissions: [] })
        await adapter.assignRole('vic', 'staff')
        await adapter.assignRole('bob', 'editor')
        await adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
        const before = structuredClone(mock.tables)
        const outcomes = [await outcomeOf(adapter.deleteRole('EDITOR')), await outcomeOf(adapter.deletePolicy('P1'))]
        expect({ outcomes: outcomes.map(paramInvalid), tables: mock.tables }).toEqual({
          outcomes: [
            { name: 'id', reason: 'collides' },
            { name: 'id', reason: 'collides' },
          ],
          tables: before,
        })
      })

      it('CONTROL: deletes a role and a policy stored under the id itself, and the edges that name it', async () => {
        const { adapter, mock } = await setup()
        await adapter.saveRole({ id: 'staff', inherits: ['editor'], name: 'Staff', permissions: [] })
        await adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
        await adapter.deleteRole('editor')
        await adapter.deletePolicy('p1')
        await adapter.deletePolicy('never-stored')
        expect({
          inherits: (await adapter.listRoles()).map((r) => [r.id, r.inherits ?? []]),
          policies: mock.tables.policies,
        }).toEqual({ inherits: [['staff', []]], policies: [] })
      })

      it('moves no grant of another spelling to another scope', async () => {
        const { adapter, mock } = await setup()
        await adapter.assignRole('alice', 'editor', 'org-1')
        const moved = [
          await adapter.updateAssignmentScope('ALICE', 'editor', 'org-1', 'org-2'),
          await adapter.updateAssignmentScope('alice', 'editor', 'ORG-1', 'org-2'),
        ]
        expect({ moved, rows: mock.tables.assignments.map((r) => [r.subjectId, r.scope]) }).toEqual({
          moved: [false, false],
          rows: [['alice', 'org-1']],
        })
      })

      // SECURITY: the `DELETE` and the `UPDATE` of a move compare as the columns do, so they would reach a grant of
      // another spelling at either scope too. A table of your own without the unique key can hold both at one scope.
      describe('a move while a grant of another spelling is stored', () => {
        const grant = (id: string, subjectId: string, scope: string, fields: Row = {}): Row => ({
          id,
          roleId: 'editor',
          scope,
          subjectId,
          ...fields,
        })
        const elapsed = { expiresAt: new Date(Date.now() - 60_000) }
        const cases: [string, Row[], string][] = [
          [
            'another subject at the source, stored after',
            [grant('g1', 'alice', 'org-1'), grant('g2', 'ALICE', 'org-1')],
            'subjectId',
          ],
          [
            'another subject at the source, stored first',
            [grant('g1', 'ALICE', 'org-1'), grant('g2', 'alice', 'org-1')],
            'subjectId',
          ],
          [
            'another role at the source',
            [grant('g1', 'alice', 'org-1'), grant('g2', 'alice', 'org-1', { roleId: 'EDITOR' })],
            'roleId',
          ],
          ['another scope at the source', [grant('g1', 'alice', 'org-1'), grant('g2', 'alice', 'ORG-1')], 'fromScope'],
          [
            'another subject at the target',
            [grant('g1', 'alice', 'org-1'), grant('g2', 'ALICE', 'org-2')],
            'subjectId',
          ],
          [
            'another subject next to an elapsed grant at the target',
            [grant('g1', 'alice', 'org-1'), grant('g2', 'alice', 'org-2', elapsed), grant('g3', 'ALICE', 'org-2')],
            'subjectId',
          ],
        ]

        it.each(cases)('%s refuses it and writes nothing', async (_label, rows, name) => {
          const { adapter, mock } = await setup()
          mock.tables.assignments.push(...rows)
          const before = structuredClone(mock.tables)
          const outcome = await outcomeOf(adapter.updateAssignmentScope('alice', 'editor', 'org-1', 'org-2'))
          expect({ outcome: paramInvalid(outcome), tables: mock.tables }).toEqual({
            outcome: { name, reason: 'collides' },
            tables: before,
          })
        })

        it('CONTROL: moves the grant when the other rows are of other subjects and roles', async () => {
          const { adapter, mock } = await setup()
          mock.tables.assignments.push(
            grant('g1', 'alice', 'org-1'),
            grant('g2', 'bob', 'org-1'),
            grant('g3', 'alice', 'org-1', { roleId: 'viewer' }),
          )
          const moved = await adapter.updateAssignmentScope('alice', 'editor', 'org-1', 'org-2')
          expect({ moved, rows: mock.tables.assignments.map((r) => [r.subjectId, r.roleId, r.scope]) }).toEqual({
            moved: true,
            rows: [
              ['alice', 'editor', 'org-2'],
              ['bob', 'editor', 'org-1'],
              ['alice', 'viewer', 'org-1'],
            ],
          })
        })
      })
    })

    // The shipped MySQL tables through drizzle's own MySQL dialect, so the SQL is what a real database receives.
    describe('on the shipped MySQL tables, through drizzle', () => {
      const STORED_ROLE = [
        'editor',
        'Editor',
        null,
        '[]',
        '[]',
        null,
        null,
        null,
        null,
        '2026-01-01 00:00:00.000',
        '2026-01-01 00:00:00.000',
      ]
      const adapterOver = (log: string[]) => {
        let granted = false
        return new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>({
          db: mysqlProxy(async (sql, params, method) => {
            log.push(sql)
            if (sql.includes('@@character_set_client')) return { rows: [UTF8MB4_ROW] }
            if (method === 'execute') {
              granted ||= sql.startsWith('insert into `iam_assignments`')
              return { rows: [{ affectedRows: 1, insertId: 0 }] }
            }
            // The grant the insert wrote, as the read after it finds it.
            if (granted && sql.includes('from `iam_assignments`')) {
              return { rows: [['a1', 'alice', 'editor', null, null, null, null, null, null, null, null]] }
            }
            // `editor` is the one stored role; every other read finds nothing.
            return { rows: sql.includes('from `iam_roles`') && params.includes('editor') ? [STORED_ROLE] : [] }
          }),
          dialect: 'mysql',
          ops: { and, eq, isNull, or },
          tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
        })
      }

      it('asks MySQL to compare the subject ids of a batch under the subject column collation', async () => {
        const sent: { params: unknown[]; sql: string }[] = []
        const db = mysqlProxy(async (sql, params) => {
          sent.push({ params, sql })
          if (sql.includes('@@character_set_client')) return { rows: [UTF8MB4_ROW] }
          if (sql.includes('information_schema')) return { rows: [['utf8mb4', 'utf8mb4_0900_ai_ci']] }
          if (sql.includes('group by')) return { rows: [[1]] }
          return { rows: sql.includes('from `iam_roles`') ? [STORED_ROLE] : [] }
        })
        // The proxy opens no transaction, where a MySQL batch of more than one row is refused first; a driver's does.
        Object.assign(db, { transaction: (body: (tx: unknown) => Promise<unknown>) => body(db) })
        const adapter = new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>({
          db,
          dialect: 'mysql',
          ops: { and, eq, isNull, or },
          tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
        })
        const outcome = await outcomeOf(
          adapter.assignRoleMany([
            { roleId: 'editor', subjectId: 'alice' },
            { roleId: 'editor', subjectId: 'ALICE' },
          ]),
        )
        expect({
          asked: sent.filter((s) => s.sql.includes('information_schema') || s.sql.includes('group by')),
          refused: paramInvalid(outcome),
          wrote: sent.some((s) => s.sql.startsWith('insert')),
        }).toEqual({
          asked: [
            {
              params: ['iam_assignments', 'subject_id'],
              sql: 'select character_set_name, collation_name from information_schema.columns where table_schema = database() and table_name = ? and column_name = ?',
            },
            {
              params: ['alice', 'ALICE', 1],
              sql: 'select 1 from (select ? as v union all select ?) as t group by convert(v using utf8mb4) collate utf8mb4_0900_ai_ci having count(*) > 1 limit ?',
            },
          ],
          refused: { name: 'subjectId', reason: 'collides' },
          wrote: false,
        })
      })

      it('asks MySQL to compare the ids of an import, and the stored ids, under the id column collation', async () => {
        const sent: { params: unknown[]; sql: string }[] = []
        const adapter = new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>({
          db: mysqlProxy(async (sql, params) => {
            if (sql.includes('@@character_set_client')) return { rows: [UTF8MB4_ROW] }
            sent.push({ params, sql })
            if (sql.includes('information_schema')) return { rows: [['utf8mb4', 'utf8mb4_bin']] }
            if (sql.includes('inner join'))
              return {
                rows: [
                  [0, 'viewer'],
                  [1, 'Editor '],
                ],
              }
            return { rows: [] }
          }),
          dialect: 'mysql',
          ops: { and, eq, isNull, or },
          tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
        })
        expect(await adapter.idsKeptAsOne('role', ['viewer', 'editor'])).toEqual({ index: 1, with: 'stored' })
        expect(sent).toEqual([
          {
            params: ['iam_roles', 'id'],
            sql: 'select character_set_name, collation_name from information_schema.columns where table_schema = database() and table_name = ? and column_name = ?',
          },
          {
            params: ['viewer', 0, 'editor', 1, 1],
            sql: 'select min(i), max(i) from (select ? as v, ? as i union all select ?, ?) as t group by convert(v using utf8mb4) collate utf8mb4_bin having count(*) > 1 limit ?',
          },
          {
            params: ['viewer', 0, 'editor', 1],
            sql: 'select t.i, `iam_roles`.`id` from (select ? as v, ? as i union all select ?, ?) as t inner join `iam_roles` on `iam_roles`.`id` = convert(t.v using utf8mb4) collate utf8mb4_bin',
          },
        ])
      })

      // SECURITY: mysql2 sends text in the connection's charset. latin1 kept the low byte of each code unit, so a grant
      // landed under another id, and every non-ASCII character of a JSON column read back as U+FFFD, so a deny on it
      // stopped applying.
      describe('the connection charset', () => {
        const over = (charsets: readonly unknown[], log: string[]) =>
          new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>({
            db: mysqlProxy(async (sql) => {
              log.push(sql)
              return { rows: sql.includes('@@character_set_client') ? [charsets] : [] }
            }),
            dialect: 'mysql',
            ops: { and, eq, isNull, or },
            tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
          })

        it.each([
          ['latin1, set by mysql2 `charset`', ['latin1', 'latin1', 'latin1']],
          ['utf8mb3, the old mysqljs default', ['utf8mb3', 'utf8mb3', 'utf8mb3']],
          ['a results charset of NULL', ['utf8mb4', 'utf8mb4', null]],
          ['a client charset a SET NAMES changed', ['cp1251', 'utf8mb4', 'utf8mb4']],
        ])('refuses %s before any other statement, on reads and writes', async (_label, charsets) => {
          const log: string[] = []
          const adapter = over(charsets, log)
          const outcomes = [
            await outcomeOf(adapter.getSubjectRoles('alice')),
            await outcomeOf(adapter.listPolicies()),
            await outcomeOf(adapter.assignRole('alice', 'editor')),
            await outcomeOf(adapter.setSubjectAttributes('alice', { region: 'Z\u00fcrich' })),
          ]
          expect({
            codes: outcomes.map((o) => (o as IamError).code),
            statements: log.filter((sql) => !sql.includes('@@character_set_client')),
          }).toEqual({ codes: Array(4).fill('IAM_DRIZZLE_CHARSET_UNSUPPORTED'), statements: [] })
          expect(
            metaOf(outcomes[0] as IamError<'IAM_DRIZZLE_CHARSET_UNSUPPORTED'>, 'IAM_DRIZZLE_CHARSET_UNSUPPORTED'),
          ).toEqual({
            client: String(charsets[0]),
            connection: String(charsets[1]),
            results: String(charsets[2]),
          })
        })

        it('asks once on utf8mb4, and once more on a client a transaction rebinds it to', async () => {
          const log: string[] = []
          const adapter = over(['utf8mb4', 'utf8mb4', 'utf8mb4'], log)
          await adapter.getSubjectRoles('alice')
          await adapter.getSubjectRoles('bob')
          await adapter.withClient(adapter['_db']).getSubjectRoles('alice')
          expect(log.filter((sql) => sql.includes('@@character_set_client'))).toEqual([
            'select @@character_set_client, @@character_set_connection, @@character_set_results from dual',
            'select @@character_set_client, @@character_set_connection, @@character_set_results from dual',
          ])
        })
      })

      it('writes a grant with an ON DUPLICATE KEY UPDATE that changes nothing, not INSERT IGNORE', async () => {
        const log: string[] = []
        await adapterOver(log).assignRole('alice', 'editor')
        const inserts = log.filter((s) => s.startsWith('insert'))
        expect(inserts).toHaveLength(1)
        // `updated_at` too: drizzle adds every `$onUpdate` column to the `set` unless it is named.
        expect(inserts[0]).toMatch(
          /^insert into `iam_assignments` .* on duplicate key update `id` = `iam_assignments`\.`id`, `updated_at` = `iam_assignments`\.`updated_at`$/,
        )
      })

      it('refuses a subject id one character longer than the column before it sends a statement', async () => {
        const log: string[] = []
        const outcome = await outcomeOf(adapterOver(log).assignRole('a'.repeat(192), 'editor'))
        expect({ log, refused: paramInvalid(outcome) }).toEqual({
          log: [],
          refused: { length: 192, name: 'subjectId', reason: 'too-long' },
        })
      })
    })
  })

  // SECURITY: the rewrite's `UPDATE` holds only while `inherits` holds the text read with the row, exactly. A plain `=`
  // compares under the column's collation, and MySQL's default one takes `Viewer` for `viewer`, so a change of case made
  // meanwhile would be written over. The mock above compares text as JavaScript does, so only the SQL shows this.
  describe('deleteRole compares inherits exactly, in the SQL each dialect sends', () => {
    type Sent = { method: string; params: unknown[]; sql: string }
    /** The row of staff holding `inherits`, then that text again, as the rewrite selects them. */
    const staffRow = (inherits: string) => [
      'staff',
      'Staff',
      null,
      '[]',
      inherits,
      null,
      null,
      null,
      null,
      null,
      null,
      inherits,
    ]

    /** The rows a database answers: staff for the rewrite's read, staff without the edge once it is written. */
    function answer({ sql }: Sent): unknown[][] {
      if (!sql.includes('iam_inherits_text')) return []
      return [staffRow(sql.includes(' where ') ? '["viewer"]' : '["editor","viewer"]')]
    }

    const dbFor: Record<'mysql' | 'pg' | 'sqlite', (log: Sent[]) => IamDrizzle.AnyDrizzleDb> = {
      mysql: (log) =>
        mysqlProxy(async (sql, params, method) => {
          if (sql.includes('@@character_set_client')) return { rows: [UTF8MB4_ROW] }
          const sent = { method, params, sql }
          log.push(sent)
          return method === 'execute' ? { rows: [{ affectedRows: 1, insertId: 0 }] } : { rows: answer(sent) }
        }),
      pg: (log) =>
        pgProxy(async (sql, params, method) => {
          const sent = { method, params, sql }
          log.push(sent)
          return { rows: method === 'all' ? answer(sent) : [] }
        }),
      sqlite: (log) =>
        sqliteProxy(async (sql, params, method) => {
          const sent = { method, params, sql }
          log.push(sent)
          return { rows: method === 'all' ? answer(sent) : [] }
        }),
    }
    const tablesFor = {
      mysql: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
      pg: {
        assignments: pgTables.iamAssignments,
        attrs: pgTables.iamSubjectAttrs,
        policies: pgTables.iamPolicies,
        roles: pgTables.iamRoles,
      },
      sqlite: {
        assignments: sqliteTables.iamAssignments,
        attrs: sqliteTables.iamSubjectAttrs,
        policies: sqliteTables.iamPolicies,
        roles: sqliteTables.iamRoles,
      },
    }

    it.each([
      {
        dialect: 'pg',
        read: '"inherits"::text as "iam_inherits_text"',
        update:
          'update "iam_roles" set "inherits" = $1::jsonb, "updated_at" = $2 where ("iam_roles"."id" = $3 and ' +
          '"iam_roles"."inherits"::text collate "C" = $4)',
      },
      {
        dialect: 'mysql',
        read: 'cast(`inherits` as char character set utf8mb4) as `iam_inherits_text`',
        update:
          'update `iam_roles` set `inherits` = ?, `updated_at` = ? where (`iam_roles`.`id` = ? and ' +
          'cast(cast(`iam_roles`.`inherits` as char character set utf8mb4) as binary) = cast(? as binary))',
      },
      {
        dialect: 'sqlite',
        read: '"inherits" as "iam_inherits_text"',
        update:
          'update "iam_roles" set "inherits" = ?, "updated_at" = ? where ("iam_roles"."id" = ? and ' +
          '"iam_roles"."inherits" = ? collate binary)',
      },
    ] as const)(
      'on $dialect, the UPDATE holds while the column holds that text byte for byte',
      async ({ dialect, read, update }) => {
        const log: Sent[] = []
        const adapter = new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, typeof dialect>({
          db: dbFor[dialect](log),
          dialect,
          json: dialect === 'sqlite' ? 'string' : 'native',
          ops: { and, eq, isNull, or },
          tables: tablesFor[dialect],
        })
        await adapter.deleteRole('editor')
        const writes = log.filter((s) => s.sql.startsWith('update'))
        expect({
          read: log.some((s) => s.sql.startsWith('select') && s.sql.includes(read)),
          writes: writes.map((s) => ({ params: [s.params[0], s.params[2], s.params[3]], sql: s.sql })),
        }).toEqual({
          read: true,
          writes: [{ params: ['["viewer"]', 'staff', '["editor","viewer"]'], sql: update }],
        })
      },
    )
  })

  describe('factories', () => {
    it('iamDrizzleAdapter builds an adapter equivalent to `new IamDrizzleAdapter(...)`', async () => {
      const m = makeDrizzleMock()
      const built = iamDrizzleAdapter<A, R, Ro, S>(m.config)
      expect(built).toBeInstanceOf(IamDrizzleAdapter)
      await built.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
      expect((await built.listPolicies()).map((p) => p.id)).toEqual(['p1'])
    })

    it('createIamDrizzleAdapter builds an adapter bound to the config it was handed', async () => {
      const m = makeDrizzleMock()
      const built = createIamDrizzleAdapter<IamConfig.IAccessConfig<A, R, Ro, S>, IamDrizzle.AnyDrizzleDb>(m.config)
      expect(built).toBeInstanceOf(IamDrizzleAdapter)
      await built.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
      expect(m.tables.roles.map((r) => r.id)).toEqual(['editor'])
    })

    it('each factory call gets its own db, not a shared one', async () => {
      const a = iamDrizzleAdapter<A, R, Ro, S>(makeDrizzleMock().config)
      const b = iamDrizzleAdapter<A, R, Ro, S>(makeDrizzleMock().config)
      await a.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
      expect(await b.listPolicies()).toEqual([])
    })
  })
})

// SECURITY: `import` asks these of every row before its first write. Without them a row the store refused at its write
// stopped the import there, after replace mode had deleted a stored deny.
// SECURITY: a batch in more than one statement, as one over a statement's bound parameters or a revoke with no `ops.or`,
// let a check between two statements see a grant without the ban beside it, and a failure part-way left the statements
// before it in force until they were taken back.
describe('a batch that takes more than one statement', () => {
  /** Rows one insert holds on this mock: 65,535 bound parameters over its four assignment columns. */
  const PER_INSERT = Math.floor(65_535 / 4)
  /** Editor for alice at `count` scopes of its own, then viewer, unscoped, which lands in a later statement. */
  const twoRoles = (count: number) => [
    ...Array.from({ length: count }, (_, i) => ({ roleId: 'editor' as Ro, scope: `s-${i}` as S, subjectId: 'alice' })),
    { roleId: 'viewer' as Ro, subjectId: 'alice' },
  ]
  const notAtomic = { code: 'IAM_ENGINE_BATCH_NOT_ATOMIC', meta: { subjectId: 'alice' } }

  /**
   * The pg mock, with `db.transaction` that runs its body on the same tables and puts the grants back as they were
   * when it began where the body throws. `inTransaction` says whether a statement runs inside one.
   */
  function store({ onCommit, transactions }: { onCommit?: () => void; transactions: boolean }) {
    const mock = makeDrizzleMock()
    mock.tables.roles.push({ id: 'editor' }, { id: 'viewer' })
    let depth = 0
    if (transactions) {
      Object.assign(mock.config.db, {
        transaction: vi.fn(async (body: (tx: unknown) => Promise<unknown>) => {
          const before = mock.tables.assignments.map((row) => ({ ...row }))
          depth++
          try {
            const result = await body(mock.config.db)
            onCommit?.()
            return result
          } catch (err) {
            mock.tables.assignments.splice(0, mock.tables.assignments.length, ...before)
            throw err
          } finally {
            depth--
          }
        }),
      })
    }
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    return { adapter, inTransaction: () => depth > 0, mock }
  }

  it('assignRoleMany writes every insert inside one transaction, and a failure part-way leaves nothing', async () => {
    const { adapter, inTransaction, mock } = store({ transactions: true })
    const insert = mock.config.db.insert as unknown as ReturnType<typeof vi.fn>
    const real = insert.getMockImplementation() as (ref: unknown) => unknown
    const outside: number[] = []
    let inserts = 0
    insert.mockImplementation((ref: unknown) => {
      if (!inTransaction()) outside.push(inserts)
      inserts++
      if (inserts === 2) throw new Error('connection reset')
      return real(ref)
    })

    await expect(adapter.assignRoleMany(twoRoles(PER_INSERT))).rejects.toThrow('connection reset')
    expect([inserts, outside, mock.tables.assignments.length]).toEqual([2, [], 0])
  }, 60_000)

  // SECURITY: read only inside the transaction, a role another connection deleted as the batch committed, whose delete
  // could not see the batch's rows, left grants with no role on a table with no foreign key, and they went to their
  // holders again with a role created later under that id.
  it('assignRoleMany reads its roles again once its own transaction commits', async () => {
    const { adapter, mock } = store({
      onCommit: () =>
        mock.tables.roles.splice(
          mock.tables.roles.findIndex((r) => r.id === 'viewer'),
          1,
        ),
      transactions: true,
    })

    const err = await adapter
      .assignRoleMany([
        { roleId: 'editor' as Ro, subjectId: 'alice' },
        { roleId: 'viewer' as Ro, subjectId: 'bob' },
      ])
      .catch((e: unknown) => e)
    expect([hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND'), mock.tables.assignments]).toEqual([true, []])
  })

  it('revokeRoleMany takes every run inside one transaction', async () => {
    const { adapter, inTransaction, mock } = store({ transactions: true })
    for (const row of twoRoles(250)) mock.tables.assignments.push({ ...row, id: mock.tables.assignments.length + 1 })
    const remove = mock.config.db.delete as unknown as ReturnType<typeof vi.fn>
    const real = remove.getMockImplementation() as (ref: unknown) => unknown
    const outside: number[] = []
    remove.mockImplementation((ref: unknown) => {
      if (!inTransaction()) outside.push(remove.mock.calls.length)
      return real(ref)
    })

    expect(await adapter.revokeRoleMany(twoRoles(250))).toHaveLength(251)
    expect([outside, mock.tables.assignments.length]).toEqual([[], 0])
  })

  it('where no transaction opens, refuses a batch giving one subject two roles in two inserts, writing nothing', async () => {
    const { adapter, mock } = store({ transactions: false })
    await expect(adapter.assignRoleMany(twoRoles(PER_INSERT))).rejects.toMatchObject(notAtomic)
    expect(mock.tables.assignments).toEqual([])
  }, 60_000)

  it('where no transaction opens, refuses a revoke of two roles of one subject in two deletes, removing nothing', async () => {
    const { adapter, mock } = store({ transactions: false })
    for (const row of twoRoles(250)) mock.tables.assignments.push({ ...row, id: mock.tables.assignments.length + 1 })
    await expect(adapter.revokeRoleMany(twoRoles(250))).rejects.toMatchObject(notAtomic)
    expect(mock.tables.assignments).toHaveLength(251)
  })

  it('without ops.or, where no transaction opens, refuses a revoke of two roles of one subject', async () => {
    const { mock } = store({ transactions: false })
    const { or: _or, ...ops } = mock.config.ops ?? {}
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>({ ...mock.config, ops } as TestConfig)
    mock.tables.assignments.push(
      { id: 1, roleId: 'editor', scope: null, subjectId: 'alice' },
      { id: 2, roleId: 'viewer', scope: null, subjectId: 'ALICE' },
    )
    await expect(
      adapter.revokeRoleMany([
        { roleId: 'editor' as Ro, subjectId: 'alice' },
        { roleId: 'viewer' as Ro, subjectId: 'ALICE' },
      ]),
    ).rejects.toMatchObject({ code: 'IAM_ENGINE_BATCH_NOT_ATOMIC', meta: { subjectId: 'ALICE' } })
    expect(mock.tables.assignments).toHaveLength(2)
  })

  it('CONTROL: where no transaction opens, writes a batch in two statements that gives each subject one role', async () => {
    const { adapter, mock } = store({ transactions: false })
    const rows = twoRoles(250).map((row) => ({ ...row, roleId: 'editor' as Ro }))
    for (const row of rows) mock.tables.assignments.push({ ...row, id: mock.tables.assignments.length + 1 })
    expect(await adapter.revokeRoleMany(rows)).toHaveLength(251)
    expect(mock.tables.assignments).toEqual([])
  })

  it('CONTROL: where no transaction opens, writes a batch in one statement that gives one subject two roles', async () => {
    const { adapter, mock } = store({ transactions: false })
    expect(await adapter.assignRoleMany(twoRoles(2))).toEqual([0, 1, 2])
    expect(mock.tables.assignments).toHaveLength(3)
  })
})

/**
 * Gives a mock `db` a `transaction` that runs its body on the same tables, puts the grants back where it throws, and
 * calls `onCommit` once it resolves; and gives each read of the roles table a `for(mode)` that records the lock and
 * whether it was taken inside a transaction.
 */
function withLockingTransactions(
  config: { db: unknown; tables: { roles: unknown } },
  tables: { assignments: Row[] },
  onCommit?: () => void,
) {
  const db = config.db as { select: (fields?: unknown) => { from: (ref: unknown) => Record<string, unknown> } }
  const select = db.select.bind(db)
  let depth = 0
  const locks: [mode: string, inTransaction: boolean][] = []
  Object.assign(db, {
    select: (fields?: unknown) => ({
      from: (ref: unknown) => {
        const chain = select(fields).from(ref)
        if (ref === config.tables.roles) {
          chain.for = (mode: string) => {
            locks.push([mode, depth > 0])
            return chain
          }
        }
        return chain
      },
    }),
    transaction: async (body: (tx: unknown) => Promise<unknown>) => {
      const before = tables.assignments.map((row) => ({ ...row }))
      depth++
      try {
        const result = await body(db)
        onCommit?.()
        return result
      } catch (err) {
        tables.assignments.splice(0, tables.assignments.length, ...before)
        throw err
      } finally {
        depth--
      }
    },
  })
  return { locks }
}

// SECURITY: read without a lock, a role another connection deleted while the batch ran was gone before the batch
// committed, and that delete could not see the batch's rows, so on a table with no foreign key on the role the grants
// stayed with no role. Locked, the delete waits for the commit, and its second sweep of the grants takes them.
describe('a grant batch on a transaction of its own locks each role it reads', () => {
  const BATCH = [
    { roleId: 'editor' as Ro, subjectId: 'u1' },
    { roleId: 'viewer' as Ro, subjectId: 'u2' },
  ]

  it('with FOR SHARE on Postgres, inside the transaction', async () => {
    const mock = makeDrizzleMock()
    mock.tables.roles.push({ id: 'editor' }, { id: 'viewer' })
    const { locks } = withLockingTransactions(mock.config, mock.tables)
    await new IamDrizzleAdapter<A, R, Ro, S>(mock.config).assignRoleMany(BATCH)
    expect(locks).toEqual([
      ['share', true],
      ['share', true],
    ])
  })

  it('with FOR UPDATE on MySQL, inside the transaction', async () => {
    const mock = makeMysqlMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
    for (const id of ['editor', 'viewer'] as Ro[]) await adapter.saveRole({ id, name: id, permissions: [] })
    const { locks } = withLockingTransactions(mock.config, mock.tables)
    await adapter.assignRoleMany(BATCH)
    expect(locks).toEqual([
      ['update', true],
      ['update', true],
    ])
  })

  it('CONTROL: with no lock where the driver opens no transaction', async () => {
    const mock = makeDrizzleMock()
    mock.tables.roles.push({ id: 'editor' }, { id: 'viewer' })
    const { locks } = withLockingTransactions(mock.config, mock.tables)
    Reflect.deleteProperty(mock.config.db as object, 'transaction')
    await new IamDrizzleAdapter<A, R, Ro, S>(mock.config).assignRoleMany(BATCH)
    expect(locks).toEqual([])
  })

  // SECURITY: with no transaction, a MySQL batch refused after its inserts, as by a grant another writer raced in, left
  // its rows live while the call threw and sent no event, and MySQL names no rows it inserted to take them back.
  it('on MySQL with no transaction, refuses a batch of more than one row before any insert', async () => {
    const mock = makeMysqlMock()
    Reflect.deleteProperty(mock.config.db as object, 'transaction')
    const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
    for (const id of ['editor', 'viewer'] as Ro[]) await adapter.saveRole({ id, name: id, permissions: [] })
    const insert = mock.config.db.insert as unknown as ReturnType<typeof vi.fn>
    insert.mockClear()

    await expect(adapter.assignRoleMany(BATCH)).rejects.toMatchObject({
      code: 'IAM_ENGINE_BATCH_NOT_ATOMIC',
      meta: { subjectId: 'u1' },
    })
    await expect(adapter.revokeRoleMany(BATCH)).rejects.toMatchObject({ code: 'IAM_ENGINE_BATCH_NOT_ATOMIC' })
    expect([insert.mock.calls.length, mock.tables.assignments]).toEqual([0, []])
    expect(await adapter.assignRoleMany(BATCH.slice(0, 1))).toBeNull()
    expect(mock.tables.assignments.map((r) => r.subjectId)).toEqual(['u1'])
  })

  // MySQL names no rows it inserted, so it cannot tell its grants from another writer's: a batch refused once it has
  // committed drops the grants of the role gone, whoever wrote them, and keeps the rest. Taking the rows it took for its
  // own took another writer's grant, which may be a ban, where the insert had skipped it.
  it("on MySQL, keeps another writer's grant when a role is found gone after the commit", async () => {
    const mock = makeMysqlMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S, IamDrizzle.AnyDrizzleDb, 'mysql'>(mock.config)
    for (const id of ['editor', 'viewer'] as Ro[]) await adapter.saveRole({ id, name: id, permissions: [] })
    withLockingTransactions(mock.config, mock.tables, () =>
      mock.tables.roles.splice(
        mock.tables.roles.findIndex((r) => r.id === 'viewer'),
        1,
      ),
    )
    // Another writer stores u1's editor grant between the batch's reads and its insert, which then skips it.
    const insert = mock.config.db.insert as unknown as ReturnType<typeof vi.fn>
    const real = insert.getMockImplementation() as (ref: unknown) => unknown
    insert.mockImplementation((ref: unknown) => {
      if (ref === mock.config.tables.assignments && mock.tables.assignments.length === 0) {
        mock.tables.assignments.push({ createdBy: 'other', roleId: 'editor', scope: null, subjectId: 'u1' })
      }
      return real(ref)
    })

    const err = await adapter.assignRoleMany(BATCH).catch((e: unknown) => e)
    expect([hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND'), mock.tables.assignments]).toEqual([
      true,
      [{ createdBy: 'other', roleId: 'editor', scope: null, subjectId: 'u1' }],
    ])
  })
})

describe('assertWritableId and assertWritableRow refuse what the writes would', () => {
  const adapterOn = (dialect: 'mysql' | 'pg' | 'sqlite') => {
    const tables = {
      mysql: { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs },
      pg: pgTables,
      sqlite: sqliteTables,
    }[dialect]
    return new IamDrizzleAdapter({
      db: {} as IamDrizzle.AnyDrizzleDb,
      dialect,
      ops: { and, eq, isNull, or },
      tables: {
        assignments: tables.iamAssignments,
        attrs: tables.iamSubjectAttrs,
        policies: tables.iamPolicies,
        roles: tables.iamRoles,
      },
    } as never)
  }
  const refusal = (check: () => unknown) => {
    try {
      check()
      return 'ok'
    } catch (err) {
      return paramInvalid(err)
    }
  }
  const role = (fields: Partial<AccessControl.IRole>): AccessControl.IRole => ({
    id: 'r1',
    name: 'Role',
    permissions: [],
    ...fields,
  })
  const policy = (fields: Partial<AccessControl.IPolicy>): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p1',
    name: 'Policy',
    rules: [],
    ...fields,
  })

  it('on MySQL, an id, a name, a description or a scope longer than its column', () => {
    const a = adapterOn('mysql')
    expect({
      description: refusal(() => a.assertWritableRow('policy', policy({ description: 'd'.repeat(1025) }))),
      fits: refusal(() => a.assertWritableRow('role', role({ description: 'd'.repeat(1024), name: 'n'.repeat(191) }))),
      id: refusal(() => a.assertWritableId('role', 'r'.repeat(192))),
      name: refusal(() => a.assertWritableRow('role', role({ name: 'n'.repeat(192) }))),
      scope: refusal(() => a.assertWritableRow('role', role({ scope: 's'.repeat(192) }))),
    }).toEqual({
      description: { length: 1025, name: 'description', reason: 'too-long' },
      fits: 'ok',
      id: { length: 192, name: 'id', reason: 'too-long' },
      name: { length: 192, name: 'name', reason: 'too-long' },
      scope: { length: 192, name: 'scope', reason: 'too-long' },
    })
  })

  // Postgres refused a 1,000-character CJK id at the write: "index row size 3016 exceeds btree version 4 maximum 2704".
  it('on Postgres, an id over 2,692 UTF-8 bytes, the largest key its btree index holds', () => {
    const a = adapterOn('pg')
    expect({
      at: refusal(() => a.assertWritableId('policy', `${'\u4e00'.repeat(897)}x`)),
      over: refusal(() => a.assertWritableRow('role', role({ id: '\u4e00'.repeat(898) }))),
      text: refusal(() => a.assertWritableRow('role', role({ description: 'd'.repeat(5000), name: 'n'.repeat(5000) }))),
    }).toEqual({
      at: 'ok',
      over: { length: 2694, name: 'id', reason: 'too-long' },
      text: 'ok',
    })
  })

  // A role's scope has an index on Postgres too, idx_iam_roles_scope, with the same key limit.
  it('on Postgres, a role scope over 2,692 UTF-8 bytes', () => {
    const a = adapterOn('pg')
    expect([
      refusal(() => a.assertWritableRow('role', role({ scope: `${'\u4e00'.repeat(897)}x` }))),
      refusal(() => a.assertWritableRow('role', role({ scope: '\u4e00'.repeat(898) }))),
    ]).toEqual(['ok', { length: 2694, name: 'scope', reason: 'too-long' }])
  })

  // The actor goes to created_by and updated_by, varchar(191) on MySQL.
  it('on MySQL, an actor longer than its column', () => {
    const a = adapterOn('mysql')
    expect([
      refusal(() => a.assertWritableRow('policy', policy({}), { actor: 'a'.repeat(191) })),
      refusal(() => a.assertWritableRow('role', role({}), { actor: 'a'.repeat(192) })),
    ]).toEqual(['ok', { length: 192, name: 'actor', reason: 'too-long' }])
  })

  // MySQL refuses a JSON document nested deeper than 100, counting the scalar inside.
  const deeper = (field: string) => `"${field}" is nested deeper than the 100 levels MySQL keeps in a JSON column`
  it('on MySQL, a JSON column nested deeper than 100', () => {
    const nested = (depth: number): unknown => {
      let value: unknown = 1
      for (let i = 1; i < depth; i++) value = { n: value }
      return value
    }
    const a = adapterOn('mysql')
    // `permissions` is a list (1) of permissions (2) whose `conditions` start at 3.
    const permission = (depth: number) => [{ action: 'read', conditions: nested(depth), resource: 'post' }]
    expect({
      fits: refusal(() => a.assertWritableRow('role', role({ metadata: nested(100) as never }))),
      metadata: refusal(() => a.assertWritableRow('role', role({ metadata: nested(101) as never }))),
      permissions: refusal(() => a.assertWritableRow('role', role({ permissions: permission(99) as never }))),
      pg: refusal(() => adapterOn('pg').assertWritableRow('role', role({ metadata: nested(101) as never }))),
    }).toEqual({
      fits: 'ok',
      metadata: expect.objectContaining({
        meta: { issues: [`LIMIT_EXCEEDED at "metadata": ${deeper('metadata')}`], kind: 'role' },
      }),
      permissions: expect.objectContaining({
        meta: { issues: [`LIMIT_EXCEEDED at "permissions": ${deeper('permissions')}`], kind: 'role' },
      }),
      pg: 'ok',
    })
  })

  it('on SQLite, every id and row the validator takes', () => {
    const a = adapterOn('sqlite')
    expect(
      refusal(() => a.assertWritableRow('role', role({ id: '\u4e00'.repeat(1000), name: 'n'.repeat(5000) }))),
    ).toBe('ok')
  })

  it('saveRole refuses the same, before it sends a statement', async () => {
    const log: string[] = []
    const adapter = new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>({
      db: mysqlProxy(async (sql) => {
        log.push(sql)
        return { rows: sql.includes('@@character_set_client') ? [UTF8MB4_ROW] : [] }
      }),
      dialect: 'mysql',
      ops: { and, eq, isNull, or },
      tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
    })
    const outcome = await outcomeOf(adapter.saveRole({ id: 'r1', name: 'n'.repeat(192), permissions: [] }))
    expect({ log, refused: paramInvalid(outcome) }).toEqual({
      log: [],
      refused: { length: 192, name: 'name', reason: 'too-long' },
    })
  })
})

// SECURITY: MySQL's JSON parser keeps some numbers of 16 and 17 significant digits as a neighbour. A deny on
// `score lt 1` read back `lt 1` over a score of 0.9999999999999999 stored as 1, and let the subject through.
describe('on MySQL, a JSON number its parser would keep as another is refused before the write', () => {
  const inexact = 0.1 + 0.2
  const tables = { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles }
  const over = (dialect: 'mysql' | 'pg') => {
    const log: string[] = []
    const db =
      dialect === 'mysql'
        ? mysqlProxy(async (sql) => {
            log.push(sql)
            return { rows: sql.includes('@@character_set_client') ? [UTF8MB4_ROW] : [] }
          })
        : ({} as IamDrizzle.AnyDrizzleDb)
    const adapter = new IamDrizzleAdapter({
      db,
      dialect,
      ops: { and, eq, isNull, or },
      tables:
        dialect === 'mysql'
          ? tables
          : {
              assignments: pgTables.iamAssignments,
              attrs: pgTables.iamSubjectAttrs,
              policies: pgTables.iamPolicies,
              roles: pgTables.iamRoles,
            },
    } as never) as IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'mysql'>
    return { adapter, writes: () => log.filter((sql) => !/^select/i.test(sql)) }
  }
  const lt = (value: number): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p1',
    name: 'P1',
    rules: [
      {
        actions: ['delete'],
        conditions: { all: [{ field: 'subject.attributes.score', operator: 'lt', value }] },
        effect: 'deny',
        id: 'r1',
        priority: 1,
        resources: ['*'],
      },
    ],
  })
  const issues = (check: () => unknown) => {
    try {
      check()
      return 'ok'
    } catch (err) {
      return hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') ? err.meta.issues : String(err)
    }
  }
  const MESSAGE =
    'INVALID_TYPE at "rules[0].conditions.all[0].value": "rules[0].conditions.all[0].value" has more than 15 ' +
    "significant digits, which MySQL's JSON keeps as another number"

  it('in a condition of a policy, and keeps a number of 15 digits and a whole number', () => {
    const { adapter } = over('mysql')
    // A whole number below 2^63 is kept as a 64-bit integer; from 2^63 MySQL parses it as a double. A double parse is
    // shown exact only for at most 15 digits times a power of ten from 10^-22 to 10^22.
    const row = (value: number) => issues(() => adapter.assertWritableRow('policy', lt(value)))
    expect({
      e21: row(1e21),
      eMinus22: row(1.5e-21),
      fifteen: row(0.123456789012345),
      huge: row(1.5e300),
      inexact: row(inexact),
      over64: row(2 ** 63),
      smallest: row(5e-324),
      tiny: row(1.5e-30),
      whole: row(2 ** 53 + 2),
    }).toEqual({
      e21: 'ok',
      eMinus22: 'ok',
      fifteen: 'ok',
      huge: [MESSAGE],
      inexact: [MESSAGE],
      over64: [MESSAGE],
      smallest: [MESSAGE],
      tiny: [MESSAGE],
      whole: 'ok',
    })
  })

  // A stored number MySQL read back as another is written again with the merged bag, so it is checked there too, and
  // the refusal names the stored key to correct.
  it('setSubjectAttributes refuses a merged bag whose stored number MySQL would change, naming its key', async () => {
    const log: string[] = []
    const db = mysqlProxy(async (sql) => {
      log.push(sql)
      if (sql.includes('@@character_set_client')) return { rows: [UTF8MB4_ROW] }
      if (/^select/i.test(sql) && sql.includes('iam_subject_attrs')) {
        return { rows: [['alice', JSON.stringify({ score: 0.30000000000000004 }), null, null, null, null]] }
      }
      return { rows: [] }
    })
    const adapter = new IamDrizzleAdapter({ db, dialect: 'mysql', ops: { and, eq, isNull, or }, tables } as never)
    const outcome = await outcomeOf(adapter.setSubjectAttributes('alice', { suspended: true }))
    expect({
      refused: hasIamErrorCode(outcome, 'IAM_ATTRIBUTES_INVALID') ? outcome.meta : outcome,
      writes: log.filter((sql) => !/^select/i.test(sql)),
    }).toEqual({
      refused: { adapter: 'drizzle', key: 'score', reason: 'not-storable', subjectId: 'alice' },
      writes: [],
    })
    // Corrected in the same call, it is written.
    expect(await outcomeOf(adapter.setSubjectAttributes('alice', { score: 0.3, suspended: true }))).not.toSatisfy(
      (err: unknown) => hasIamErrorCode(err, 'IAM_ATTRIBUTES_INVALID'),
    )
  })

  it('CONTROL: Postgres jsonb keeps every double, so nothing is refused there', () => {
    expect(issues(() => over('pg').adapter.assertWritableRow('policy', lt(inexact)))).toBe('ok')
  })

  it('savePolicy, setSubjectAttributes and a grant with attributes send no write', async () => {
    const { adapter, writes } = over('mysql')
    const refused = [
      await outcomeOf(adapter.savePolicy(lt(1 - 2 ** -53))),
      await outcomeOf(adapter.setSubjectAttributes('alice', { score: 1 - 2 ** -53 })),
      await outcomeOf(adapter.assignRole('alice', 'editor', 'org-1', { attributes: { score: inexact } })),
    ].map((err) =>
      hasIamErrorCode(err, 'IAM_ATTRIBUTES_INVALID')
        ? err.meta
        : hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')
          ? err.meta.issues.length
          : err,
    )
    expect({ refused, writes: writes() }).toEqual({
      refused: [
        1,
        { adapter: 'drizzle', key: 'score', reason: 'not-storable', subjectId: 'alice' },
        { adapter: 'drizzle', key: 'score', reason: 'not-storable', subjectId: 'alice' },
      ],
      writes: [],
    })
  })
})
