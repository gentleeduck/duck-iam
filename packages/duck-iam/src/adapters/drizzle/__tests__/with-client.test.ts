// `withClient` rebinds the adapter to a caller's transaction handle.
// Pins that writes land on the rebound client's tables and never on the original's.
import { describe, expect, it } from 'vitest'
import type { IamAdapter } from '../../../core/types/adapter'
import { IamMemoryAdapter } from '../../memory'
import { type IamDrizzle, IamDrizzleAdapter } from '../index'
import { fakeSql } from './fake-sql'

type Row = Record<string, unknown>

/** A db stand-in that records the rows `assignRole` inserts. */
function makeDb(): { db: IamDrizzle.AnyDrizzleDb; rows: Row[] } {
  const rows: Row[] = []
  const db: IamDrizzle.AnyDrizzleDb = {
    delete: () => ({ where: () => Promise.resolve() }),
    insert: () => ({
      values: (data: Row) => ({
        // The insert lands and names the grant, as `RETURNING` does on Postgres and SQLite.
        onConflictDoNothing: () => ({
          returning: () => {
            rows.push(data)
            return Promise.resolve([data])
          },
        }),
      }),
    }),
    // Every role is stored, under the id asked for, since `assignRole` refuses a grant of one that is not.
    select: () => ({
      from: (table: unknown) => ({
        where: (cond: { val?: unknown }) =>
          table === TABLES.roles ? Promise.resolve([{ id: cond.val }]) : Promise.resolve([]),
      }),
    }),
    update: () => ({ set: () => ({ where: () => Promise.resolve() }) }),
  }
  return { db, rows }
}

const TABLES = {
  assignments: {
    attributes: { __col: 'attributes' },
    roleId: { __col: 'roleId' },
    scope: { __col: 'scope' },
    subjectId: { __col: 'subjectId' },
  },
  attrs: {},
  policies: {},
  roles: {},
} as unknown as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>['tables']

const OPS = {
  and: () => undefined,
  eq: (_col: unknown, val: unknown) => fakeSql({ val }),
} satisfies IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>['ops']

describe('IamAdapter.withClient', () => {
  it('the memory adapter deliberately does not implement it', () => {
    // A Map has no transaction to join, so the engine must refuse rather than write outside the caller's tx.
    // Typed as the interface, because that is what a consumer holds.
    const adapter: IamAdapter.IAdapter = new IamMemoryAdapter()

    expect(adapter.withClient).toBeUndefined()
  })

  it('the drizzle adapter exposes it', () => {
    const { db } = makeDb()
    const adapter = new IamDrizzleAdapter<'read', 'post', 'editor', 'org-1'>({ db, ops: OPS, tables: TABLES })

    expect(adapter.withClient).toBeTypeOf('function')
  })

  it('writes on the rebound adapter land on the new client, not the original', async () => {
    const original = makeDb()
    const other = makeDb()
    const adapter = new IamDrizzleAdapter<'read', 'post', 'editor', 'org-1'>({
      db: original.db,
      ops: OPS,
      tables: TABLES,
    })

    const bound = adapter.withClient(other.db)
    await bound.assignRole('u1', 'editor', 'org-1')

    expect(other.rows).toEqual([
      { attributes: null, expiresAt: null, roleId: 'editor', scope: 'org-1', startsAt: null, subjectId: 'u1' },
    ])
    expect(original.rows).toEqual([])
  })

  it('the original adapter keeps writing to its own client after a rebind', async () => {
    const original = makeDb()
    const other = makeDb()
    const adapter = new IamDrizzleAdapter<'read', 'post', 'editor', 'org-1'>({
      db: original.db,
      ops: OPS,
      tables: TABLES,
    })

    adapter.withClient(other.db)
    await adapter.assignRole('u2', 'editor')

    expect(original.rows).toHaveLength(1)
    expect(other.rows).toEqual([])
  })

  it('carries the rest of the config across the rebind', async () => {
    // `json: 'string'` must survive, or the rebound adapter writes a different encoding mid-transaction.
    const original = makeDb()
    const other = makeDb()
    const adapter = new IamDrizzleAdapter<'read', 'post', 'editor', 'org-1'>({
      db: original.db,
      json: 'string',
      ops: OPS,
      tables: TABLES,
    })

    await adapter.withClient(other.db).assignRole('u3', 'editor', 'org-1', { attributes: { dept: 'eng' } })

    expect(other.rows[0]?.attributes).toBe('{"dept":"eng"}')
  })

  // SECURITY: the rebind spread the caller's config, which keeps only its own fields, so a config built from a class
  // or from Object.create(defaults) fell back to dialect pg and json native inside withTransaction. On an unmigrated
  // MySQL table that read alice's grants for ALICE.
  it.each([
    [
      'a class with getters',
      (db: IamDrizzle.AnyDrizzleDb) =>
        new (class Config {
          readonly db = db
          get json(): 'string' {
            return 'string'
          }
          get ops() {
            return OPS
          }
          get tables() {
            return TABLES
          }
        })(),
    ],
    [
      'Object.create(defaults)',
      (db: IamDrizzle.AnyDrizzleDb) =>
        Object.assign(Object.create({ json: 'string', ops: OPS, tables: TABLES }), { db }),
    ],
  ])('carries every option of a config built as %s across the rebind', async (_label, build) => {
    const original = makeDb()
    const other = makeDb()
    const config = build(original.db) as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>
    const adapter = new IamDrizzleAdapter<'read', 'post', 'editor', 'org-1'>(config)

    await adapter.withClient(other.db).assignRole('u3', 'editor', 'org-1', { attributes: { dept: 'eng' } })

    expect(other.rows[0]?.attributes).toBe('{"dept":"eng"}')
  })

  // A misspelt `dialect` fell back to pg, and a misspelt `json` to native, with no error.
  it.each([
    ['dialekt', 'dialect'],
    ['jsonMode', 'json'],
  ])('refuses the unknown option %s, naming the one it is nearest', (key, nearest) => {
    const { db } = makeDb()
    const config = { db, ops: OPS, tables: TABLES, [key]: 'mysql' } as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>

    expect(() => new IamDrizzleAdapter(config)).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: key, nearest }),
      }),
    )
  })

  it.each([
    ['no object', null],
    ['an array', []],
  ])('refuses a config that is %s', (_label, config) => {
    expect(() => new IamDrizzleAdapter(config as unknown as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>)).toThrow(
      expect.objectContaining({ code: 'IAM_ENGINE_INVALID_CONFIG' }),
    )
  })
})
