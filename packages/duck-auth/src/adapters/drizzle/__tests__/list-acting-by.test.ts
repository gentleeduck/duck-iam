/** `listActingBy` is what a sign-out reads to end an operator's impersonations. A row it cannot read, anyone's,
 *  must not stop it, or one corrupt session leaves every operator's impersonations live after their sign-out. So
 *  each dialect asks the database for the operator's rows alone, and reads each row on its own. */
import Database from 'better-sqlite3'
import { drizzle as sqliteDrizzle } from 'drizzle-orm/better-sqlite3'
import { drizzle as mysqlProxy } from 'drizzle-orm/mysql-proxy'
import { drizzle as pgProxy } from 'drizzle-orm/pg-proxy'
import { describe, expect, it } from 'vitest'
import { DrizzleMysqlAdapter } from '~/adapters/drizzle/mysql'
import { DrizzlePgAdapter } from '~/adapters/drizzle/pg'
import { DrizzleSqliteAdapter } from '~/adapters/drizzle/sqlite'
import { sha256 } from '~/core/crypto'
import type { Sessions } from '~/core/sessions/sessions.types'
import { ALL_TENANTS } from '~/core/tenant'
import { SQLITE_DDL } from '~/test/sqlite-schema'

const OPERATOR = '00000000-0000-4000-8000-000000000001'
const OTHER = '00000000-0000-4000-8000-000000000002'
const CUSTOMER = '00000000-0000-4000-8000-000000000003'

describe('the SQLite store', () => {
  function store() {
    const sqlite = new Database(':memory:')
    sqlite.exec(SQLITE_DDL)
    sqlite.exec(
      `INSERT INTO auth_identities (id, profile, version, email_verified, created_at, updated_at)
       VALUES ('${CUSTOMER}', '{"email":"c@x.test","username":"c"}', 1, 1, 0, 0)`,
    )
    return { sessions: new DrizzleSqliteAdapter(sqliteDrizzle(sqlite)).sessions, sqlite }
  }

  async function plant(sessions: Sessions.Store, label: string, realIdentityId: string): Promise<string> {
    const now = new Date()
    const exp = new Date(now.getTime() + 60_000)
    const id = sha256(label)
    await sessions.create({
      aal: 1,
      absoluteExpiresAt: exp,
      actingAs: { expiresAt: exp, realIdentityId, reason: 'support', startedAt: now },
      createdAt: now,
      csrfHash: null,
      expiresAt: exp,
      factors: [],
      fingerprint: null,
      fresh: true,
      id,
      identityId: CUSTOMER,
      ip: null,
      kind: 'user',
      rotatedAt: now,
      tenantId: null,
      updatedAt: now,
      userAgent: null,
    })
    return id
  }

  it.each([
    ['text that is not JSON', `'{ broken'`],
    ['JSON that is not an object', `'"just a string"'`],
    ['a window with no dates', `'{"realIdentityId":"${OTHER}","reason":"x"}'`],
  ])("answers the operator's rows past another row holding %s", async (_what, stored) => {
    const { sessions, sqlite } = store()
    const mine = await plant(sessions, 'mine', OPERATOR)
    const broken = await plant(sessions, 'broken', OTHER)
    sqlite.exec(`UPDATE auth_sessions SET acting_as = ${stored} WHERE id = '${broken}'`)

    expect((await sessions.listActingBy?.(OPERATOR, ALL_TENANTS))?.map((r) => r.id)).toEqual([mine])
  })

  it("skips a row of the operator's own it cannot read, which no request can use either", async () => {
    const { sessions, sqlite } = store()
    const mine = await plant(sessions, 'mine', OPERATOR)
    const unreadable = await plant(sessions, 'unreadable', OPERATOR)
    sqlite.exec(`UPDATE auth_sessions SET acting_as = '{"realIdentityId":"${OPERATOR}"}' WHERE id = '${unreadable}'`)

    expect((await sessions.listActingBy?.(OPERATOR, ALL_TENANTS))?.map((r) => r.id)).toEqual([mine])
    await expect(sessions.getByHash(unreadable)).rejects.toMatchObject({ code: 'AUTH_SESSION_REVOKED' })
  })

  it('CONTROL: still answers the rows read whole, and none for an identity acting in none', async () => {
    const { sessions } = store()
    const mine = await plant(sessions, 'mine', OPERATOR)
    await plant(sessions, 'theirs', OTHER)

    const rows = (await sessions.listActingBy?.(OPERATOR, ALL_TENANTS)) ?? []
    expect(rows.map((r) => r.id)).toEqual([mine])
    expect(rows[0]?.actingAs).toMatchObject({ realIdentityId: OPERATOR, startedAt: expect.any(Date) })
    expect(await sessions.listActingBy?.(CUSTOMER, ALL_TENANTS)).toEqual([])
  })
})

/** What a proxy driver hands back for each column the query selects, by the column's name. */
function rowFor(columns: string[], id: string, actingAs: unknown): unknown[] {
  const now = new Date().toISOString()
  const values: Record<string, unknown> = {
    aal: 1,
    absolute_expires_at: now,
    acting_as: actingAs,
    created_at: now,
    expires_at: now,
    factors: [],
    fresh: true,
    id,
    identity_id: CUSTOMER,
    kind: 'user',
    rotated_at: now,
    updated_at: now,
  }
  return columns.map((name) => values[name] ?? null)
}

/** The column each item of the select list reads, as its last quoted name. */
function selectedColumns(query: string): string[] {
  const list = /^select (.*?) from /i.exec(query)?.[1] ?? ''
  return list.split(', ').map((item) => /[`"]([a-z_]+)[`"]\W*$/.exec(item)?.[1] ?? item)
}

describe.each([
  [
    'pg',
    (cb: (q: string, p: unknown[]) => Promise<{ rows: unknown[] }>) =>
      new DrizzlePgAdapter(pgProxy(cb) as never).sessions,
    /->>\s*'realIdentityId'/,
  ],
  [
    'mysql',
    (cb: (q: string, p: unknown[]) => Promise<{ rows: unknown[] }>) =>
      new DrizzleMysqlAdapter(mysqlProxy(cb) as never).sessions,
    /json_unquote\(json_extract\([^)]*acting_as[^)]*'\$\.realIdentityId'\)\)/i,
  ],
])('the %s store', (_dialect, build, filter) => {
  it('asks the database for the operator rows alone, and reads each row on its own', async () => {
    const seen: { query: string; params: unknown[] }[] = []
    const sessions = build(async (query, params) => {
      seen.push({ params, query })
      const columns = selectedColumns(query)
      const window = {
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        reason: 'x',
        startedAt: new Date().toISOString(),
      }
      return {
        rows: [
          rowFor(columns, sha256('mine'), { ...window, realIdentityId: OPERATOR }),
          rowFor(columns, sha256('broken'), '{ broken'),
          rowFor(columns, sha256('no-dates'), { realIdentityId: OPERATOR }),
        ],
      }
    })

    const rows = (await sessions.listActingBy?.(OPERATOR, ALL_TENANTS)) ?? []

    expect(rows.map((r) => r.id)).toEqual([sha256('mine')])
    expect(seen).toHaveLength(1)
    expect(seen[0]?.query).toMatch(filter)
    expect(seen[0]?.params).toContain(OPERATOR)
  })
})
