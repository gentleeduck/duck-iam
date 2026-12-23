import { DatabaseSync, type SQLInputValue } from 'node:sqlite'
import { drizzle } from 'drizzle-orm/node-postgres'
import { describe, expect, it } from 'vitest'
import { deleteCompanyUser } from '../deletion-guards'
import type { AppDb } from '../iam'
import * as schema from '../schema'

/**
 * drizzle's node-postgres driver over an in-memory SQLite database, holding only the columns these
 * guards read. Their queries are plain SQL both databases run once `$1` placeholders read `?1`.
 */
function companiesDb(): { db: AppDb; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:')
  sqlite.exec(`
    create table users (id text primary key, company_id text not null);
    create table products (id text primary key, owner_id text not null);
    create table orders (id text primary key, owner_id text not null);
    insert into users values
      ('acme-staff', 'company-acme'), ('acme-idle', 'company-acme'),
      ('globex-staff', 'company-globex'), ('globex-idle', 'company-globex');
    insert into products values ('p-acme', 'acme-staff'), ('p-globex', 'globex-staff');
    insert into orders values ('o-globex', 'globex-staff');
  `)
  const client = {
    async query(config: string | { text: string; rowMode?: string }, params: SQLInputValue[] = []) {
      const text = typeof config === 'string' ? config : config.text
      const statement = sqlite.prepare(text.replace(/\$(\d+)/g, '?$1'))
      const returnsRows = /^\s*select\b|\breturning\b/i.test(text)
      const rows = returnsRows ? statement.all(...params) : (statement.run(...params), [])
      const arrays = typeof config === 'object' && config.rowMode === 'array'
      return { rows: arrays ? rows.map((row) => Object.values(row)) : rows, rowCount: rows.length, fields: [] }
    },
  }
  return { db: drizzle({ client: client as never, schema }), sqlite }
}

const userIds = (sqlite: DatabaseSync) =>
  sqlite
    .prepare('select id from users order by id')
    .all()
    .map((row) => row.id)

describe('deleteCompanyUser', () => {
  it("answers another company's user who owns rows the same as an id that does not exist", async () => {
    const { db } = companiesDb()
    expect(await deleteCompanyUser(db, 'company-acme', 'globex-staff')).toBe('not-found')
    expect(await deleteCompanyUser(db, 'company-acme', 'no-such-user')).toBe('not-found')
  })

  it("never deletes another company's user", async () => {
    const { db, sqlite } = companiesDb()
    expect(await deleteCompanyUser(db, 'company-acme', 'globex-idle')).toBe('not-found')
    expect(userIds(sqlite)).toContain('globex-idle')
  })

  it('refuses a user of the company who still owns rows', async () => {
    const { db, sqlite } = companiesDb()
    expect(await deleteCompanyUser(db, 'company-acme', 'acme-staff')).toBe('owns-rows')
    expect(userIds(sqlite)).toContain('acme-staff')
  })

  it('deletes a user of the company who owns nothing', async () => {
    const { db, sqlite } = companiesDb()
    expect(await deleteCompanyUser(db, 'company-acme', 'acme-idle')).toBe('deleted')
    expect(userIds(sqlite)).toEqual(['acme-staff', 'globex-idle', 'globex-staff'])
  })
})
