// Diffs the three hand-written drizzle schemas, which describe one logical schema.
// Legitimate dialect differences are named in `DIALECT_ONLY`; anything else is drift.
// Also runs drizzle-kit's generator over the MySQL schema, since users migrate with what it writes.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { type MySqlTable, getTableConfig as mysqlConfig } from 'drizzle-orm/mysql-core'
import { type PgTable, getTableConfig as pgConfig } from 'drizzle-orm/pg-core'
import { type SQLiteTable, getTableConfig as sqliteConfig } from 'drizzle-orm/sqlite-core'
import { afterEach, describe, expect, it, vi } from 'vitest'
import * as mysql from '../mysql/mysql.schema'
import * as pg from '../pg/pg.schema'
import * as sqlite from '../sqlite/sqlite.schema'
import { iamCreateUuidV7, iamUuidV7 } from '../uuid-v7'

/** What a table declares, flattened to the parts every dialect can express. */
interface IShape {
  readonly columns: readonly string[]
  /** Index and unique-constraint names together, since dialects file a unique index under different lists. */
  readonly indexes: readonly string[]
  readonly checks: readonly string[]
  readonly foreignKeys: readonly string[]
  /** Columns that are NOT NULL with no default - a caller must supply them on every insert. */
  readonly required: readonly string[]
}

/** The fields the three dialects' `getTableConfig` results agree on. */
interface ITableConfigLike {
  readonly columns: readonly { readonly name: string; readonly notNull: boolean; readonly hasDefault: boolean }[]
  readonly indexes: readonly { readonly config: { readonly name?: string | undefined } }[]
  readonly uniqueConstraints: readonly { readonly name?: string | undefined }[]
  readonly checks: readonly { readonly name: string }[]
  readonly foreignKeys: readonly { getName(): string }[]
}

function shapeOf(cfg: ITableConfigLike): IShape {
  // An unnamed index or unique constraint is legal in drizzle and is a schema
  // this file cannot compare, so it is surfaced rather than quietly skipped.
  const named = (name: string | undefined, kind: string): string => {
    if (name === undefined) throw new Error(`unnamed ${kind}: this schema cannot be compared`)
    return name
  }
  const indexNames = cfg.indexes.map((i) => named(i.config.name, 'index'))
  return {
    checks: cfg.checks.map((c) => c.name).sort(),
    columns: cfg.columns.map((c) => c.name).sort(),
    foreignKeys: cfg.foreignKeys.map((f) => f.getName()).sort(),
    indexes: [...indexNames, ...cfg.uniqueConstraints.map((u) => named(u.name, 'unique constraint'))].sort(),
    required: cfg.columns
      .filter((c) => c.notNull && !c.hasDefault)
      .map((c) => c.name)
      .sort(),
  }
}

const shape = {
  mysql: (t: MySqlTable) => shapeOf(mysqlConfig(t)),
  pg: (t: PgTable) => shapeOf(pgConfig(t)),
  sqlite: (t: SQLiteTable) => shapeOf(sqliteConfig(t)),
}

/** Entries only one dialect has because the others cannot express them - never because a port is pending. */
const DIALECT_ONLY: Readonly<Record<string, string>> = {
  // GIN over a jsonb column. MySQL and SQLite have no equivalent that does not
  // require a generated column per query shape.
  idx_iam_policies_rules_gin: 'pg',
  idx_iam_roles_permissions_gin: 'pg',
  // Postgres has an enum type and MySQL has ENUM; SQLite has neither, so the
  // same closed set has to be a CHECK there.
  ch_iam_policies_algorithm_valid: 'sqlite',
  // "Unique including NULL scope" is one declaration on the other two - pg has
  // NULLS NOT DISTINCT, MySQL indexes `coalesce(scope, '')`. SQLite has neither,
  // so it takes a second partial index for the NULL half; `..._scope` covers the
  // rest on every dialect.
  uq_iam_assignments_subject_role_global: 'sqlite',
}

const TABLES = [
  { mysql: mysql.iamPolicies, name: 'iam_policies', pg: pg.iamPolicies, sqlite: sqlite.iamPolicies },
  { mysql: mysql.iamRoles, name: 'iam_roles', pg: pg.iamRoles, sqlite: sqlite.iamRoles },
  { mysql: mysql.iamAssignments, name: 'iam_assignments', pg: pg.iamAssignments, sqlite: sqlite.iamAssignments },
  { mysql: mysql.iamSubjectAttrs, name: 'iam_subject_attrs', pg: pg.iamSubjectAttrs, sqlite: sqlite.iamSubjectAttrs },
] as const

/** Drops the names this dialect is documented as owning alone. */
function shared(names: readonly string[], dialect: string): string[] {
  return names.filter((n) => DIALECT_ONLY[n] !== dialect)
}

describe.each(TABLES)('$name declares the same shape on every dialect', (table) => {
  const p = shape.pg(table.pg)
  const m = shape.mysql(table.mysql)
  const s = shape.sqlite(table.sqlite)

  it('has the same columns', () => {
    expect(m.columns).toEqual(p.columns)
    expect(s.columns).toEqual(p.columns)
  })

  it('requires the same columns on insert', () => {
    // A column that is NOT NULL with a default on one dialect and NOT NULL
    // without one on another makes the same insert succeed here and fail there.
    expect(m.required).toEqual(p.required)
    expect(s.required).toEqual(p.required)
  })

  it('declares the same indexes and unique constraints', () => {
    expect(shared(m.indexes, 'mysql')).toEqual(shared(p.indexes, 'pg'))
    expect(shared(s.indexes, 'sqlite')).toEqual(shared(p.indexes, 'pg'))
  })

  it('declares the same CHECK constraints', () => {
    // A check missing on one dialect makes the same value storable there and rejected elsewhere.
    expect(shared(m.checks, 'mysql')).toEqual(shared(p.checks, 'pg'))
    expect(shared(s.checks, 'sqlite')).toEqual(shared(p.checks, 'pg'))
  })

  it('declares the same foreign keys', () => {
    expect(m.foreignKeys).toEqual(p.foreignKeys)
    expect(s.foreignKeys).toEqual(p.foreignKeys)
  })
})

describe('the dialect-only allow-list stays honest', () => {
  it('names only entries that actually exist on the dialect claimed', () => {
    const byDialect = new Map<string, Set<string>>([
      ['mysql', new Set<string>()],
      ['pg', new Set<string>()],
      ['sqlite', new Set<string>()],
    ])
    for (const table of TABLES) {
      for (const [dialect, s] of [
        ['pg', shape.pg(table.pg)],
        ['mysql', shape.mysql(table.mysql)],
        ['sqlite', shape.sqlite(table.sqlite)],
      ] as const) {
        const bucket = byDialect.get(dialect)
        if (bucket === undefined) continue
        for (const n of [...s.indexes, ...s.checks]) bucket.add(n)
      }
    }
    for (const [name, dialect] of Object.entries(DIALECT_ONLY)) {
      expect(byDialect.get(dialect)?.has(name), `${name} claimed for ${dialect}`).toBe(true)
    }
  })
})

// SECURITY: MySQL 8's default collation, `utf8mb4_0900_ai_ci`, folds case and accents, so `ALICE` read the grants and
// attributes of `alice`, and a role saved as `ADMIN` overwrote `admin`. Postgres and SQLite compare `text` exactly.
describe('the MySQL schema compares every id and scope byte for byte', () => {
  const isIdOrScope = (name: string): boolean => name === 'id' || name.endsWith('_id') || name === 'scope'
  const columns = TABLES.flatMap((t) =>
    mysqlConfig(t.mysql)
      .columns.filter((c) => isIdOrScope(c.name))
      .map((c) => ({ column: `${t.name}.${c.name}`, type: c.getSQLType() })),
  )

  it('finds the eight id and scope columns', () => {
    expect(columns.map((c) => c.column)).toEqual([
      'iam_policies.id',
      'iam_roles.id',
      'iam_roles.scope',
      'iam_assignments.id',
      'iam_assignments.subject_id',
      'iam_assignments.role_id',
      'iam_assignments.scope',
      'iam_subject_attrs.subject_id',
    ])
  })

  it('declares each one with a binary collation that does not pad', () => {
    // `utf8mb4_0900_bin`, not `utf8mb4_bin`: that one pads, so it takes `alice ` for `alice`.
    const loose = columns.filter((c) => c.type !== 'varchar(191) character set utf8mb4 collate utf8mb4_0900_bin')
    expect(loose).toEqual([])
  })
})

/** drizzle-kit's own generator, which `drizzle-kit generate` runs. It needs no database. */
async function drizzleKit(): Promise<typeof import('drizzle-kit/api')> {
  try {
    return await import('drizzle-kit/api')
  } catch (err) {
    // The examples bring drizzle-kit into the workspace; this package does not declare it.
    throw new Error('drizzle-kit is not installed: add it to the devDependencies of @gentleduck/iam', { cause: err })
  }
}

// drizzle-kit 0.31 writes a MySQL unique index as a constraint and splits its parts at every comma, so the one piece
// `(coalesce(scope, ''))` came out quoted as two column names. MySQL refused the first migration with ERROR 1064, and
// `drizzle-kit migrate` made no tables and printed nothing.
describe('drizzle-kit writes a first MySQL migration that MySQL takes', () => {
  const UQ = 'uq_iam_assignments_subject_role_scope'

  it('writes the unique index over the scope as one expression', async () => {
    const kit = await drizzleKit()
    const statements = await kit.generateMySQLMigration(
      await kit.generateMySQLDrizzleJson({}),
      await kit.generateMySQLDrizzleJson(mysql),
    )
    const lines = statements.flatMap((s) => s.split('\n').map((l) => l.trim()))
    expect(lines.filter((l) => l.includes(UQ))).toEqual([
      `CONSTRAINT \`${UQ}\` UNIQUE(\`subject_id\`,\`role_id\`,(coalesce(\`scope\`, ''))),`,
    ])
    // A quoted name with `(` in it is an expression written as a name.
    const names = statements.flatMap((s) => [...s.matchAll(/`(?:[^`]|``)*`/g)].map((m) => m[0]))
    expect(names.filter((n) => n.includes('('))).toEqual([])
  })

  // A `datetime` default of CURRENT_TIMESTAMP(3) is the session's local time, where drizzle writes and reads UTC: on a
  // host not on UTC, a grant's created_at was off by the zone, and its updated_at, which drizzle sets, was not.
  it('fills created_at and updated_at in UTC, as drizzle writes and reads them', async () => {
    const kit = await drizzleKit()
    const statements = await kit.generateMySQLMigration(
      await kit.generateMySQLDrizzleJson({}),
      await kit.generateMySQLDrizzleJson(mysql),
    )
    const lines = statements.flatMap((s) => s.split('\n').map((l) => l.trim()))
    const defaults = lines.filter((l) => /^`(created|updated)_at`/.test(l))
    expect({ count: defaults.length, distinct: [...new Set(defaults.map((l) => l.replace(/^`\w+`/, '')))] }).toEqual({
      count: 8,
      distinct: [' datetime(3) NOT NULL DEFAULT (UTC_TIMESTAMP(3)),'],
    })
  })

  it('leaves that index alone in a migration generated over a 6.0.0 snapshot', async () => {
    const kit = await drizzleKit()
    const current = await kit.generateMySQLDrizzleJson(mysql)
    // 6.0.0 declared the expression in one piece, and its snapshot holds it so.
    const v600 = structuredClone(current)
    const index = v600.tables.iam_assignments?.indexes[UQ]
    if (index === undefined) throw new Error(`no ${UQ} in the snapshot`)
    index.columns = ['subject_id', 'role_id', "(coalesce(`scope`, ''))"]
    v600.internal = {
      indexes: { [UQ]: { columns: { "(coalesce(`scope`, ''))": { isExpression: true } } } },
      tables: {},
    }
    expect(await kit.generateMySQLMigration(v600, current)).toEqual([])
  })
})

// `src/test/pg-e2e-schema.sql` hand-mirrors `pg.schema.ts`, so drift lets e2e pass on a schema consumers never get.
// Compares what a regex reads reliably: column names and named constraints and indexes.
describe('the e2e SQL mirror matches the Postgres schema module', () => {
  const SQL = readFileSync(join(import.meta.dirname, '../../../test/pg-e2e-schema.sql'), 'utf8')

  /** Every `CREATE TABLE <name> ( ... );` body in the file, by table name. */
  function tableBody(name: string): string {
    const m = new RegExp(`CREATE TABLE IF NOT EXISTS ${name} \\(([\\s\\S]*?)\\n\\);`).exec(SQL)
    if (m?.[1] === undefined) throw new Error(`no CREATE TABLE for ${name}`)
    return m[1]
  }

  describe.each(TABLES)('$name', (table) => {
    const body = tableBody(table.name)
    const expected = shape.pg(table.pg)

    it('declares the same columns', () => {
      const columns = [...body.matchAll(/^ {2}([a-z_]+) +[a-z]/gm)].map((m) => m[1]).sort()
      expect(columns).toEqual(expected.columns)
    })

    it('declares the same named constraints', () => {
      const named = [...body.matchAll(/CONSTRAINT ([a-z_]+)/g)].map((m) => m[1]).sort()
      const fromModule = [...expected.checks, ...expected.foreignKeys, ...expected.indexes, `pk_${table.name}`]
        .filter((n) => !n.startsWith('idx_'))
        .sort()
      expect(named).toEqual(fromModule)
    })

    it('declares the same indexes', () => {
      const created = [...SQL.matchAll(/CREATE INDEX IF NOT EXISTS (\w+) ON (\w+)/g)]
        .filter((m) => m[2] === table.name)
        .map((m) => m[1])
        .sort()
      expect(created).toEqual([...expected.indexes].filter((n) => n.startsWith('idx_')).sort())
    })
  })
})

// The id default is the one value these schemas make in JavaScript. 6.0.0 took it from uuid 14, which reads a global
// `crypto`: Node 18 has one only when started with --experimental-global-webcrypto.
describe('the assignment id default', () => {
  const V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
  const DEFAULTS = [
    ['pg', pg.iamAssignments.id.defaultFn],
    ['mysql', mysql.iamAssignments.id.defaultFn],
    ['sqlite', sqlite.iamAssignments.id.defaultFn],
  ] as const

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it.each(DEFAULTS)('%s makes a UUIDv7', (_dialect, makeId) => {
    expect(makeId?.()).toMatch(V7)
  })

  // `__IAM_CJS__` is what the CommonJS build is built with. Vitest loads the source as ESM, and gives it `require`.
  it.each(DEFAULTS)('%s makes one with no global crypto in the CommonJS build, as on Node 18', (_dialect, makeId) => {
    vi.stubGlobal('crypto', undefined)
    vi.stubGlobal('__IAM_CJS__', true)
    expect(makeId?.()).toMatch(V7)
  })

  // SECURITY: fails closed. Nothing falls back to Math.random, whose ids another process could guess.
  it.each(DEFAULTS)('%s throws with no crypto source in the ESM build, naming the Node 18 flag', (_dialect, makeId) => {
    vi.stubGlobal('crypto', undefined)
    // Node 18 has Web Crypto under require('crypto').webcrypto. Only the global needs the flag, so the message names it.
    expect(() => makeId?.()).toThrow(/no globalThis\.crypto .*--experimental-global-webcrypto/)
  })
})

describe('the UUIDv7 the id default makes', () => {
  const T = 0x0123456789ab
  const zeros = (bytes: Uint8Array): void => {
    bytes.fill(0)
  }
  const ones = (bytes: Uint8Array): void => {
    bytes.fill(0xff)
  }
  const timeOf = (id: string): number => Number.parseInt(id.slice(0, 8) + id.slice(9, 13), 16)

  it('puts the milliseconds, the version, the counter, the variant and the random bits where RFC 9562 says', () => {
    expect(iamCreateUuidV7(() => T, zeros)()).toBe('01234567-89ab-7000-8000-000000000000')
    // A counter starts below 0x800, so its top bit leaves 2048 ids of room in the millisecond.
    expect(iamCreateUuidV7(() => T, ones)()).toBe('01234567-89ab-77ff-bfff-ffffffffffff')
  })

  it('takes the random bits from the source on every call', () => {
    const ids = Array.from({ length: 1000 }, () => iamUuidV7())
    expect(new Set(ids.map((id) => id.slice(19))).size).toBe(1000)
  })

  it('sorts the ids of one millisecond in the order they were made', () => {
    const next = iamCreateUuidV7(
      () => T,
      (bytes) => globalThis.crypto.getRandomValues(bytes),
    )
    const ids = Array.from({ length: 5000 }, next)
    expect(ids.every((id, i) => i === 0 || (ids[i - 1] ?? '') < id)).toBe(true)
  })

  it('takes the next millisecond when the counter runs out, and keeps the order', () => {
    const next = iamCreateUuidV7(() => T, ones)
    // From 0x7ff to 0xfff is 2049 ids.
    const ids = Array.from({ length: 2050 }, next)
    expect(ids.slice(0, 2049).every((id) => timeOf(id) === T)).toBe(true)
    expect(timeOf(ids[2049] ?? '')).toBe(T + 1)
    expect(ids.every((id, i) => i === 0 || (ids[i - 1] ?? '') < id)).toBe(true)
  })

  it('keeps the order when the clock goes back', () => {
    const clock = [T, T - 1, T - 5, T + 1]
    const next = iamCreateUuidV7(() => clock.shift() ?? T, zeros)
    const ids = Array.from({ length: 4 }, next)
    expect(ids.map(timeOf)).toEqual([T, T, T, T + 1])
    expect(ids.every((id, i) => i === 0 || (ids[i - 1] ?? '') < id)).toBe(true)
  })
})
